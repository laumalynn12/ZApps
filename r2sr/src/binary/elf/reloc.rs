use super::*;

impl ElfBinary {
    pub(super) fn collect_data_relocations(&self, data: &[u8], dynsym_vals: &[u64]) -> RelocTable {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut got_imports: Vec<(u64, u32)> = Vec::new();
        let name_offs = &self.lazy.dynsym_name_offs;
        let mut had_reloc_sections = false;

        for sec in &self.sections {
            let Some(bytes) = slice_range(data, sec.offset, sec.size) else {
                continue;
            };
            match sec.sh_type {
                SHT_REL | SHT_RELA => {
                    had_reloc_sections = true;
                    let is_rela = sec.sh_type == SHT_RELA;
                    self.scan_reloc_entries(
                        data,
                        bytes,
                        sec.entsize,
                        is_rela,
                        dynsym_vals,
                        name_offs,
                        &mut out,
                        &mut got_imports,
                    );
                }
                SHT_RELR | SHT_ANDROID_RELR => {
                    had_reloc_sections = true;
                    self.scan_relr_bytes(data, bytes, &mut out);
                }
                SHT_ANDROID_REL | SHT_ANDROID_RELA => {
                    had_reloc_sections = true;
                    let is_rela = sec.sh_type == SHT_ANDROID_RELA;
                    self.parse_android_packed_relocs(
                        data,
                        bytes,
                        is_rela,
                        dynsym_vals,
                        name_offs,
                        &mut out,
                        &mut got_imports,
                    );
                }
                _ => {}
            }
        }

        if !had_reloc_sections {
            if let Some(di) = self.dyn_info(data) {
                if di.rela_va != 0 && di.relasz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.rela_va, di.relasz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            di.relaent,
                            true,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.rel_va != 0 && di.relsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.rel_va, di.relsz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            di.relent,
                            false,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.jmprel_va != 0 && di.pltrelsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.jmprel_va, di.pltrelsz) {
                        self.scan_reloc_entries(
                            data,
                            bytes,
                            0,
                            di.pltrel_is_rela,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.relr_va != 0 && di.relrsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.relr_va, di.relrsz) {
                        self.scan_relr_bytes(data, bytes, &mut out);
                    }
                }
                if di.android_rela_va != 0 && di.android_relasz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.android_rela_va, di.android_relasz)
                    {
                        self.parse_android_packed_relocs(
                            data,
                            bytes,
                            true,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
                if di.android_rel_va != 0 && di.android_relsz > 0 {
                    if let Some(bytes) = self.slice_va(data, di.android_rel_va, di.android_relsz) {
                        self.parse_android_packed_relocs(
                            data,
                            bytes,
                            false,
                            dynsym_vals,
                            name_offs,
                            &mut out,
                            &mut got_imports,
                        );
                    }
                }
            }
        }

        RelocTable::with_got_imports(
            out,
            got_imports,
            self.lazy.dynsym_str_off,
            self.lazy.dynsym_str_len,
        )
    }

    pub(super) fn slice_va<'a>(&self, data: &'a [u8], va: u64, size: u64) -> Option<&'a [u8]> {
        let off = self.va_to_offset(va)?;
        let len = usize::try_from(size).ok()?;
        let end = off.checked_add(len)?.min(data.len());
        data.get(off..end)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn scan_reloc_entries(
        &self,
        data: &[u8],
        bytes: &[u8],
        raw_entsize: u64,
        is_rela: bool,
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
        let min_ent = if is_rela {
            if self.is_64 {
                24
            } else {
                12
            }
        } else if self.is_64 {
            16
        } else {
            8
        };
        let stride = usize::try_from(raw_entsize)
            .ok()
            .filter(|&e| e >= min_ent)
            .unwrap_or(min_ent);
        out.reserve(bytes.len() / stride);
        let mut off = 0usize;
        while off
            .checked_add(min_ent)
            .map(|e| e <= bytes.len())
            .unwrap_or(false)
        {
            let (r_offset, sym_idx, r_type, r_addend) = if self.is_64 {
                let ro = read_u64(bytes, off, self.is_le).unwrap_or(0);
                let info = read_u64(bytes, off + 8, self.is_le).unwrap_or(0);
                let add = if is_rela {
                    read_u64(bytes, off + 16, self.is_le).unwrap_or(0) as i64
                } else {
                    0
                };
                (ro, (info >> 32) as usize, (info & 0xFFFF_FFFF) as u32, add)
            } else {
                let ro = read_u32(bytes, off, self.is_le).unwrap_or(0) as u64;
                let info = read_u32(bytes, off + 4, self.is_le).unwrap_or(0);
                let add = if is_rela {
                    read_u32(bytes, off + 8, self.is_le).unwrap_or(0) as i32 as i64
                } else {
                    0
                };
                (ro, (info >> 8) as usize, info & 0xFF, add)
            };
            if matches!(self.arch, Arch::Mips64) && self.is_64 {
                // MIPS64 packs up to three relocation types (bytes 0..2 of
                // the low r_info word, byte 3 is r_ssym) into one entry.
                for shift in [0, 8, 16] {
                    self.record_reloc_item(
                        data,
                        dynsym_vals,
                        dynsym_name_offs,
                        r_offset,
                        sym_idx,
                        (r_type >> shift) & 0xFF,
                        is_rela,
                        r_addend,
                        out,
                        got_imports,
                    );
                }
            } else {
                self.record_reloc_item(
                    data,
                    dynsym_vals,
                    dynsym_name_offs,
                    r_offset,
                    sym_idx,
                    r_type,
                    is_rela,
                    r_addend,
                    out,
                    got_imports,
                );
            }
            off = off.saturating_add(stride);
        }
    }

    pub(super) fn scan_relr_bytes(&self, data: &[u8], bytes: &[u8], out: &mut Vec<(u64, u64)>) {
        let word_size = if self.is_64 { 8u64 } else { 4u64 };
        let step_count = if self.is_64 { 63u64 } else { 31u64 };
        let mut where_va = 0u64;
        let mut off = 0usize;
        while off + (word_size as usize) <= bytes.len() {
            let entry = if self.is_64 {
                read_u64(bytes, off, self.is_le).unwrap_or(0)
            } else {
                read_u32(bytes, off, self.is_le).unwrap_or(0) as u64
            };
            if (entry & 1) == 0 {
                where_va = entry;
                if let Some(target) = self.read_ptr_at_va(data, where_va) {
                    if target != 0 {
                        out.push((target, where_va));
                    }
                }
                where_va = where_va.wrapping_add(word_size);
            } else {
                let mut bitmap = entry >> 1;
                let mut bit = 0u64;
                while bitmap != 0 && bit < step_count {
                    if (bitmap & 1) != 0 {
                        let slot = where_va.wrapping_add(bit * word_size);
                        if let Some(target) = self.read_ptr_at_va(data, slot) {
                            if target != 0 {
                                out.push((target, slot));
                            }
                        }
                    }
                    bitmap >>= 1;
                    bit += 1;
                }
                where_va = where_va.wrapping_add(step_count * word_size);
            }
            off += word_size as usize;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_reloc_item(
        &self,
        data: &[u8],
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        r_offset: u64,
        sym_idx: usize,
        r_type: u32,
        is_rela: bool,
        r_addend: i64,
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
        if let Some(target) = self.eval_reloc_target(
            data,
            dynsym_vals,
            r_offset,
            sym_idx,
            r_type,
            is_rela,
            r_addend,
        ) {
            if target != 0 {
                out.push((target, r_offset));
                return;
            }
        }
        if r_offset != 0
            && sym_idx > 0
            && is_got_import_reloc(self.arch, r_type)
            && dynsym_vals.get(sym_idx).copied() == Some(0)
        {
            if let Some(&name_off) = dynsym_name_offs.get(sym_idx) {
                if name_off != 0 {
                    got_imports.push((r_offset, name_off));
                }
            }
        }
    }

    pub(crate) fn read_ptr_at_va(&self, data: &[u8], va: u64) -> Option<u64> {
        let off = self.va_to_offset(va)?;
        if self.is_64 {
            read_u64(data, off, self.is_le).ok()
        } else {
            read_u32(data, off, self.is_le).ok().map(|v| v as u64)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval_reloc_target(
        &self,
        data: &[u8],
        dynsym_vals: &[u64],
        r_offset: u64,
        sym_idx: usize,
        r_type: u32,
        is_rela: bool,
        r_addend: i64,
    ) -> Option<u64> {
        let is_rel = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 1027)
                | (Arch::Arm, 23)
                | (Arch::X86_64, 8)
                | (Arch::X86, 8)
                | (Arch::RiscV32 | Arch::RiscV64, 3)
                | (Arch::Mips32 | Arch::Mips64, 3)
                | (Arch::Ppc32 | Arch::Ppc64, 22)
        );
        let is_jump_slot = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 1026)
                | (Arch::Arm, 22)
                | (Arch::X86_64, 7)
                | (Arch::X86, 7)
                | (Arch::RiscV32 | Arch::RiscV64, 5)
                | (Arch::Ppc32 | Arch::Ppc64, 21)
        );
        let is_abs_or_glob = matches!(
            (self.arch, r_type),
            (Arch::AArch64, 257 | 1025)
                | (Arch::Arm, 2 | 21)
                | (Arch::X86_64, 1 | 6)
                | (Arch::X86, 1 | 6)
                | (Arch::RiscV32 | Arch::RiscV64, 1 | 2)
                | (Arch::Ppc32 | Arch::Ppc64, 1 | 20 | 38)
        ) || is_jump_slot;
        let addend = if is_rela {
            r_addend
        } else {
            self.read_ptr_at_va(data, r_offset).unwrap_or(0) as i64
        };
        if is_rel {
            return Some(addend as u64);
        }
        if is_abs_or_glob {
            let sym_val = dynsym_vals.get(sym_idx).copied().unwrap_or(0);
            if sym_val != 0 {
                return Some((sym_val as i64).wrapping_add(addend) as u64);
            }
            // ABS64/GLOB_DAT with no symbol at all (sym_idx == 0): the
            // relocated value is the addend alone (S == 0). A JUMP_SLOT
            // without a symbol has no meaning, so it stays unresolved and
            // falls through to the got_imports fallback.
            if sym_idx == 0 && !is_jump_slot {
                return Some(addend as u64);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn parse_android_packed_relocs(
        &self,
        data: &[u8],
        bytes: &[u8],
        is_rela: bool,
        dynsym_vals: &[u64],
        dynsym_name_offs: &[u32],
        out: &mut Vec<(u64, u64)>,
        got_imports: &mut Vec<(u64, u32)>,
    ) {
        if bytes.len() < 4 || &bytes[0..4] != b"APS2" {
            return;
        }
        let mut pos = 4usize;
        let Some((total_u, p)) = read_sleb128(bytes, pos) else {
            return;
        };
        pos = p;
        let Some((base_off, p)) = read_sleb128(bytes, pos) else {
            return;
        };
        pos = p;
        let Ok(total) = usize::try_from(total_u.max(0)) else {
            return;
        };
        let total = total.min(2_000_000);

        let mut r_offset = base_off as u64;
        let mut r_addend = 0i64;
        let mut processed = 0usize;

        while processed < total && pos < bytes.len() {
            let Some((g_size_i, p)) = read_sleb128(bytes, pos) else {
                break;
            };
            pos = p;
            let Some((g_flags, p)) = read_sleb128(bytes, pos) else {
                break;
            };
            pos = p;
            let Ok(g_size) = usize::try_from(g_size_i.max(0)) else {
                break;
            };
            if g_size == 0 {
                break;
            }
            let grouped_by_info = (g_flags & 1) != 0;
            let grouped_by_delta = (g_flags & 2) != 0;
            let grouped_by_addend = (g_flags & 4) != 0;
            let has_addend = is_rela && ((g_flags & 8) != 0);

            let shared_delta = if grouped_by_delta {
                let Some((d, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                d
            } else {
                0
            };
            let shared_info = if grouped_by_info {
                let Some((inf, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                inf as u64
            } else {
                0
            };
            let shared_addend = if has_addend && grouped_by_addend {
                let Some((a, p)) = read_sleb128(bytes, pos) else {
                    break;
                };
                pos = p;
                a
            } else {
                0
            };

            for _ in 0..g_size.min(total - processed) {
                let delta = if grouped_by_delta {
                    shared_delta
                } else {
                    let Some((d, p)) = read_sleb128(bytes, pos) else {
                        return;
                    };
                    pos = p;
                    d
                };
                r_offset = (r_offset as i64).wrapping_add(delta) as u64;

                let r_info = if grouped_by_info {
                    shared_info
                } else {
                    let Some((inf, p)) = read_sleb128(bytes, pos) else {
                        return;
                    };
                    pos = p;
                    inf as u64
                };

                if has_addend {
                    let ad = if grouped_by_addend {
                        shared_addend
                    } else {
                        let Some((a, p)) = read_sleb128(bytes, pos) else {
                            return;
                        };
                        pos = p;
                        a
                    };
                    r_addend = r_addend.wrapping_add(ad);
                }

                let (sym_idx, r_type) = if self.is_64 {
                    ((r_info >> 32) as usize, (r_info & 0xFFFF_FFFF) as u32)
                } else {
                    ((r_info >> 8) as usize, (r_info & 0xFF) as u32)
                };
                self.record_reloc_item(
                    data,
                    dynsym_vals,
                    dynsym_name_offs,
                    r_offset,
                    sym_idx,
                    r_type,
                    is_rela,
                    if has_addend { r_addend } else { 0 },
                    out,
                    got_imports,
                );
                processed += 1;
            }
        }
    }
}
