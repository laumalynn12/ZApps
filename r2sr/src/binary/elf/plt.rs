use super::*;

impl ElfBinary {
    pub(super) fn collect_plt_stubs(
        &self,
        data: &[u8],
        dynsym_str_bytes: &[u8],
        dynsym_name_offs: &[u32],
    ) -> (HashMap<u64, String>, Vec<SymbolInfo>, Vec<String>) {
        let mut plt_by_va = HashMap::new();
        let mut plt_syms = Vec::new();
        let mut plt_owned = Vec::new();
        if dynsym_name_offs.is_empty() {
            return (plt_by_va, plt_syms, plt_owned);
        }

        let mut got_to_stub: HashMap<u64, (u64, u64)> = HashMap::new();
        let pac_plt = self.dyn_info(data).map(|di| di.pac_plt).unwrap_or(false);
        // 32-bit x86 PLT stubs jump via the GOT base in %ebx
        // (`jmp *disp(%ebx)`); resolve that base from the
        // `_GLOBAL_OFFSET_TABLE_` symbol when present.
        let got_base = if self.arch == Arch::X86 {
            self.symbols
                .iter()
                .find(|s| self.sym_raw_name(data, s) == "_GLOBAL_OFFSET_TABLE_")
                .map(|s| s.va)
                .unwrap_or(0)
        } else {
            0
        };
        for plt_name in [".plt.sec", ".plt.got", ".plt"] {
            let Some(plt) = self.section_by_name(plt_name) else {
                continue;
            };
            let Some(plt_bytes) = slice_range(data, plt.offset, plt.size) else {
                continue;
            };
            self.scan_plt_bytes(
                plt_bytes,
                plt.addr,
                pac_plt,
                true,
                None,
                got_base,
                &mut got_to_stub,
            );
        }

        if got_to_stub.is_empty() {
            // No.plt/.plt.sec section (e.g. section headers stripped):
            // derive the PLT from DT_JMPREL + DT_PLTRELSZ / DT_PLTGOT and
            // scan the stubs out of the executable PT_LOAD segments.
            self.scan_plt_from_load_segments(data, pac_plt, got_base, &mut got_to_stub);
        }

        if got_to_stub.is_empty() {
            return (plt_by_va, plt_syms, plt_owned);
        }

        // Prefer.rela.plt/.rel.plt: scanning all of.rela.dyn (580k
        // entries in libUE4.so) just to label the 540 PLT stubs is
        // wasteful. Fall back to.rela.dyn only when no PLT reloc section
        // exists, or when the PLT relocs yielded no stub at all.
        let mut scanned_relocs = false;
        for want_plt in [true, false] {
            for sec in &self.sections {
                if sec.sh_type != SHT_RELA && sec.sh_type != SHT_REL {
                    continue;
                }
                let is_plt = sec.name.contains("plt");
                if want_plt && !is_plt {
                    continue;
                }
                if !want_plt && is_plt {
                    continue;
                }
                if !want_plt && !sec.name.contains("dyn") {
                    continue;
                }
                scanned_relocs = true;
                let rel_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
                self.map_plt_relocs(
                    rel_bytes,
                    sec.entsize,
                    sec.sh_type == SHT_RELA,
                    &got_to_stub,
                    dynsym_str_bytes,
                    dynsym_name_offs,
                    &mut plt_by_va,
                    &mut plt_syms,
                    &mut plt_owned,
                );
            }
            if scanned_relocs && !plt_by_va.is_empty() {
                break;
            }
        }
        if !scanned_relocs {
            if let Some(di) = self.dyn_info(data) {
                if di.jmprel_va != 0 && di.pltrelsz > 0 {
                    if let Some(rel_bytes) = self.slice_va(data, di.jmprel_va, di.pltrelsz) {
                        self.map_plt_relocs(
                            rel_bytes,
                            0,
                            di.pltrel_is_rela,
                            &got_to_stub,
                            dynsym_str_bytes,
                            dynsym_name_offs,
                            &mut plt_by_va,
                            &mut plt_syms,
                            &mut plt_owned,
                        );
                    }
                }
            }
        }
        self.map_ibt_plt_by_order(
            data,
            dynsym_str_bytes,
            dynsym_name_offs,
            &mut plt_by_va,
            &mut plt_syms,
            &mut plt_owned,
        );
        (plt_by_va, plt_syms, plt_owned)
    }

    /// Scan `bytes` (a `.plt`/`.plt.sec` section when `contiguous` is true,
    /// otherwise an executable PT_LOAD slice) for PLT stubs and record
    /// GOT-slot VA -> (stub VA, stub size). When `got_filter` is set, only
    /// stubs loading from a slot in the set are kept.
    pub(super) fn scan_plt_bytes(
        &self,
        bytes: &[u8],
        base_va: u64,
        pac_plt: bool,
        contiguous: bool,
        got_filter: Option<&HashSet<u64>>,
        got_base: u64,
        got_to_stub: &mut HashMap<u64, (u64, u64)>,
    ) {
        let keep = |got_va: u64| got_filter.map(|f| f.contains(&got_va)).unwrap_or(true);
        match self.arch {
            Arch::AArch64 => {
                // Collect entry starts first so the stride can be measured
                // from the distance between the first two entries.
                let mut starts: Vec<(u64, u64)> = Vec::new();
                let mut pos = 0usize;
                while pos + 12 <= bytes.len() {
                    let w0 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(bytes, pos + 4, self.is_le).unwrap_or(0);
                    if let Some(page) = decode_a64_adrp(base_va + pos as u64, w0, 16) {
                        if let Some(lo12) = decode_a64_ldr_uimm64(w1, 16) {
                            // A `.plt.sec` entry guarded by `bti c` starts
                            // at the BTI, 4 bytes before the ADRP (mirrors
                            // the x86_64 endbr64 correction below).
                            let mut stub_va = base_va + pos as u64;
                            if pos >= 4 {
                                let prev = read_u32(bytes, pos - 4, self.is_le).unwrap_or(0);
                                if prev == 0xd503_245f {
                                    stub_va = stub_va.wrapping_sub(4);
                                }
                            }
                            starts.push((stub_va, page.wrapping_add(lo12)));
                        }
                    }
                    pos += 4;
                }
                // Entry stride: DT_AARCH64_PAC_PLT pins 24 bytes; otherwise
                // measure it from the first two entries.
                // The PLT0 -> first-entry gap is 32 and is skipped.
                let mut stride: u64 = 16;
                if pac_plt {
                    stride = 24;
                } else if contiguous {
                    for w in starts.windows(2) {
                        let gap = w[1].0.wrapping_sub(w[0].0);
                        if gap == 16 || gap == 24 {
                            stride = gap;
                            break;
                        }
                    }
                }
                for (stub_va, got_va) in starts {
                    if keep(got_va) {
                        got_to_stub.insert(got_va, (stub_va, stride));
                    }
                }
            }
            Arch::Arm => {
                let mut pos = 0usize;
                while pos + 12 <= bytes.len() {
                    let w0 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
                    let w1 = read_u32(bytes, pos + 4, self.is_le).unwrap_or(0);
                    let w2 = read_u32(bytes, pos + 8, self.is_le).unwrap_or(0);
                    if let (Some(imm0), Some(imm1), Some(imm2)) = (
                        decode_arm32_add_pc_ip(w0),
                        decode_arm32_add_ip_ip(w1),
                        decode_arm32_ldr_pc_ip(w2),
                    ) {
                        let got_va = (base_va + pos as u64 + 8)
                            .wrapping_add(imm0)
                            .wrapping_add(imm1)
                            .wrapping_add(imm2);
                        if keep(got_va) {
                            got_to_stub.insert(got_va, (base_va + pos as u64, 12));
                        }
                    }
                    pos += 4;
                }
            }
            Arch::X86_64 => {
                let mut pos = 0usize;
                while pos + 6 <= bytes.len() {
                    if bytes[pos] == 0xFF && bytes[pos + 1] == 0x25 {
                        let disp = read_u32(bytes, pos + 2, true).unwrap_or(0) as i32 as i64;
                        let insn_va = base_va + pos as u64;
                        let got_va = insn_va.wrapping_add(6).wrapping_add_signed(disp);
                        let stub_off =
                            if pos >= 4 && bytes[pos - 4..pos] == [0xF3, 0x0F, 0x1E, 0xFA] {
                                pos - 4
                            } else if pos >= 1 && bytes[pos - 1] == 0xF2 {
                                pos - 1
                            } else {
                                pos
                            };
                        if keep(got_va) {
                            got_to_stub
                                .entry(got_va)
                                .or_insert((base_va + stub_off as u64, 16));
                        }
                        pos += 6;
                        continue;
                    }
                    pos += 1;
                }
            }
            Arch::X86 => {
                let mut pos = 0usize;
                while pos + 6 <= bytes.len() {
                    // `jmp *disp(%ebx)` (FF A3) is the usual 32-bit PLT
                    // stub; `jmp *abs` (FF 25) is the sectionless form.
                    let ebx_rel = bytes[pos] == 0xFF && bytes[pos + 1] == 0xA3 && got_base != 0;
                    if (bytes[pos] == 0xFF && bytes[pos + 1] == 0x25) || ebx_rel {
                        let disp = read_u32(bytes, pos + 2, true).unwrap_or(0) as u64;
                        let got_va = if ebx_rel {
                            got_base.wrapping_add(disp)
                        } else {
                            disp
                        };
                        let stub_off =
                            if pos >= 4 && bytes[pos - 4..pos] == [0xF3, 0x0F, 0x1E, 0xFB] {
                                pos - 4
                            } else {
                                pos
                            };
                        if keep(got_va) {
                            got_to_stub
                                .entry(got_va)
                                .or_insert((base_va + stub_off as u64, 16));
                        }
                        pos += 6;
                        continue;
                    }
                    pos += 1;
                }
            }
            _ => {}
        }
    }

    /// A4 fallback: no `.plt`/`.plt.sec` section. Build the set of PLT GOT
    /// slots from DT_JMPREL + DT_PLTRELSZ (or, when JMPREL is absent, from
    /// the DT_PLTGOT range: two reserved entries followed by one slot per
    /// PLT reloc) and scan the executable PT_LOAD segments for stubs that
    /// load from one of those slots.
    pub(super) fn scan_plt_from_load_segments(
        &self,
        data: &[u8],
        pac_plt: bool,
        got_base: u64,
        got_to_stub: &mut HashMap<u64, (u64, u64)>,
    ) {
        let Some(di) = self.dyn_info(data) else {
            return;
        };
        let (jmprel_va, pltrelsz, pltrel_is_rela, pltgot_va) =
            (di.jmprel_va, di.pltrelsz, di.pltrel_is_rela, di.pltgot_va);
        if pltrelsz == 0 {
            return;
        }
        let ent = if self.is_64 {
            if pltrel_is_rela {
                24
            } else {
                16
            }
        } else if pltrel_is_rela {
            12
        } else {
            8
        };
        let mut slots: HashSet<u64> = HashSet::new();
        if jmprel_va != 0 {
            if let Some(rel_bytes) = self.slice_va(data, jmprel_va, pltrelsz) {
                let mut off = 0usize;
                while off + ent <= rel_bytes.len() {
                    let ro = if self.is_64 {
                        read_u64(rel_bytes, off, self.is_le).unwrap_or(0)
                    } else {
                        read_u32(rel_bytes, off, self.is_le).unwrap_or(0) as u64
                    };
                    if ro != 0 {
                        slots.insert(ro);
                    }
                    off += ent;
                }
            }
        }
        if slots.is_empty() && pltgot_va != 0 {
            // .got.plt = [link_map, resolver, slot0, slot1,...]
            let ptr_sz = if self.is_64 { 8u64 } else { 4u64 };
            let n = pltrelsz / ent as u64;
            for i in 0..n {
                slots.insert(pltgot_va + 2 * ptr_sz + i * ptr_sz);
            }
        }
        if slots.is_empty() {
            return;
        }
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 && seg.filesz > 0 {
                if let Some(bytes) = slice_range(data, seg.offset, seg.filesz) {
                    self.scan_plt_bytes(
                        bytes,
                        seg.vaddr,
                        pac_plt,
                        false,
                        Some(&slots),
                        got_base,
                        got_to_stub,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn map_plt_relocs(
        &self,
        rel_bytes: &[u8],
        raw_entsize: u64,
        is_rela: bool,
        got_to_stub: &HashMap<u64, (u64, u64)>,
        dynsym_str_bytes: &[u8],
        dynsym_name_offs: &[u32],
        plt_by_va: &mut HashMap<u64, String>,
        plt_syms: &mut Vec<SymbolInfo>,
        plt_owned: &mut Vec<String>,
    ) {
        let entsize = if is_rela {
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
            .filter(|&s| s >= entsize)
            .unwrap_or(entsize);
        for i in 0..(rel_bytes.len() / stride) {
            let off = i * stride;
            let (r_offset, sym_idx) = if self.is_64 {
                let ro = read_u64(rel_bytes, off, self.is_le).unwrap_or(0);
                if !got_to_stub.contains_key(&ro) {
                    continue;
                }
                let info = read_u64(rel_bytes, off + 8, self.is_le).unwrap_or(0);
                (ro, (info >> 32) as usize)
            } else {
                let ro = read_u32(rel_bytes, off, self.is_le).unwrap_or(0) as u64;
                if !got_to_stub.contains_key(&ro) {
                    continue;
                }
                let info = read_u32(rel_bytes, off + 4, self.is_le).unwrap_or(0);
                (ro, (info >> 8) as usize)
            };
            if let Some(&(stub_va, stub_size)) = got_to_stub.get(&r_offset) {
                if plt_by_va.contains_key(&stub_va) {
                    continue;
                }
                if let Some(&str_off) = dynsym_name_offs.get(sym_idx) {
                    let sym_name = read_cstr_cow(dynsym_str_bytes, str_off as usize);
                    if !sym_name.is_empty() {
                        let label = format!("{sym_name}@plt");
                        let owned_idx = plt_owned.len() as u64;
                        let name_len = label.len() as u32;
                        plt_by_va.insert(stub_va, label.clone());
                        plt_owned.push(label);
                        plt_syms.push(SymbolInfo {
                            va: stub_va,
                            size: stub_size,
                            name_off: OWNED_SYM_FLAG | owned_idx,
                            name_len,
                            sym_type: 2,
                            bind: 1,
                            kind: SymbolKind::PltStub,
                        });
                    }
                }
            }
        }
    }

    /// IBT `.plt` entries (`endbr64; push $idx; jmp PLT0`) carry no
    /// `jmp *got` stub to scan; the linker allocates them in `.rela.plt`
    /// order, so the i-th `endbr64` past PLT0 names the i-th JUMP_SLOT.
    fn map_ibt_plt_by_order(
        &self,
        data: &[u8],
        dynsym_str_bytes: &[u8],
        dynsym_name_offs: &[u32],
        plt_by_va: &mut HashMap<u64, String>,
        plt_syms: &mut Vec<SymbolInfo>,
        plt_owned: &mut Vec<String>,
    ) {
        if !matches!(self.arch, Arch::X86_64 | Arch::X86) {
            return;
        }
        let Some(plt) = self.section_by_name(".plt") else {
            return;
        };
        let Some(plt_bytes) = slice_range(data, plt.offset, plt.size) else {
            return;
        };
        let endbr: &[u8] = if self.arch == Arch::X86_64 {
            &[0xF3, 0x0F, 0x1E, 0xFA]
        } else {
            &[0xF3, 0x0F, 0x1E, 0xFB]
        };
        let mut stubs: Vec<u64> = Vec::new();
        let mut pos = 0usize;
        while pos + 4 <= plt_bytes.len() {
            if &plt_bytes[pos..pos + 4] == endbr {
                stubs.push(plt.addr + pos as u64);
                pos += 4;
            } else {
                pos += 1;
            }
        }
        if stubs.len() < 2 {
            return;
        }
        stubs.remove(0); // PLT0
        let rel_sec = self
            .sections
            .iter()
            .find(|s| s.name.contains("plt") && (s.sh_type == SHT_RELA || s.sh_type == SHT_REL));
        let Some(rel_sec) = rel_sec else { return };
        let Some(rel_bytes) = slice_range(data, rel_sec.offset, rel_sec.size) else {
            return;
        };
        let is_rela = rel_sec.sh_type == SHT_RELA;
        let stride = if self.is_64 {
            if is_rela { 24 } else { 16 }
        } else if is_rela {
            12
        } else {
            8
        };
        let mut order: Vec<usize> = Vec::new();
        let mut off = 0usize;
        while off + stride <= rel_bytes.len() {
            let (r_type, sym_idx) = if self.is_64 {
                let info = read_u64(rel_bytes, off + 8, self.is_le).unwrap_or(0);
                ((info & 0xFFFF_FFFF) as u32, (info >> 32) as usize)
            } else {
                let info = read_u32(rel_bytes, off + 4, self.is_le).unwrap_or(0);
                (info & 0xFF, (info >> 8) as usize)
            };
            if r_type == 7 {
                order.push(sym_idx);
            }
            off += stride;
        }
        for (i, &sym_idx) in order.iter().enumerate() {
            let Some(&stub_va) = stubs.get(i) else { break };
            if plt_by_va.contains_key(&stub_va) {
                continue;
            }
            let Some(&str_off) = dynsym_name_offs.get(sym_idx) else {
                continue;
            };
            let sym_name = read_cstr_cow(dynsym_str_bytes, str_off as usize);
            if sym_name.is_empty() {
                continue;
            }
            let label = format!("{sym_name}@plt");
            let owned_idx = plt_owned.len() as u64;
            let name_len = label.len() as u32;
            plt_by_va.insert(stub_va, label.clone());
            plt_owned.push(label);
            plt_syms.push(SymbolInfo {
                va: stub_va,
                size: 16,
                name_off: OWNED_SYM_FLAG | owned_idx,
                name_len,
                sym_type: 2,
                bind: 1,
                kind: SymbolKind::PltStub,
            });
        }
    }

    /// VA just past the end of `.text` (or the first executable segment),
    /// used to size the last function in unwind tables that carry no
    /// explicit size.
    pub(super) fn text_end_va(&self) -> Option<u64> {
        self.text_range()
            .map(|(va, _, len)| va.saturating_add(len as u64))
    }

    /// Base address for DW_EH_PE_textrel values: the vaddr of the PT_LOAD
    /// segment holding `sec_va` (the text segment), falling back to the
    /// first executable segment, then `.text`, then the section itself.
    pub(super) fn eh_text_base(&self, sec_va: u64) -> u64 {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD
                && (seg.flags & 1) != 0
                && sec_va >= seg.vaddr
                && sec_va < seg.vaddr.saturating_add(seg.memsz.max(seg.filesz))
            {
                return seg.vaddr;
            }
        }
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 {
                return seg.vaddr;
            }
        }
        if let Some(sec) = self.section_by_name(".text") {
            if sec.addr != 0 {
                return sec.addr;
            }
        }
        sec_va
    }
}
