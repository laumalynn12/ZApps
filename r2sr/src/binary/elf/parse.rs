use super::*;

impl ElfBinary {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        Self::parse_with_options(data, true)
    }

    /// Fast startup parse for `AnalysisSession`: defers `.eh_frame` and relocation parsing
    /// until requested via `unwinds()` / `relocs()` or background enrichment.
    pub fn parse_fast(data: &[u8]) -> Result<Self, String> {
        Self::parse_with_options(data, false)
    }

    pub(super) fn parse_with_options(data: &[u8], eager_unwind: bool) -> Result<Self, String> {
        let mut bin = Self::parse_header(data)?;
        bin.complete_symbols(data, eager_unwind);
        Ok(bin)
    }

    /// First parse phase: ELF header, segments and sections only. The
    /// returned binary has no symbols, PLT stubs or unwind tables yet;
    /// `complete_symbols` fills those in. A header-only binary is enough
    /// for work that only needs sections/segments, so that work can run
    /// while the symbol phase runs.
    pub(crate) fn parse_header(data: &[u8]) -> Result<Self, String> {
        if data.len() < 52 || &data[0..4] != b"\x7FELF" {
            return Err("Not a valid ELF binary (missing magic bytes).".to_string());
        }
        let ei_class = data[4];
        let is_64 = match ei_class {
            1 => false,
            2 => true,
            _ => return Err(format!("Unsupported ELF class: {ei_class}")),
        };
        let is_le = match data[5] {
            1 => true,
            2 => false,
            d => return Err(format!("Unsupported ELF endianness: {d}")),
        };

        let e_type = read_u16(data, 16, is_le)?;
        let e_machine = read_u16(data, 18, is_le)?;
        let arch = Arch::from_elf(e_machine, is_64);

        let (raw_entry, phoff, shoff, phentsize, mut phnum, shentsize, mut shnum, mut shstrndx) =
            if is_64 {
                if data.len() < 64 {
                    return Err("Truncated ELF64 header.".to_string());
                }
                (
                    read_u64(data, 24, is_le)?,
                    read_u64(data, 32, is_le)?,
                    read_u64(data, 40, is_le)?,
                    read_u16(data, 54, is_le)? as u64,
                    read_u16(data, 56, is_le)? as usize,
                    read_u16(data, 58, is_le)? as u64,
                    read_u16(data, 60, is_le)? as usize,
                    read_u16(data, 62, is_le)? as usize,
                )
            } else {
                (
                    read_u32(data, 24, is_le)? as u64,
                    read_u32(data, 28, is_le)? as u64,
                    read_u32(data, 32, is_le)? as u64,
                    read_u16(data, 42, is_le)? as u64,
                    read_u16(data, 44, is_le)? as usize,
                    read_u16(data, 46, is_le)? as u64,
                    read_u16(data, 48, is_le)? as usize,
                    read_u16(data, 50, is_le)? as usize,
                )
            };
        // Extended ELF numbering: e_shnum == 0 means the real section count
        // is in section header 0's sh_size, e_phnum == 0xffff (PN_XNUM)
        // means the real phdr count is in section header 0's sh_info, and
        // e_shstrndx == 0xffff (SHN_XINDEX) means the real string-table
        // section index is in section header 0's sh_link.
        if (shnum == 0 || phnum == 0xffff || shstrndx == 0xffff) && shoff > 0 {
            if let Ok(sh0) = usize::try_from(shoff) {
                let shdr_len = if is_64 { 64 } else { 40 };
                if sh0
                    .checked_add(shdr_len)
                    .map(|e| e <= data.len())
                    .unwrap_or(false)
                {
                    if is_64 {
                        if shnum == 0 {
                            shnum = read_u64(data, sh0 + 32, is_le).unwrap_or(0) as usize;
                        }
                        if phnum == 0xffff {
                            phnum = read_u32(data, sh0 + 44, is_le).unwrap_or(0) as usize;
                        }
                        if shstrndx == 0xffff {
                            shstrndx = read_u32(data, sh0 + 40, is_le).unwrap_or(0) as usize;
                        }
                    } else {
                        if shnum == 0 {
                            shnum = read_u32(data, sh0 + 20, is_le).unwrap_or(0) as usize;
                        }
                        if phnum == 0xffff {
                            phnum = read_u32(data, sh0 + 28, is_le).unwrap_or(0) as usize;
                        }
                        if shstrndx == 0xffff {
                            shstrndx = read_u32(data, sh0 + 24, is_le).unwrap_or(0) as usize;
                        }
                    }
                }
            }
        }

        let mut arm_map: Vec<ArmMapEntry> = Vec::new();
        let entry_va = if arch == Arch::Arm && raw_entry != 0 {
            let mode = if (raw_entry & 1) != 0 {
                ArmMode::Thumb
            } else {
                ArmMode::Arm
            };
            arm_map.push(ArmMapEntry {
                va: raw_entry & !1,
                mode,
                priority: 1,
            });
            raw_entry & !1
        } else {
            raw_entry
        };

        let mut segments = Vec::with_capacity(phnum.min(64));
        if phoff > 0 && phentsize >= if is_64 { 56 } else { 32 } {
            if let Ok(esz) = usize::try_from(phentsize) {
                for i in 0..phnum.min(512) {
                    let Some(ph_off_u64) = (i as u64)
                        .checked_mul(phentsize)
                        .and_then(|d| phoff.checked_add(d))
                    else {
                        break;
                    };
                    let Ok(off) = usize::try_from(ph_off_u64) else {
                        break;
                    };
                    if off.checked_add(esz).map(|e| e > data.len()).unwrap_or(true) {
                        break;
                    }
                    let seg = if is_64 {
                        SegmentInfo {
                            p_type: read_u32(data, off, is_le)?,
                            flags: read_u32(data, off + 4, is_le)?,
                            offset: read_u64(data, off + 8, is_le)?,
                            vaddr: read_u64(data, off + 16, is_le)?,
                            filesz: read_u64(data, off + 32, is_le)?,
                            memsz: read_u64(data, off + 40, is_le)?,
                        }
                    } else {
                        SegmentInfo {
                            p_type: read_u32(data, off, is_le)?,
                            offset: read_u32(data, off + 4, is_le)? as u64,
                            vaddr: read_u32(data, off + 8, is_le)? as u64,
                            filesz: read_u32(data, off + 16, is_le)? as u64,
                            memsz: read_u32(data, off + 20, is_le)? as u64,
                            flags: read_u32(data, off + 24, is_le)?,
                        }
                    };
                    segments.push(seg);
                }
            }
        }

        let mut raw_sections = Vec::new();
        if shoff > 0 && shentsize >= if is_64 { 64 } else { 40 } && shnum > 0 {
            if let Ok(esz) = usize::try_from(shentsize) {
                for i in 0..shnum.min(4096) {
                    let Some(sh_off_u64) = (i as u64)
                        .checked_mul(shentsize)
                        .and_then(|d| shoff.checked_add(d))
                    else {
                        break;
                    };
                    let Ok(off) = usize::try_from(sh_off_u64) else {
                        break;
                    };
                    if off.checked_add(esz).map(|e| e > data.len()).unwrap_or(true) {
                        break;
                    }
                    let sec = if is_64 {
                        RawSection {
                            sh_name: read_u32(data, off, is_le)?,
                            sh_type: read_u32(data, off + 4, is_le)?,
                            flags: read_u64(data, off + 8, is_le)?,
                            addr: read_u64(data, off + 16, is_le)?,
                            offset: read_u64(data, off + 24, is_le)?,
                            size: read_u64(data, off + 32, is_le)?,
                            link: read_u32(data, off + 40, is_le)?,
                            entsize: read_u64(data, off + 56, is_le)?,
                        }
                    } else {
                        RawSection {
                            sh_name: read_u32(data, off, is_le)?,
                            sh_type: read_u32(data, off + 4, is_le)?,
                            flags: read_u32(data, off + 8, is_le)? as u64,
                            addr: read_u32(data, off + 12, is_le)? as u64,
                            offset: read_u32(data, off + 16, is_le)? as u64,
                            size: read_u32(data, off + 20, is_le)? as u64,
                            link: read_u32(data, off + 24, is_le)?,
                            entsize: read_u32(data, off + 36, is_le)? as u64,
                        }
                    };
                    raw_sections.push(sec);
                }
            }
        }

        let shstr_slice = raw_sections
            .get(shstrndx)
            .and_then(|s| slice_range(data, s.offset, s.size))
            .unwrap_or(&[]);

        let sections: Vec<SectionInfo> = raw_sections
            .iter()
            .map(|r| SectionInfo {
                name: read_cstr(shstr_slice, r.sh_name as usize),
                sh_type: r.sh_type,
                flags: r.flags,
                addr: r.addr,
                offset: r.offset,
                size: r.size,
                entsize: r.entsize,
                link: r.link,
            })
            .collect();

        let has_symtab = sections.iter().any(|s| s.sh_type == SHT_SYMTAB);
        Ok(Self {
            is_64,
            is_le,
            arch,
            e_type,
            entry_va,
            stripped: !has_symtab,
            segments,
            sections,
            symbols: Vec::new(),
            plt_by_va: HashMap::new(),
            unwind_funcs: Vec::new(),
            init_funcs: Vec::new(),
            arm_map,
            file_len: data.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: Vec::new(),
            lazy: ElfLazyExtras::default(),
        })
    }

    /// Second parse phase: symbols, PLT stubs and, when `eager_unwind`,
    /// unwind tables. Runs after `parse_header`; the binary is complete
    /// once this returns.
    pub(crate) fn complete_symbols(&mut self, data: &[u8], eager_unwind: bool) {
        let is_64 = self.is_64;
        let is_le = self.is_le;
        let arch = self.arch;
        let mut symbols = Vec::new();
        let mut dynsym_str_bytes: &[u8] = &[];
        let mut dynsym_str_off: usize = 0;
        let mut dynsym_name_offs: Vec<u32> = Vec::new();
        let mut dynsym_vals: Vec<u64> = Vec::new();

        for sec in &self.sections {
            if sec.sh_type != SHT_SYMTAB && sec.sh_type != SHT_DYNSYM {
                continue;
            }
            let str_sec = match self.sections.get(sec.link as usize) {
                Some(s) => s,
                None => continue,
            };
            let str_bytes = slice_range(data, str_sec.offset, str_sec.size).unwrap_or(&[]);
            let str_base_off = str_sec.offset;
            let sym_bytes = slice_range(data, sec.offset, sec.size).unwrap_or(&[]);
            let default_ent = if is_64 { 24 } else { 16 };
            let entsize = if sec.entsize > 0 {
                sec.entsize as usize
            } else {
                default_ent
            };
            if entsize < default_ent {
                continue;
            }

            let count = sym_bytes.len() / entsize;
            let is_dynsym = sec.sh_type == SHT_DYNSYM;
            if is_dynsym {
                dynsym_str_bytes = str_bytes;
                dynsym_str_off = usize::try_from(str_base_off).unwrap_or(0);
                dynsym_name_offs.reserve(count);
                dynsym_vals.reserve(count);
            }
            symbols.reserve(count);

            let n_threads = if count >= 4096 {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(1)
            } else {
                1
            };

            if n_threads <= 1 {
                let chunk = parse_symbol_chunk(
                    sym_bytes,
                    str_bytes,
                    str_base_off,
                    0,
                    count,
                    entsize,
                    is_64,
                    is_le,
                    arch,
                    is_dynsym,
                );
                symbols.extend(chunk.0);
                self.arm_map.extend(chunk.1);
                if is_dynsym {
                    dynsym_name_offs.extend(chunk.2);
                    dynsym_vals.extend(chunk.3);
                }
            } else {
                let per = count.div_ceil(n_threads);
                let chunks: Vec<_> = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(n_threads);
                    for tid in 0..n_threads {
                        let start_idx = tid * per;
                        if start_idx >= count {
                            break;
                        }
                        let end_idx = ((tid + 1) * per).min(count);
                        handles.push(scope.spawn(move || {
                            parse_symbol_chunk(
                                sym_bytes,
                                str_bytes,
                                str_base_off,
                                start_idx,
                                end_idx,
                                entsize,
                                is_64,
                                is_le,
                                arch,
                                is_dynsym,
                            )
                        }));
                    }
                    handles.into_iter().map(|h| h.join().unwrap()).collect()
                });
                for chunk in chunks {
                    symbols.extend(chunk.0);
                    self.arm_map.extend(chunk.1);
                    if is_dynsym {
                        dynsym_name_offs.extend(chunk.2);
                        dynsym_vals.extend(chunk.3);
                    }
                }
            }
        }

        let mut eager_dyn_info: Option<DynamicInfo> = None;
        if dynsym_name_offs.is_empty() {
            eager_dyn_info = parse_dynamic_segment(data, &self.segments, is_64, is_le);
            if let Some(ref di) = eager_dyn_info {
                if di.symtab_va != 0 && di.strtab_va != 0 {
                    if let (Some(sym_off), Some(str_off)) = (
                        va_to_off_segments(
                            &self.segments,
                            &self.sections,
                            data.len(),
                            di.symtab_va,
                        ),
                        va_to_off_segments(
                            &self.segments,
                            &self.sections,
                            data.len(),
                            di.strtab_va,
                        ),
                    ) {
                        let default_ent = if is_64 { 24usize } else { 16usize };
                        let entsize = usize::try_from(di.syment)
                            .ok()
                            .filter(|&e| e >= default_ent)
                            .unwrap_or(default_ent);
                        let str_len = usize::try_from(di.strsz)
                            .ok()
                            .filter(|&l| l > 0)
                            .unwrap_or_else(|| data.len().saturating_sub(str_off))
                            .min(data.len().saturating_sub(str_off));
                        let str_bytes = data.get(str_off..str_off + str_len).unwrap_or(&[]);
                        let count = estimate_dynsym_count(
                            data,
                            &self.segments,
                            &self.sections,
                            di,
                            sym_off,
                            str_off,
                            entsize,
                            is_64,
                            is_le,
                        );
                        if count > 0 {
                            let sym_end = sym_off.saturating_add(count * entsize).min(data.len());
                            let sym_bytes = data.get(sym_off..sym_end).unwrap_or(&[]);
                            let real_cnt = sym_bytes.len() / entsize;
                            let chunk = parse_symbol_chunk(
                                sym_bytes,
                                str_bytes,
                                str_off as u64,
                                0,
                                real_cnt,
                                entsize,
                                is_64,
                                is_le,
                                arch,
                                true,
                            );
                            dynsym_str_bytes = str_bytes;
                            dynsym_str_off = str_off;
                            symbols.extend(chunk.0);
                            self.arm_map.extend(chunk.1);
                            dynsym_name_offs = chunk.2;
                            dynsym_vals = chunk.3;
                        }
                    }
                }
            }
        }

        let init_funcs = if eager_unwind {
            collect_init_functions(
                data,
                &self.segments,
                &self.sections,
                eager_dyn_info.as_ref(),
                arch,
                is_64,
                is_le,
            )
        } else {
            Vec::new()
        };

        if arch == Arch::Arm {
            let plt_va = self
                .sections
                .iter()
                .find(|s| s.name == ".plt")
                .map(|s| s.addr);
            if let Some(va) = plt_va {
                if va != 0 {
                    self.arm_map.push(ArmMapEntry {
                        va,
                        mode: ArmMode::Arm,
                        priority: 1,
                    });
                }
            }
            // Stripped libs have no mapping symbols left; probe each
            // exidx function's prologue to recover its mode.
            let exidx_range = self
                .section_by_name(".ARM.exidx")
                .map(|s| (s.addr, s.offset, s.size));
            let mut seeded_thumb = false;
            if let Some((exidx_addr, exidx_off, exidx_size)) = exidx_range {
                if let Some(bytes) = slice_range(data, exidx_off, exidx_size) {
                    for raw_va in exidx_entry_vas(bytes, exidx_addr, is_le) {
                        let va = raw_va & !1;
                        let thumb = looks_like_thumb(data, self, va);
                        let mode = if thumb {
                            seeded_thumb = true;
                            ArmMode::Thumb
                        } else {
                            ArmMode::Arm
                        };
                        self.arm_map.push(ArmMapEntry {
                            va,
                            mode,
                            priority: 1,
                        });
                    }
                }
            }
            if !seeded_thumb {
                let text_addr = self
                    .section_by_name(".text")
                    .filter(|s| s.addr != 0 && s.size >= 4)
                    .map(|s| s.addr);
                if let Some(text_addr) = text_addr {
                    if looks_like_thumb(data, self, text_addr) {
                        self.arm_map.push(ArmMapEntry {
                            va: text_addr,
                            mode: ArmMode::Thumb,
                            priority: 1,
                        });
                    }
                }
            }
        }
        self.arm_map
            .sort_by(|a, b| a.va.cmp(&b.va).then(b.priority.cmp(&a.priority)));
        self.arm_map.dedup_by_key(|e| e.va);

        if let Some(di) = eager_dyn_info {
            let _ = self.lazy.dyn_info.set(Some(di));
        }
        self.symbols = symbols;
        self.init_funcs = init_funcs;
        self.lazy.dynsym_vals = dynsym_vals;
        self.lazy.dynsym_name_offs = dynsym_name_offs;
        self.lazy.dynsym_str_off = dynsym_str_off;
        self.lazy.dynsym_str_len = dynsym_str_bytes.len();

        if eager_unwind {
            let (plt_map, plt_syms, plt_owned, unwinds) = std::thread::scope(|scope| {
                let b = &*self;
                let unw_h = scope.spawn(move || b.collect_unwind_tables(data));
                let plt_res = b.collect_plt_stubs(data, dynsym_str_bytes, &b.lazy.dynsym_name_offs);
                (plt_res.0, plt_res.1, plt_res.2, unw_h.join().unwrap())
            });
            self.plt_by_va = plt_map;
            self.owned_sym_names = plt_owned;
            self.symbols.extend(plt_syms);
            self.unwind_funcs = unwinds;
        } else {
            let (plt_map, plt_syms, plt_owned) =
                self.collect_plt_stubs(data, dynsym_str_bytes, &self.lazy.dynsym_name_offs);
            self.plt_by_va = plt_map;
            self.owned_sym_names = plt_owned;
            self.symbols.extend(plt_syms);
        }
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && va >= seg.vaddr {
                let delta = va - seg.vaddr;
                if delta < seg.filesz {
                    let foff = seg.offset.checked_add(delta)?;
                    let idx = usize::try_from(foff).ok()?;
                    if idx < self.file_len {
                        return Some(idx);
                    }
                }
            }
        }
        for sec in &self.sections {
            if sec.addr > 0 && va >= sec.addr && va < sec.addr.saturating_add(sec.size) {
                let foff = sec.offset.checked_add(va - sec.addr)?;
                let idx = usize::try_from(foff).ok()?;
                if idx < self.file_len {
                    return Some(idx);
                }
            }
        }
        None
    }

    pub fn offset_to_va(&self, offset: u64) -> Option<u64> {
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && offset >= seg.offset {
                let delta = offset - seg.offset;
                if delta < seg.filesz {
                    return seg.vaddr.checked_add(delta);
                }
            }
        }
        for sec in &self.sections {
            if sec.addr > 0 && offset >= sec.offset && offset < sec.offset.saturating_add(sec.size)
            {
                return sec.addr.checked_add(offset - sec.offset);
            }
        }
        None
    }

    pub fn section_by_name(&self, name: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn arm_mode_at(&self, va: u64) -> ArmMode {
        if self.arm_map.is_empty() || !matches!(self.arch, Arch::Arm | Arch::AArch64) {
            return ArmMode::Arm;
        }
        let idx = self.arm_map.partition_point(|e| e.va <= va);
        if idx == 0 {
            ArmMode::Arm
        } else {
            self.arm_map[idx - 1].mode
        }
    }

    pub fn next_arm_map_va(&self, va: u64) -> Option<u64> {
        if self.arm_map.is_empty() {
            return None;
        }
        let idx = self.arm_map.partition_point(|e| e.va <= va);
        self.arm_map.get(idx).map(|e| e.va)
    }

    pub fn code_regions(
        &self,
        text_va: u64,
        start_off: usize,
        end_off: usize,
    ) -> Vec<(u64, usize, usize, bool)> {
        if end_off <= start_off {
            return Vec::new();
        }
        if !matches!(self.arch, Arch::Arm | Arch::AArch64) || self.arm_map.is_empty() {
            return vec![(text_va, start_off, end_off, false)];
        }
        let text_len = end_off - start_off;
        let text_end_va = text_va.saturating_add(text_len as u64);
        let mut regions = Vec::new();
        let mut cur_va = text_va;
        while cur_va < text_end_va {
            let mode = self.arm_mode_at(cur_va);
            let next_va = self
                .next_arm_map_va(cur_va)
                .unwrap_or(text_end_va)
                .clamp(cur_va.saturating_add(1), text_end_va);
            if mode != ArmMode::Data {
                let s_off = start_off + (cur_va - text_va) as usize;
                let e_off = start_off + (next_va - text_va) as usize;
                if e_off > s_off {
                    let is_thumb = mode == ArmMode::Thumb && self.arch == Arch::Arm;
                    regions.push((cur_va, s_off, e_off, is_thumb));
                }
            }
            cur_va = next_va;
        }
        regions
    }

    pub fn text_range(&self) -> Option<(u64, usize, usize)> {
        if let Some(sec) = self.section_by_name(".text") {
            let start = usize::try_from(sec.offset).ok()?;
            let raw_len = usize::try_from(sec.size).ok()?;
            if start < self.file_len {
                let len = raw_len.min(self.file_len.saturating_sub(start));
                if len > 0 {
                    return Some((sec.addr, start, len));
                }
            }
        }
        // Fallback for sectionless ELF: first executable PT_LOAD segment.
        for seg in &self.segments {
            if seg.p_type == PT_LOAD && (seg.flags & 1) != 0 && seg.filesz > 0 {
                let Ok(start) = usize::try_from(seg.offset) else {
                    continue;
                };
                let Ok(raw_len) = usize::try_from(seg.filesz) else {
                    continue;
                };
                if start < self.file_len {
                    let len = raw_len.min(self.file_len.saturating_sub(start));
                    if len > 0 {
                        return Some((seg.vaddr, start, len));
                    }
                }
            }
        }
        None
    }
}
