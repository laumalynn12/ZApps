use super::*;


/// Fast Layer-1 function discovery using only `.dynsym`/`.symtab`/`.plt` symbols (zero `.text` I/O).
pub fn discover_layer1_functions(elf: &ElfBinary) -> Vec<FunctionEntry> {
    let text_end_va = elf
        .text_range()
        .map(|(va, _, len)| va.saturating_add(len as u64))
        .unwrap_or(0);
    let mut list: Vec<FunctionEntry> = Vec::with_capacity(elf.symbols.len());
    for (idx, sym) in elf.symbols.iter().enumerate() {
        if sym.va == 0 {
            continue;
        }
        let is_func = sym.sym_type == 2 || sym.kind == SymbolKind::PltStub;
        if !is_func {
            continue;
        }
        let source = if sym.kind == SymbolKind::PltStub {
            FunctionSource::Plt
        } else {
            FunctionSource::Symbol
        };
        let norm_va = if elf.arch == Arch::Arm {
            sym.va & !1
        } else {
            sym.va
        };
        list.push(FunctionEntry {
            va: norm_va,
            size: sym.size,
            sym_idx: idx as u32,
            source,
            is_named: true,
        });
    }
    // Order by va with a stable radix sort over (va, symbol index)
    // pairs, then resolve each same-va group with the same winner rule
    // the comparison sort used: highest priority wins, then largest
    // size; a size-0 winner takes the size of the first duplicate in
    // (priority desc, size desc) order that has one.
    let mut pairs: Vec<(u64, u64)> = Vec::with_capacity(list.len());
    for (idx, e) in list.iter().enumerate() {
        pairs.push((e.va, idx as u64));
    }
    radix_sort_u64_pairs(&mut pairs);
    let mut out: Vec<FunctionEntry> = Vec::with_capacity(list.len());
    let mut i = 0;
    while i < pairs.len() {
        let va = pairs[i].0;
        let mut j = i + 1;
        while j < pairs.len() && pairs[j].0 == va {
            j += 1;
        }
        if j - i == 1 {
            out.push(list[pairs[i].1 as usize].clone());
        } else {
            let mut best = i;
            let mut best_prio = 0u8;
            let mut best_size = 0u64;
            let mut fill_prio = 0u8;
            let mut fill_size = 0u64;
            for k in i..j {
                let e = &list[pairs[k].1 as usize];
                let prio = e.source.priority();
                if e.size > 0 && (prio > fill_prio || (prio == fill_prio && e.size > fill_size)) {
                    fill_prio = prio;
                    fill_size = e.size;
                }
                // Exact ties keep the first symbol: pairs are in
                // symbol-index order, so a stable-style first-wins rule.
                if prio > best_prio || (prio == best_prio && e.size > best_size) {
                    best = k;
                    best_prio = prio;
                    best_size = e.size;
                }
            }
            let mut winner = list[pairs[best].1 as usize].clone();
            if winner.size == 0 {
                winner.size = fill_size;
            }
            out.push(winner);
        }
        i = j;
    }
    let mut list = out;
    for i in 0..list.len() {
        if list[i].size == 0 {
            let cur_va = list[i].va;
            let next_va = list
                .get(i + 1)
                .map(|n| n.va)
                .unwrap_or(text_end_va.max(cur_va));
            list[i].size = next_va.saturating_sub(cur_va).min(0x10_0000);
        }
    }
    list
}

pub fn discover_functions(data: &[u8], elf: &ElfBinary) -> Vec<FunctionEntry> {
    let mut entries: Vec<FunctionEntry> =
        Vec::with_capacity(elf.symbols.len() + elf.unwind_funcs.len());

    // Layer 1: Named symbols (STT_FUNC) and PLT stubs.
    for (idx, sym) in elf.symbols.iter().enumerate() {
        if sym.va == 0 {
            continue;
        }
        let is_func = sym.sym_type == 2 || sym.kind == SymbolKind::PltStub;
        if !is_func {
            continue;
        }
        let source = if sym.kind == SymbolKind::PltStub {
            FunctionSource::Plt
        } else {
            FunctionSource::Symbol
        };
        let norm_va = if elf.arch == Arch::Arm {
            sym.va & !1
        } else {
            sym.va
        };
        entries.push(FunctionEntry {
            va: norm_va,
            size: sym.size,
            sym_idx: idx as u32,
            source,
            is_named: true,
        });
    }

    // Layer 2: Compiler unwind tables (.eh_frame /.ARM.exidx) +.init/.init_array constructors.
    for unw in elf.unwinds(data) {
        if unw.va == 0 {
            continue;
        }
        entries.push(FunctionEntry {
            va: unw.va,
            size: unw.size,
            sym_idx: SYNTHETIC_SYM,
            source: FunctionSource::Unwind,
            is_named: false,
        });
    }
    for &init_va in elf.init_functions(data) {
        if init_va != 0 {
            entries.push(FunctionEntry {
                va: init_va,
                size: 0,
                sym_idx: SYNTHETIC_SYM,
                source: FunctionSource::CallTarget,
                is_named: false,
            });
        }
    }

    entries.sort_unstable_by(|a, b| {
        a.va.cmp(&b.va)
            .then(b.source.priority().cmp(&a.source.priority()))
            .then(b.size.cmp(&a.size))
    });
    let mut list: Vec<FunctionEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        if let Some(last) = list.last_mut() {
            if last.va == e.va {
                if last.size == 0 && e.size > 0 {
                    last.size = e.size;
                }
                continue;
            }
        }
        list.push(e);
    }

    // Merge covered intervals [va, va + size) from higher-priority Layer 1/2 entries
    // so Layer 3 never fabricates fake sub_XXXX functions inside known functions (bug a).
    let covered = build_covered_intervals(&list);
    let known_count = list.len();
    let mut l3_extra: HashMap<u64, FunctionEntry> = HashMap::new();

    // Layer 3: Linear sweep over executable.text for BL targets & standard prologues.
    let mut text_end_va = 0u64;
    if let Some((text_va, start_off, len)) = elf.text_range() {
        let end_off = start_off.saturating_add(len).min(data.len());
        text_end_va = text_va.saturating_add((end_off - start_off) as u64);

        if elf.arch == Arch::AArch64 {
            let total_words = end_off.saturating_sub(start_off) / 4;
            let bitset_len = total_words.div_ceil(64);
            let call_bits: Vec<AtomicU64> = (0..bitset_len).map(|_| AtomicU64::new(0)).collect();
            let mut pro_vas: Vec<u64> = Vec::new();
            let mut weak_pro_vas: Vec<u64> = Vec::new();
            let is_le = elf.is_le;
            let n_threads = if end_off.saturating_sub(start_off) >= 512 * 1024 {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(1)
            } else {
                1
            };

            for (reg_va, s_off, e_off, _) in elf.code_regions(text_va, start_off, end_off) {
                let slice = &data[s_off..e_off];
                let reg_words = slice.len() / 4;
                if reg_words == 0 {
                    continue;
                }
                if n_threads <= 1 || slice.len() < 512 * 1024 {
                    scan_a64_l3_chunk(
                        slice,
                        reg_va,
                        text_va,
                        text_end_va,
                        is_le,
                        &covered,
                        &call_bits,
                        &mut pro_vas,
                        &mut weak_pro_vas,
                    );
                } else {
                    const BATCH_WORDS: usize = 16_384; // 64 KiB work-stealing units for big.LITTLE balance
                    let next_word = AtomicUsize::new(0);
                    let chunk_pros: Vec<(Vec<u64>, Vec<u64>)> = std::thread::scope(|scope| {
                        let cb = &call_bits;
                        let cov = &covered;
                        let cursor = &next_word;
                        let mut handles = Vec::with_capacity(n_threads);
                        for _ in 0..n_threads {
                            handles.push(scope.spawn(move || {
                                let mut local_pro = Vec::new();
                                let mut local_weak = Vec::new();
                                loop {
                                    let ws = cursor.fetch_add(BATCH_WORDS, Ordering::Relaxed);
                                    if ws >= reg_words {
                                        break;
                                    }
                                    let we = (ws + BATCH_WORDS).min(reg_words);
                                    let sub_slice = &slice[ws * 4..we * 4];
                                    let sub_va = reg_va.wrapping_add((ws * 4) as u64);
                                    scan_a64_l3_chunk(
                                        sub_slice,
                                        sub_va,
                                        text_va,
                                        text_end_va,
                                        is_le,
                                        cov,
                                        cb,
                                        &mut local_pro,
                                        &mut local_weak,
                                    );
                                }
                                (local_pro, local_weak)
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().unwrap_or_default())
                            .collect()
                    });
                    for (p, w) in chunk_pros {
                        pro_vas.extend(p);
                        weak_pro_vas.extend(w);
                    }
                }
            }

            // Promote weak prologues corroborated by being a BL/B target
            // A weak `stp` shape at an address that code
            // actually branches to is a function entry, not a mid-function save.
            for va in weak_pro_vas {
                let delta = va.wrapping_sub(text_va);
                if delta < text_end_va.wrapping_sub(text_va) && (delta & 3) == 0 {
                    let bit_idx = (delta >> 2) as usize;
                    let word_idx = bit_idx >> 6;
                    let is_target = call_bits
                        .get(word_idx)
                        .map(|slot| (slot.load(Ordering::Relaxed) >> (bit_idx & 63)) & 1 == 1)
                        .unwrap_or(false);
                    if is_target {
                        pro_vas.push(va);
                    }
                }
            }

            let mut call_vas = Vec::new();
            for (w_idx, atom) in call_bits.into_iter().enumerate() {
                let mut w = atom.into_inner();
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let va = text_va.wrapping_add(((w_idx * 64 + bit) * 4) as u64);
                    if !is_inside_covered(&covered, va)
                        && list[..known_count]
                            .binary_search_by_key(&va, |f| f.va)
                            .is_err()
                    {
                        call_vas.push(va);
                        list.push(FunctionEntry {
                            va,
                            size: 0,
                            sym_idx: SYNTHETIC_SYM,
                            source: FunctionSource::CallTarget,
                            is_named: false,
                        });
                    }
                }
            }

            pro_vas.sort_unstable();
            pro_vas.dedup();
            for va in pro_vas {
                if list[..known_count]
                    .binary_search_by_key(&va, |f| f.va)
                    .is_err()
                    && call_vas.binary_search(&va).is_err()
                {
                    list.push(FunctionEntry {
                        va,
                        size: 0,
                        sym_idx: SYNTHETIC_SYM,
                        source: FunctionSource::Prologue,
                        is_named: false,
                    });
                }
            }
            if list.len() > known_count {
                list.sort_unstable_by(|a, b| {
                    a.va.cmp(&b.va)
                        .then(b.source.priority().cmp(&a.source.priority()))
                });
                list.dedup_by_key(|f| f.va);
            }
        } else {
            for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
                let slice = &data[s_off..e_off];
                match elf.arch {
                    Arch::Arm if !is_thumb => {
                        let mut off = 0usize;
                        while off
                            .checked_add(4)
                            .map(|e| e <= slice.len())
                            .unwrap_or(false)
                        {
                            let va = reg_va.wrapping_add(off as u64);
                            if let Ok(w) = read_u32(slice, off, elf.is_le) {
                                if let Some(target) = fast_arm_a32_bl(va, w) {
                                    let norm = target & !1;
                                    if norm >= text_va
                                        && norm < text_end_va
                                        && !is_inside_covered(&covered, norm)
                                        && list[..known_count]
                                            .binary_search_by_key(&norm, |f| f.va)
                                            .is_err()
                                    {
                                        insert_l3(&mut l3_extra, norm, FunctionSource::CallTarget);
                                    }
                                }
                                if is_prologue_bytes(
                                    Arch::Arm,
                                    elf.is_le,
                                    false,
                                    &slice[off..off + 4],
                                ) && !is_inside_covered(&covered, va)
                                    && list[..known_count]
                                        .binary_search_by_key(&va, |f| f.va)
                                        .is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                            }
                            off += 4;
                        }
                    }
                    Arch::Arm => {
                        let mut off = 0usize;
                        while off
                            .checked_add(2)
                            .map(|e| e <= slice.len())
                            .unwrap_or(false)
                        {
                            let va = reg_va.wrapping_add(off as u64);
                            let h0 = read_u16(slice, off, elf.is_le).unwrap_or(0);
                            let is_32bit = (h0 & 0xF800) == 0xE800
                                || (h0 & 0xF800) == 0xF000
                                || (h0 & 0xF800) == 0xF800;
                            if is_32bit && off + 4 <= slice.len() {
                                if (h0 & 0xF800) == 0xF000 {
                                    let h1 = read_u16(slice, off + 2, elf.is_le).unwrap_or(0);
                                    if (h1 & 0xC000) == 0xC000 {
                                        let dec = decode_instruction_ex(
                                            Arch::Arm,
                                            va,
                                            &slice[off..],
                                            elf.is_le,
                                            true,
                                        );
                                        if dec.is_call {
                                            if let Some(target) = dec.branch_target {
                                                let norm = target & !1;
                                                if norm >= text_va
                                                    && norm < text_end_va
                                                    && !is_inside_covered(&covered, norm)
                                                    && list[..known_count]
                                                        .binary_search_by_key(&norm, |f| f.va)
                                                        .is_err()
                                                {
                                                    insert_l3(
                                                        &mut l3_extra,
                                                        norm,
                                                        FunctionSource::CallTarget,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                if is_prologue_bytes(
                                    Arch::Arm,
                                    elf.is_le,
                                    true,
                                    &slice[off..off + 4],
                                ) && !is_inside_covered(&covered, va)
                                    && list[..known_count]
                                        .binary_search_by_key(&va, |f| f.va)
                                        .is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                                off += 4;
                            } else {
                                if is_prologue_bytes(
                                    Arch::Arm,
                                    elf.is_le,
                                    true,
                                    &slice[off..off + 2],
                                ) && !is_inside_covered(&covered, va)
                                    && list[..known_count]
                                        .binary_search_by_key(&va, |f| f.va)
                                        .is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                                off += 2;
                            }
                        }
                    }
                    _ => {
                        scan_raw_insns(
                            elf.arch,
                            elf.is_le,
                            is_thumb,
                            slice,
                            reg_va,
                            |va, insn_id, raw| {
                                if is_prologue_bytes(elf.arch, elf.is_le, is_thumb, raw)
                                    && !is_inside_covered(&covered, va)
                                    && list[..known_count]
                                        .binary_search_by_key(&va, |f| f.va)
                                        .is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                                if is_potential_call_id(elf.arch, insn_id) {
                                    let dec = decode_instruction_ex(
                                        elf.arch, va, raw, elf.is_le, is_thumb,
                                    );
                                    if dec.is_call {
                                        if let Some(target) = dec.branch_target {
                                            if target >= text_va
                                                && target < text_end_va
                                                && !is_inside_covered(&covered, target)
                                                && list[..known_count]
                                                    .binary_search_by_key(&target, |f| f.va)
                                                    .is_err()
                                            {
                                                insert_l3(
                                                    &mut l3_extra,
                                                    target,
                                                    FunctionSource::CallTarget,
                                                );
                                            }
                                        }
                                    }
                                }
                                true
                            },
                        );
                    }
                }
            }
            if !l3_extra.is_empty() {
                list.extend(l3_extra.into_values());
                list.sort_unstable_by_key(|f| f.va);
            }
        }
    }

    // Layer 3b: seed from relocation / data-pointer targets.
    // RELATIVE/ABS64 addends pointing into.text are low-priority CallTarget
    // candidates, filtered by `covered` and by a prologue check at the
    // target (the data pointer itself corroborates a weak prologue shape).
    // Enumerated via RelocTable::relocated_value over pointer slots in
    // non-exec alloc PROGBITS sections — the raw qwords there are 0 in a
    // PIE, so the relocation table is the only source of the targets.
    if let Some((text_va, _, text_len)) = elf.text_range() {
        let text_end_va = text_va.saturating_add(text_len as u64);
        let relocs = elf.relocs(data);
        let mut seeds: Vec<u64> = Vec::new();
        // Only sections that can hold absolute code pointers are scanned:
        // RELATIVE relocs in this libUE4 live in.data.rel.ro (511k),.got
        // (58k),.data (4k) and.init_array (618) — none in.rodata,
        // .eh_frame or.eh_frame_hdr, so scanning those (~17 MB) would be
        // pure waste. Types: PROGBITS (1), INIT_ARRAY (14), FINI_ARRAY (15),
        // PREINIT_ARRAY (16).
        for sec in elf.sections.iter().filter(|s| {
            matches!(s.sh_type, 1 | 14 | 15 | 16)
                && (s.name == ".data"
                    || s.name.starts_with(".data.rel.ro")
                    || s.name.starts_with(".got")
                    || s.name == ".init_array"
                    || s.name == ".fini_array"
                    || s.name == ".preinit_array"
                    || s.name == ".ctors"
                    || s.name == ".dtors")
        }) {
            let Some(start) = usize::try_from(sec.offset).ok() else {
                continue;
            };
            let len = usize::try_from(sec.size).unwrap_or(0);
            let end = start.saturating_add(len).min(data.len());
            if start >= end {
                continue;
            }
            let step = if elf.is_64 { 8usize } else { 4usize };
            let mut off = start;
            while off + step <= end {
                let slot_va = sec.addr.wrapping_add((off - start) as u64);
                if let Some(target) = relocs.relocated_value(slot_va) {
                    if target >= text_va && target < text_end_va {
                        seeds.push(target);
                    }
                }
                off += step;
            }
        }
        seeds.sort_unstable();
        seeds.dedup();
        let mut new_seeds = Vec::new();
        for va in seeds {
            if is_inside_covered(&covered, va) {
                continue;
            }
            if list.binary_search_by_key(&va, |f| f.va).is_ok() {
                continue;
            }
            if !has_prologue_at(data, elf, va) {
                continue;
            }
            new_seeds.push(va);
        }
        for va in new_seeds {
            list.push(FunctionEntry {
                va,
                size: 0,
                sym_idx: SYNTHETIC_SYM,
                source: FunctionSource::CallTarget,
                is_named: false,
            });
        }
        list.sort_unstable_by(|a, b| {
            a.va.cmp(&b.va)
                .then(b.source.priority().cmp(&a.source.priority()))
        });
        list.dedup_by_key(|f| f.va);
    }

    // Fill missing function sizes using the next function boundary inside.text.
    // Cap raised to 1 MiB (the old 64 KiB cap truncated real
    // functions; 3 FDEs in libUE4 exceed 64 KiB). An L1/L2 entry is never cut
    // by a following L3 entry: its boundary is the next L1/L2 entry (or the
    // end of.text), and only size==0 entries are filled.
    for i in 0..list.len() {
        if list[i].size == 0 {
            let cur_va = list[i].va;
            let next_va = if list[i].source.priority() >= FunctionSource::Unwind.priority() {
                list[i + 1..]
                    .iter()
                    .find(|n| n.source.priority() >= FunctionSource::Unwind.priority())
                    .map(|n| n.va)
                    .unwrap_or(text_end_va.max(cur_va))
            } else {
                list.get(i + 1)
                    .map(|n| n.va)
                    .unwrap_or(text_end_va.max(cur_va))
            };
            let inferred = next_va.saturating_sub(cur_va);
            list[i].size = inferred.min(0x10_0000);
        }
    }
    list
}
