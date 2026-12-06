//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{decode_instruction_ex, is_prologue_bytes, scan_raw_insns};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{
    demangle_raw_with_scratch, radix_sort_u64_pairs, read_u16, read_u32, Arch, ElfBinary,
    SymbolKind,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const SYNTHETIC_SYM: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionSource {
    Symbol,
    Plt,
    Unwind,
    CallTarget,
    Prologue,
}

impl FunctionSource {
    pub fn label(self) -> &'static str {
        match self {
            FunctionSource::Symbol => "SYM",
            FunctionSource::Plt => "PLT",
            FunctionSource::Unwind => "UNW",
            FunctionSource::CallTarget => "SUB",
            FunctionSource::Prologue => "PRO",
        }
    }

    fn priority(self) -> u8 {
        match self {
            FunctionSource::Symbol => 5,
            FunctionSource::Plt => 4,
            FunctionSource::Unwind => 3,
            FunctionSource::CallTarget => 2,
            FunctionSource::Prologue => 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FunctionEntry {
    pub va: u64,
    pub size: u64,
    pub sym_idx: u32,
    pub source: FunctionSource,
    pub is_named: bool,
}

impl FunctionEntry {
    #[inline]
    pub fn raw_bytes<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Option<&'a [u8]> {
        if self.sym_idx == SYNTHETIC_SYM {
            None
        } else {
            elf.symbols
                .get(self.sym_idx as usize)
                .map(|s| elf.sym_raw_bytes(data, s))
        }
    }

    pub fn raw_name<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Option<Cow<'a, str>> {
        if self.sym_idx == SYNTHETIC_SYM {
            None
        } else {
            elf.symbols
                .get(self.sym_idx as usize)
                .map(|s| elf.sym_raw_name(data, s))
        }
    }

    pub fn display_name(
        &self,
        data: &[u8],
        elf: &ElfBinary,
        scratch: &mut DemangleScratch,
    ) -> String {
        if let Some(raw) = self.raw_name(data, elf) {
            match raw {
                Cow::Borrowed(s) => demangle_raw_with_scratch(s, scratch).into_owned(),
                Cow::Owned(s) => demangle_raw_with_scratch(&s, scratch).into_owned(),
            }
        } else {
            format!("sub_{:X}", self.va)
        }
    }

    pub fn name_cow<'a>(
        &'a self,
        data: &'a [u8],
        elf: &'a ElfBinary,
        scratch: &mut DemangleScratch,
    ) -> Cow<'a, str> {
        if let Some(raw) = self.raw_name(data, elf) {
            match raw {
                Cow::Borrowed(s) => demangle_raw_with_scratch(s, scratch),
                Cow::Owned(s) => Cow::Owned(demangle_raw_with_scratch(&s, scratch).into_owned()),
            }
        } else {
            Cow::Owned(format!("sub_{:X}", self.va))
        }
    }
}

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

#[allow(clippy::too_many_arguments)]
fn scan_a64_l3_chunk(
    slice: &[u8],
    reg_va: u64,
    text_va: u64,
    text_end_va: u64,
    is_le: bool,
    covered: &[(u64, u64)],
    call_bits: &[AtomicU64],
    pro_vas: &mut Vec<u64>,
    weak_pro_vas: &mut Vec<u64>,
) {
    for (idx, chunk) in slice.as_chunks::<4>().0.iter().enumerate() {
        let w = if is_le {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let va = reg_va.wrapping_add((idx * 4) as u64);

        // BL (0x25) and unconditional B (0x05) targets are call / tail-call
        // candidates (5,646 4-byte `b` thunks in libUE4).
        // B.cond only when its target lies outside every known function (a
        // branch inside a known function is control flow, not a call); the
        // covered-interval filter applied when the bits are harvested drops
        // in-function targets for all three kinds anyway.
        let mut target: Option<u64> = None;
        if (w >> 26) == 0x25 || (w >> 26) == 0x05 {
            let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
            target = Some((va as i64).wrapping_add((imm26 as i64) * 4) as u64);
        } else if (w & 0xFF00_0010) == 0x5400_0000 {
            let imm19 = ((((w >> 5) & 0x7_FFFF) as i32) << 13) >> 13;
            let t = (va as i64).wrapping_add((imm19 as i64) * 4) as u64;
            if !is_inside_covered(covered, t) {
                target = Some(t);
            }
        }
        if let Some(target) = target {
            if target >= text_va && target < text_end_va {
                let delta = target - text_va;
                if (delta & 3) == 0 {
                    let bit_idx = (delta >> 2) as usize;
                    let word_idx = bit_idx >> 6;
                    if let Some(slot) = call_bits.get(word_idx) {
                        let mask = 1u64 << (bit_idx & 63);
                        if (slot.load(Ordering::Relaxed) & mask) == 0 {
                            slot.fetch_or(mask, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        // Check prologue shape (fast bitwise check first, before the binary
        // search on `covered`). Strong shapes are recorded directly; weak
        // shapes need corroboration — a following `stp`
        // within 1-2 instructions here, or being a BL/B target (promoted by
        // the caller from `weak_pro_vas` via `call_bits`). A bare `sub sp`
        // Is additionally corroborated by sitting on a
        // 16-byte boundary: real function entries are 16-byte aligned far
        // more often than a mid-function stack adjustment is.
        match prologue_class(w) {
            PrologueClass::Strong => {
                if !is_inside_covered(covered, va) {
                    pro_vas.push(va);
                }
            }
            PrologueClass::Weak => {
                if !is_inside_covered(covered, va) {
                    let corroborated = weak_prologue_corroborated(slice, idx, is_le)
                        || (is_bare_sub_sp_word(w) && va.is_multiple_of(16));
                    if corroborated {
                        pro_vas.push(va);
                    } else {
                        weak_pro_vas.push(va);
                    }
                }
            }
            PrologueClass::None => {}
        }
    }
}

/// Prologue-word classification for AArch64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrologueClass {
    None,
    /// `stp x29,x30,[sp,#-imm]!` or BTI/PAC words. (A bare `sub sp` is
    /// deliberately NOT strong: 53,891 `sub sp` words in `.text`, most
    /// of them mid-function stack adjustments.)
    Strong,
    /// Any other `stp [sp,#-imm]!` register pair, `str x30,[sp,#-imm]!`,
    /// or a bare `sub sp,sp,#imm`. Needs corroboration (a following `stp`
    /// within 1-2 instructions, being a BL/B target, or — for `sub sp`
    /// only — sitting on a 16-byte boundary).
    Weak,
}

fn prologue_class(w: u32) -> PrologueClass {
    if is_a64_prologue_word(w) {
        return PrologueClass::Strong;
    }
    // Bare `sub sp,sp,#imm` : a stack adjustment on its own
    // is not a prologue — it is only a WEAK candidate, corroborated by a
    // following frame `stp`, a BL/B target, or 16-byte alignment.
    if is_bare_sub_sp_word(w) {
        return PrologueClass::Weak;
    }
    // Any-pair `stp [sp,#-imm]!`: STP 64-bit pre-index opcode with Rn == SP
    // (x31) and a negative immediate (the stack grows down). :
    // 0xa9be6ffc = `stp x28,x27,[sp,#-32]!` at 0x55AD394 in libUE4.
    if (w & 0xFFC0_0000) == 0xA980_0000 && (w >> 5) & 31 == 31 && (w & 0x0020_0000) != 0 {
        return PrologueClass::Weak;
    }
    // `str x30,[sp,#-imm]!`: STR 64-bit pre-index, Rn == SP, Rt == x30, and
    // a negative immediate. : 0xF81F0FFE in libUE4. (The mask
    // clears the imm9 field, so the comparison value has it cleared too.)
    if (w & 0xFFE0_03FF) == 0xF800_03FE && (w & 0x0010_0000) != 0 {
        return PrologueClass::Weak;
    }
    PrologueClass::None
}

/// Any 64-bit `stp` (pre-index, signed-offset, or post-index) with Rn == SP.
fn is_a64_stp_sp_word(w: u32) -> bool {
    matches!(w & 0xFFC0_0000, 0xA980_0000 | 0xA900_0000 | 0xA8C0_0000) && (w >> 5) & 31 == 31
}

/// Corroboration for a weak prologue: another `stp` with SP as base within
/// the next 1-2 instructions (e.g. `stp x28,x30,[sp,#-32]!` followed by
/// `stp x29,x30,[sp,#16]`).
fn weak_prologue_corroborated(slice: &[u8], idx: usize, is_le: bool) -> bool {
    for k in 1..=2usize {
        let off = (idx + k) * 4;
        if off + 4 > slice.len() {
            break;
        }
        let w = if is_le {
            u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
        } else {
            u32::from_be_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
        };
        if is_a64_stp_sp_word(w) {
            return true;
        }
    }
    false
}

/// True when the word(s) at `va` look like a function prologue. Used by
/// relocation seeding, where the data pointer itself is the
/// corroboration for a weak shape, so strong and weak shapes are both
/// accepted without a further look-ahead.
fn has_prologue_at(data: &[u8], elf: &ElfBinary, va: u64) -> bool {
    let Some(off) = elf.va_to_offset(va) else {
        return false;
    };
    if elf.arch == Arch::AArch64 {
        let Ok(w) = read_u32(data, off, elf.is_le) else {
            return false;
        };
        prologue_class(w) != PrologueClass::None
    } else {
        data.get(off..off + 4)
            .map(|b| is_prologue_bytes(elf.arch, elf.is_le, false, b))
            .unwrap_or(false)
    }
}

#[inline]
fn is_a64_prologue_word(w: u32) -> bool {
    (w & 0xFFC0_7FFF) == 0xA980_7BFD
        || w == 0xD503_233F
        || w == 0xD503_237F
        || w == 0xD503_245F
        || w == 0xD503_24DF
}

/// Bare `sub sp,sp,#imm` (64-bit SUB immediate, Rd == Rn == SP).
/// Classified `Weak`, never `Strong`.
#[inline]
fn is_bare_sub_sp_word(w: u32) -> bool {
    (w & 0xFF80_03FF) == 0xD100_03FF
}

fn insert_l3(extra: &mut HashMap<u64, FunctionEntry>, va: u64, source: FunctionSource) {
    match extra.get_mut(&va) {
        Some(existing) => {
            if source.priority() > existing.source.priority() {
                existing.source = source;
            }
        }
        None => {
            extra.insert(
                va,
                FunctionEntry {
                    va,
                    size: 0,
                    sym_idx: SYNTHETIC_SYM,
                    source,
                    is_named: false,
                },
            );
        }
    }
}

fn build_covered_intervals(list: &[FunctionEntry]) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = list
        .iter()
        .filter(|f| f.size > 0 && f.source.priority() >= FunctionSource::Unwind.priority())
        .map(|f| (f.va, f.va.saturating_add(f.size)))
        .collect();
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn is_inside_covered(covered: &[(u64, u64)], va: u64) -> bool {
    let idx = covered.partition_point(|&(s, _)| s <= va);
    if idx == 0 {
        return false;
    }
    let (s, e) = covered[idx - 1];
    va > s && va < e
}

fn fast_arm_a32_bl(va: u64, w: u32) -> Option<u64> {
    let cond = w >> 28;
    if cond != 0xF && (w & 0x0F00_0000) == 0x0B00_0000 {
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        return Some((va as i64).wrapping_add(8 + (imm24 as i64) * 4) as u64);
    }
    if (w & 0xFE00_0000) == 0xFA00_0000 {
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let h = ((w >> 24) & 1) as i64;
        return Some((va as i64).wrapping_add(8 + (imm24 as i64) * 4 + h * 2) as u64);
    }
    None
}

fn is_potential_call_id(arch: Arch, insn_id: u32) -> bool {
    match arch {
        Arch::X86 | Arch::X86_64 => insn_id == capstone::arch::x86::X86Insn::X86_INS_CALL as u32,
        Arch::RiscV32 | Arch::RiscV64 => {
            insn_id == capstone::arch::riscv::RiscVInsn::RISCV_INS_JAL as u32
                || insn_id == capstone::arch::riscv::RiscVInsn::RISCV_INS_C_JAL as u32
        }
        Arch::Mips32 | Arch::Mips64 => {
            insn_id == capstone::arch::mips::MipsInsn::MIPS_INS_JAL as u32
                || insn_id == capstone::arch::mips::MipsInsn::MIPS_INS_BAL as u32
        }
        Arch::Ppc32 | Arch::Ppc64 => {
            insn_id == capstone::arch::ppc::PpcInsn::PPC_INS_BL as u32
                || insn_id == capstone::arch::ppc::PpcInsn::PPC_INS_BCL as u32
        }
        _ => false,
    }
}

pub fn find_containing_function(funcs: &[FunctionEntry], va: u64) -> Option<&FunctionEntry> {
    if funcs.is_empty() {
        return None;
    }
    let idx = funcs.partition_point(|f| f.va <= va);
    if idx == 0 {
        return None;
    }
    let f = &funcs[idx - 1];
    if f.va == va || (f.size > 0 && va < f.va.saturating_add(f.size)) {
        Some(f)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, RelocTable, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn discovers_call_target_and_prologue_in_stripped_a64() {
        // 0x1000: STP X29, X30, [SP, #-16]!
        // 0x1004: BL 0x1010 (delta +0xC -> imm = 3 -> 0x94000003)
        // 0x1008: RET
        // 0x100C: NOP
        // 0x1010: RET
        let words = [
            0xA9BF_7BFDu32,
            0x9400_0003,
            0xD65F_03C0,
            0xD503_201F,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(find_containing_function(&funcs, 0x1004).unwrap().va, 0x1000);
    }

    #[test]
    fn discovers_b_tail_call_and_bcond_targets() {
        // Unconditional `b` targets are tail-call candidates,
        // and `b.cond` targets outside any known function are too.
        // 0x1000: B 0x1010 (0x14000004); 0x1020: B.EQ 0x1030 (0x54000080).
        let words = [
            0x1400_0004u32,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0x5400_0080,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1010);
        assert_eq!(funcs[0].source, FunctionSource::CallTarget);
        assert_eq!(funcs[1].va, 0x1030);
        assert_eq!(funcs[1].source, FunctionSource::CallTarget);
    }

    #[test]
    fn discovers_any_pair_stp_prologue() {
        // 0x55AD394 in libUE4 starts with
        // `stp x28,x27,[sp,#-32]!` (0xa9be6ffc) followed by
        // `stp x29,x30,[sp,#16]` (0xa9017bfd) — a valid prologue with a
        // register pair other than x29/x30.
        let words = [0xA9BE_6FFCu32, 0xA901_7BFD, 0xD65F_03C0];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
    }

    #[test]
    fn discovers_str_x30_prologue() {
        // `str x30,[sp,#-16]!` (0xF81F0FFE) is a weak prologue
        // on its own (no following `stp`, no BL target), so Layer 3 alone
        // must not invent it — but it is still a prologue shape.
        assert_eq!(prologue_class(0xF81F_0FFE), PrologueClass::Weak);
        assert_eq!(prologue_class(0xA9BE_6FFC), PrologueClass::Weak);
        assert_eq!(prologue_class(0xA9BF_7BFD), PrologueClass::Strong);
        assert_eq!(prologue_class(0xD65F_03C0), PrologueClass::None);
        // A bare `sub sp,sp,#imm` is Weak, never Strong.
        assert_eq!(prologue_class(0xD100_C3FF), PrologueClass::Weak);
        assert!(is_bare_sub_sp_word(0xD100_C3FF));
        assert!(!is_bare_sub_sp_word(0xA9BF_7BFD));
    }

    /// Minimal stripped AArch64 ELF: `words` as `.text` at 0x1000, no symbols.
    fn stripped_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary) {
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        (bytes, elf)
    }

    #[test]
    fn bare_sub_sp_mid_function_is_not_a_function() {
        // A bare `sub sp,sp,#0x30` in the middle of nowhere —
        // 8-byte aligned, not followed by a frame `stp`, not a BL target —
        // must not invent a function. Only the real `stp x29,x30` entry
        // at 0x1000 is found.
        let words = [
            0xA9BF_7BFDu32, // 0x1000: stp x29,x30,[sp,#-16]!
            0xD65F_03C0,    // 0x1004: ret
            0xD100_C3FF,    // 0x1008: sub sp,sp,#0x30 (mid-gap, 8-aligned)
            0xD503_201F,    // 0x100C: nop
            0xD65F_03C0,    // 0x1010: ret
        ];
        let (bytes, elf) = stripped_a64_elf(&words);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
    }

    #[test]
    fn bare_sub_sp_with_corroboration_is_a_function() {
        // The same bare `sub sp` IS a function entry when
        // corroborated — by a following frame `stp` (0x1000, the
        // AMan::AddMoney shape), by 16-byte alignment (0x1010), or by
        // being a BL target (0x1034).
        let words = [
            0xD100_C3FF, // 0x1000: sub sp,sp,#0x30
            0xA901_7BFD, // 0x1004: stp x29,x30,[sp,#0x20] (corroborates)
            0xD65F_03C0, // 0x1008: ret
            0xD503_201F, // 0x100C: nop
            0xD100_83FF, // 0x1010: sub sp,sp,#0x20 (16-byte aligned)
            0xD65F_03C0, // 0x1014: ret
            0xD503_201F, // 0x1018: nop
            0xD503_201F, // 0x101C: nop
            0x9400_0005, // 0x1020: bl 0x1034
            0xD65F_03C0, // 0x1024: ret
            0xD503_201F, // 0x1028: nop
            0xD503_201F, // 0x102C: nop
            0xD503_201F, // 0x1030: nop
            0xD100_43FF, // 0x1034: sub sp,sp,#0x10 (BL target)
            0xD65F_03C0, // 0x1038: ret
        ];
        let (bytes, elf) = stripped_a64_elf(&words);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].source, FunctionSource::Prologue);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(funcs[1].source, FunctionSource::Prologue);
        assert_eq!(funcs[2].va, 0x1034);
        // 0x1034 is reached as a BL target first, so it is recorded as a
        // call target; the weak-prologue corroboration agrees with it.
        assert_eq!(funcs[2].source, FunctionSource::CallTarget);
    }

    #[test]
    fn bare_sub_sp_prologues_on_fixture_are_corroborated() {
        // Every Layer-3 Prologue entry in the
        // real libUE4.so whose first word is a bare `sub sp` must satisfy
        // at least one corroboration — a frame `stp` within 1-2
        // instructions, a BL/B target, or 16-byte alignment. A bare
        // `sub sp` with none of these is a mid-function stack adjustment,
        // not a function entry.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let funcs = discover_functions(&data, &elf);
        let Some((text_va, text_off, text_len)) = elf.text_range() else {
            return;
        };
        // BL/B/B.cond targets over.text (same decoding as scan_a64_l3_chunk).
        let mut targets = std::collections::HashSet::new();
        let text_end = text_off.saturating_add(text_len).min(data.len());
        let text = &data[text_off..text_end];
        for (idx, chunk) in text.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let va = text_va.wrapping_add((idx * 4) as u64);
            let t = if (w >> 26) == 0x25 || (w >> 26) == 0x05 {
                let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
                Some((va as i64).wrapping_add((imm26 as i64) * 4) as u64)
            } else if (w & 0xFF00_0010) == 0x5400_0000 {
                let imm19 = ((((w >> 5) & 0x7_FFFF) as i32) << 13) >> 13;
                Some((va as i64).wrapping_add((imm19 as i64) * 4) as u64)
            } else {
                None
            };
            if let Some(t) = t {
                targets.insert(t);
            }
        }
        let mut checked = 0usize;
        let mut uncorroborated = Vec::new();
        for f in funcs
            .iter()
            .filter(|f| f.source == FunctionSource::Prologue)
        {
            let Some(off) = elf.va_to_offset(f.va) else {
                continue;
            };
            let Ok(w) = read_u32(&data, off, elf.is_le) else {
                continue;
            };
            if !is_bare_sub_sp_word(w) {
                continue;
            }
            checked += 1;
            let stp_follow = (1..=2).any(|k| {
                read_u32(&data, off + k * 4, elf.is_le)
                    .map(is_a64_stp_sp_word)
                    .unwrap_or(false)
            });
            if !(stp_follow || f.va.is_multiple_of(16) || targets.contains(&f.va)) {
                uncorroborated.push(f.va);
            }
        }
        eprintln!(
            "bare-sub-sp Prologue entries on fixture: {checked}, uncorroborated: {}",
            uncorroborated.len()
        );
        assert!(
            uncorroborated.is_empty(),
            "uncorroborated bare-sub-sp prologues: {:X?}",
            &uncorroborated[..uncorroborated.len().min(8)]
        );
    }

    #[test]
    fn seeds_functions_from_relocation_targets() {
        // A RELATIVE reloc addend pointing at 0x1010 seeds a
        // function there. 0x1010 starts with `str x30,[sp,#-16]!` — a weak
        // prologue with no following `stp` and no BL target, so Layer 3
        // alone does not discover it; the data pointer is the corroboration.
        let mut bytes = vec![0u8; 0x20];
        bytes[0x10..0x14].copy_from_slice(&0xF81F_0FFEu32.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
        // Bytes 0x18..0x20 are the `.data.rel.ro` slot itself (raw qword 0,
        // as in a PIE — only the relocation addend carries the target).
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![
                SectionInfo {
                    name: ".text".to_string(),
                    sh_type: 1,
                    flags: 6,
                    addr: 0x1000,
                    offset: 0,
                    size: 0x18,
                    entsize: 0,
                    link: 0,
                },
                SectionInfo {
                    name: ".data.rel.ro".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x8000,
                    offset: 0x18,
                    size: 8,
                    entsize: 0,
                    link: 0,
                },
            ],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::from_pairs(vec![(0x1010, 0x8000)]),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].va, 0x1010);
        assert_eq!(funcs[0].source, FunctionSource::CallTarget);
    }

    #[test]
    fn function_size_not_capped_at_64kib_and_l3_does_not_cut_l1() {
        // A 128 KiB function keeps its full size, and an L3
        // prologue found inside it (0x1080) does not cut the L1 entry.
        let mut elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: false,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: 0x1F000,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: 0x1F000,
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let s0 = elf.make_owned_symbol("big_fn", 0x1000, 0, 2, 1, SymbolKind::Export);
        let s1 = elf.make_owned_symbol("next_fn", 0x20000, 0x10, 2, 1, SymbolKind::Export);
        elf.symbols.push(s0);
        elf.symbols.push(s1);
        let mut bytes = vec![0u8; 0x1F000];
        bytes[0x80..0x84].copy_from_slice(&0xA9BF_7BFDu32.to_le_bytes());
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 3);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[0].size, 0x1F000);
        assert_eq!(funcs[1].va, 0x1080);
        assert_eq!(funcs[1].source, FunctionSource::Prologue);
        assert_eq!(funcs[2].va, 0x20000);

        // Layer 1 alone: a >64 KiB gap between two symbols is not truncated.
        let l1 = discover_layer1_functions(&elf);
        assert_eq!(l1[0].size, 0x1F000);
    }

    #[test]
    fn suppresses_layer3_false_positives_inside_known_functions() {
        // Known symbol fn `real_fn` covers 0x1000..0x1014.
        // At 0x1008 inside `real_fn`, there is an inline `STP X29, X30, [SP, #-16]!` prologue pattern
        // AND a `BL 0x100C` call into middle of `real_fn`. Neither must produce fake `sub_1008`/`sub_100C`.
        let words = [
            0xA9BF_7BFDu32,
            0x9400_0002,
            0xA9BF_7BFDu32,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: false,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let sym = elf.make_owned_symbol("real_fn", 0x1000, 0x14, 2, 1, SymbolKind::Export);
        elf.symbols.push(sym);
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].raw_name(&bytes, &elf).as_deref(), Some("real_fn"));
    }
}
