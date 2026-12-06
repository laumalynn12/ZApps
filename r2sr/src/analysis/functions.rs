//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{decode_instruction_ex, is_prologue_bytes, scan_raw_insns};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{demangle_raw_with_scratch, read_u16, read_u32, Arch, ElfBinary, SymbolKind};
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
        let norm_va = if elf.arch == Arch::Arm { sym.va & !1 } else { sym.va };
        list.push(FunctionEntry {
            va: norm_va,
            size: sym.size,
            sym_idx: idx as u32,
            source,
            is_named: true,
        });
    }
    list.sort_unstable_by(|a, b| {
        a.va.cmp(&b.va)
            .then(b.source.priority().cmp(&a.source.priority()))
            .then(b.size.cmp(&a.size))
    });
    list.dedup_by(|b, a| {
        if a.va == b.va {
            if a.size == 0 && b.size > 0 {
                a.size = b.size;
            }
            true
        } else {
            false
        }
    });
    for i in 0..list.len() {
        if list[i].size == 0 {
            let cur_va = list[i].va;
            let next_va = list
                .get(i + 1)
                .map(|n| n.va)
                .unwrap_or(text_end_va.max(cur_va));
            list[i].size = next_va.saturating_sub(cur_va).min(0x10_000);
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
        let norm_va = if elf.arch == Arch::Arm { sym.va & !1 } else { sym.va };
        entries.push(FunctionEntry {
            va: norm_va,
            size: sym.size,
            sym_idx: idx as u32,
            source,
            is_named: true,
        });
    }

    // Layer 2: Compiler unwind tables (.eh_frame / .ARM.exidx) + .init/.init_array constructors.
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

    // Layer 3: Linear sweep over executable .text for BL targets & standard prologues.
    let mut text_end_va = 0u64;
    if let Some((text_va, start_off, len)) = elf.text_range() {
        let end_off = start_off.saturating_add(len).min(data.len());
        text_end_va = text_va.saturating_add((end_off - start_off) as u64);

        if elf.arch == Arch::AArch64 {
            let total_words = end_off.saturating_sub(start_off) / 4;
            let bitset_len = total_words.div_ceil(64);
            let call_bits: Vec<AtomicU64> = (0..bitset_len).map(|_| AtomicU64::new(0)).collect();
            let mut pro_vas: Vec<u64> = Vec::new();
            let is_le = elf.is_le;
            let n_threads = if end_off.saturating_sub(start_off) >= 512 * 1024 {
                std::thread::available_parallelism().map(|n| n.get().clamp(1, 4)).unwrap_or(1)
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
                    );
                } else {
                    const BATCH_WORDS: usize = 16_384; // 64 KiB work-stealing units for big.LITTLE balance
                    let next_word = AtomicUsize::new(0);
                    let chunk_pros: Vec<Vec<u64>> = std::thread::scope(|scope| {
                        let cb = &call_bits;
                        let cov = &covered;
                        let cursor = &next_word;
                        let mut handles = Vec::with_capacity(n_threads);
                        for _ in 0..n_threads {
                            handles.push(scope.spawn(move || {
                                let mut local_pro = Vec::new();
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
                                    );
                                }
                                local_pro
                            }));
                        }
                        handles.into_iter().map(|h| h.join().unwrap()).collect()
                    });
                    for p in chunk_pros {
                        pro_vas.extend(p);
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
                        && list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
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
                if list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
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
                        while off.checked_add(4).map(|e| e <= slice.len()).unwrap_or(false) {
                            let va = reg_va.wrapping_add(off as u64);
                            if let Ok(w) = read_u32(slice, off, elf.is_le) {
                                if let Some(target) = fast_arm_a32_bl(va, w) {
                                    let norm = target & !1;
                                    if norm >= text_va
                                        && norm < text_end_va
                                        && !is_inside_covered(&covered, norm)
                                        && list[..known_count].binary_search_by_key(&norm, |f| f.va).is_err()
                                    {
                                        insert_l3(
                                            &mut l3_extra,
                                            norm,
                                            FunctionSource::CallTarget,
                                        );
                                    }
                                }
                                if is_prologue_bytes(Arch::Arm, elf.is_le, false, &slice[off..off + 4])
                                    && !is_inside_covered(&covered, va)
                                    && list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                            }
                            off += 4;
                        }
                    }
                    Arch::Arm => {
                        let mut off = 0usize;
                        while off.checked_add(2).map(|e| e <= slice.len()).unwrap_or(false) {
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
                                if is_prologue_bytes(Arch::Arm, elf.is_le, true, &slice[off..off + 4])
                                    && !is_inside_covered(&covered, va)
                                    && list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                                off += 4;
                            } else {
                                if is_prologue_bytes(Arch::Arm, elf.is_le, true, &slice[off..off + 2])
                                    && !is_inside_covered(&covered, va)
                                    && list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
                                {
                                    insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                                }
                                off += 2;
                            }
                        }
                    }
                    _ => {
                        scan_raw_insns(elf.arch, elf.is_le, is_thumb, slice, reg_va, |va, insn_id, raw| {
                            if is_prologue_bytes(elf.arch, elf.is_le, is_thumb, raw)
                                && !is_inside_covered(&covered, va)
                                && list[..known_count].binary_search_by_key(&va, |f| f.va).is_err()
                            {
                                insert_l3(&mut l3_extra, va, FunctionSource::Prologue);
                            }
                            if is_potential_call_id(elf.arch, insn_id) {
                                let dec = decode_instruction_ex(elf.arch, va, raw, elf.is_le, is_thumb);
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
                        });
                    }
                }
            }
            if !l3_extra.is_empty() {
                list.extend(l3_extra.into_values());
                list.sort_unstable_by_key(|f| f.va);
            }
        }
    }

    // Fill missing function sizes using the next function boundary inside .text.
    for i in 0..list.len() {
        if list[i].size == 0 {
            let cur_va = list[i].va;
            let next_va = list
                .get(i + 1)
                .map(|n| n.va)
                .unwrap_or(text_end_va.max(cur_va));
            let inferred = next_va.saturating_sub(cur_va);
            list[i].size = inferred.min(0x10_000);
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
) {
    for (idx, chunk) in slice.chunks_exact(4).enumerate() {
        let w = if is_le {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let va = reg_va.wrapping_add((idx * 4) as u64);

        if (w >> 26) == 0x25 {
            let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
            let target = (va as i64).wrapping_add((imm26 as i64) * 4) as u64;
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

        // Check fast bitwise prologue FIRST before binary search on `covered`.
        if is_a64_prologue_word(w) && !is_inside_covered(covered, va) {
            pro_vas.push(va);
        }
    }
}

#[inline]
fn is_a64_prologue_word(w: u32) -> bool {
    (w & 0xFFC0_7FFF) == 0xA980_7BFD
        || w == 0xD503_233F
        || w == 0xD503_237F
        || w == 0xD503_245F
        || w == 0xD503_24DF
        || (w & 0xFF80_03FF) == 0xD100_03FF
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
        let words = [0xA9BF_7BFDu32, 0x9400_0003, 0xD65F_03C0, 0xD503_201F, 0xD65F_03C0];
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
    fn suppresses_layer3_false_positives_inside_known_functions() {
        // Known symbol fn `real_fn` covers 0x1000..0x1014.
        // At 0x1008 inside `real_fn`, there is an inline `STP X29, X30, [SP, #-16]!` prologue pattern
        // AND a `BL 0x100C` call into middle of `real_fn`. Neither must produce fake `sub_1008`/`sub_100C`.
        let words = [0xA9BF_7BFDu32, 0x9400_0002, 0xA9BF_7BFDu32, 0xD65F_03C0, 0xD65F_03C0];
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
