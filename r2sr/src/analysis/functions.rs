//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{
    decode_instruction_ex, fast_a64_branch_target, is_prologue_bytes, scan_raw_insns,
};
use crate::binary::elf::{read_u16, read_u32, Arch, ElfBinary, SymbolKind};
use std::collections::BTreeMap;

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
    pub name: String,
    pub source: FunctionSource,
    pub is_named: bool,
}

pub fn discover_functions(data: &[u8], elf: &ElfBinary) -> Vec<FunctionEntry> {
    let mut map: BTreeMap<u64, FunctionEntry> = BTreeMap::new();

    // Layer 1: Named symbols (STT_FUNC) and PLT stubs.
    for sym in &elf.symbols {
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
        insert_candidate(
            &mut map,
            FunctionEntry {
                va: norm_va,
                size: sym.size,
                name: sym.display_name.clone(),
                source,
                is_named: true,
            },
        );
    }

    // Layer 2: Compiler unwind tables (.eh_frame / .ARM.exidx).
    for unw in &elf.unwind_funcs {
        if unw.va == 0 {
            continue;
        }
        insert_candidate(
            &mut map,
            FunctionEntry {
                va: unw.va,
                size: unw.size,
                name: format!("sub_{:X}", unw.va),
                source: FunctionSource::Unwind,
                is_named: false,
            },
        );
    }

    // Merge covered intervals [va, va + size) from higher-priority Layer 1/2 entries
    // so Layer 3 never fabricates fake sub_XXXX functions inside known functions (bug a).
    let covered = build_covered_intervals(&map);

    // Layer 3: Linear sweep over executable .text for BL targets & standard prologues.
    let mut text_end_va = 0u64;
    if let Some((text_va, start_off, len)) = elf.text_range() {
        let end_off = start_off.saturating_add(len).min(data.len());
        text_end_va = text_va.saturating_add((end_off - start_off) as u64);
        for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
            let slice = &data[s_off..e_off];
            match elf.arch {
                Arch::AArch64 => {
                    let mut off = 0usize;
                    while off.checked_add(4).map(|e| e <= slice.len()).unwrap_or(false) {
                        let va = reg_va.wrapping_add(off as u64);
                        if let Ok(w) = read_u32(slice, off, elf.is_le) {
                            if let Some((target, true)) = fast_a64_branch_target(va, w) {
                                if target >= text_va
                                    && target < text_end_va
                                    && !is_inside_covered(&covered, target)
                                {
                                    insert_candidate(
                                        &mut map,
                                        FunctionEntry {
                                            va: target,
                                            size: 0,
                                            name: format!("sub_{target:X}"),
                                            source: FunctionSource::CallTarget,
                                            is_named: false,
                                        },
                                    );
                                }
                            }
                            if !is_inside_covered(&covered, va)
                                && is_prologue_bytes(Arch::AArch64, elf.is_le, false, &slice[off..off + 4])
                            {
                                insert_candidate(
                                    &mut map,
                                    FunctionEntry {
                                        va,
                                        size: 0,
                                        name: format!("sub_{va:X}"),
                                        source: FunctionSource::Prologue,
                                        is_named: false,
                                    },
                                );
                            }
                        }
                        off += 4;
                    }
                }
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
                                {
                                    insert_candidate(
                                        &mut map,
                                        FunctionEntry {
                                            va: norm,
                                            size: 0,
                                            name: format!("sub_{norm:X}"),
                                            source: FunctionSource::CallTarget,
                                            is_named: false,
                                        },
                                    );
                                }
                            }
                            if !is_inside_covered(&covered, va)
                                && is_prologue_bytes(Arch::Arm, elf.is_le, false, &slice[off..off + 4])
                            {
                                insert_candidate(
                                    &mut map,
                                    FunctionEntry {
                                        va,
                                        size: 0,
                                        name: format!("sub_{va:X}"),
                                        source: FunctionSource::Prologue,
                                        is_named: false,
                                    },
                                );
                            }
                        }
                        off += 4;
                    }
                }
                Arch::Arm => {
                    // Thumb mode (2B & 4B mixed instructions): prefilter BL/BLX & PUSH.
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
                                            {
                                                insert_candidate(
                                                    &mut map,
                                                    FunctionEntry {
                                                        va: norm,
                                                        size: 0,
                                                        name: format!("sub_{norm:X}"),
                                                        source: FunctionSource::CallTarget,
                                                        is_named: false,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            if !is_inside_covered(&covered, va)
                                && is_prologue_bytes(Arch::Arm, elf.is_le, true, &slice[off..off + 4])
                            {
                                insert_candidate(
                                    &mut map,
                                    FunctionEntry {
                                        va,
                                        size: 0,
                                        name: format!("sub_{va:X}"),
                                        source: FunctionSource::Prologue,
                                        is_named: false,
                                    },
                                );
                            }
                            off += 4;
                        } else {
                            if !is_inside_covered(&covered, va)
                                && is_prologue_bytes(Arch::Arm, elf.is_le, true, &slice[off..off + 2])
                            {
                                insert_candidate(
                                    &mut map,
                                    FunctionEntry {
                                        va,
                                        size: 0,
                                        name: format!("sub_{va:X}"),
                                        source: FunctionSource::Prologue,
                                        is_named: false,
                                    },
                                );
                            }
                            off += 2;
                        }
                    }
                }
                _ => {
                    // Other architectures: zero-String-alloc Capstone `detail=false` scan.
                    scan_raw_insns(elf.arch, elf.is_le, is_thumb, slice, reg_va, |va, insn_id, raw| {
                        if !is_inside_covered(&covered, va)
                            && is_prologue_bytes(elf.arch, elf.is_le, is_thumb, raw)
                        {
                            insert_candidate(
                                &mut map,
                                FunctionEntry {
                                    va,
                                    size: 0,
                                    name: format!("sub_{va:X}"),
                                    source: FunctionSource::Prologue,
                                    is_named: false,
                                },
                            );
                        }
                        if is_potential_call_id(elf.arch, insn_id) {
                            let dec = decode_instruction_ex(elf.arch, va, raw, elf.is_le, is_thumb);
                            if dec.is_call {
                                if let Some(target) = dec.branch_target {
                                    if target >= text_va
                                        && target < text_end_va
                                        && !is_inside_covered(&covered, target)
                                    {
                                        insert_candidate(
                                            &mut map,
                                            FunctionEntry {
                                                va: target,
                                                size: 0,
                                                name: format!("sub_{target:X}"),
                                                source: FunctionSource::CallTarget,
                                                is_named: false,
                                            },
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
    }

    let mut list: Vec<FunctionEntry> = map.into_values().collect();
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

fn build_covered_intervals(map: &BTreeMap<u64, FunctionEntry>) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = map
        .values()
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

fn insert_candidate(map: &mut BTreeMap<u64, FunctionEntry>, candidate: FunctionEntry) {
    match map.get_mut(&candidate.va) {
        Some(existing) => {
            if candidate.source.priority() > existing.source.priority() {
                let preserved_size = if candidate.size > 0 { candidate.size } else { existing.size };
                *existing = FunctionEntry {
                    size: preserved_size,
                    ..candidate
                };
            } else if existing.size == 0 && candidate.size > 0 {
                existing.size = candidate.size;
            }
        }
        None => {
            map.insert(candidate.va, candidate);
        }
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
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo};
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
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: HashMap::new(),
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
        let elf = ElfBinary {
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
            symbols: vec![crate::binary::elf::SymbolInfo {
                raw_name: "real_fn".to_string(),
                display_name: "real_fn".to_string(),
                va: 0x1000,
                size: 0x14,
                sym_type: 2,
                bind: 1,
                kind: SymbolKind::Export,
            }],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: HashMap::new(),
        };
        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].name, "real_fn");
    }
}
