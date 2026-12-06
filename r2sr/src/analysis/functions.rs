//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{scan_instructions, DecodedInsn};
use crate::binary::elf::{read_u32, Arch, ElfBinary, SymbolKind};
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
        insert_candidate(
            &mut map,
            FunctionEntry {
                va: sym.va & !1,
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

    // Layer 3: Linear sweep over executable .text for BL targets & standard prologues.
    let mut text_end_va = 0u64;
    if let Some((text_va, start_off, len)) = elf.text_range() {
        let end_off = start_off.saturating_add(len).min(data.len());
        text_end_va = text_va.saturating_add((end_off - start_off) as u64);
        for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
            let slice = &data[s_off..e_off];
            scan_instructions(elf.arch, elf.is_le, is_thumb, slice, reg_va, |dec| {
                if dec.is_call {
                    if let Some(target) = dec.branch_target {
                        let norm = if elf.arch == Arch::Arm { target & !1 } else { target };
                        if norm >= text_va && norm < text_end_va {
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
                if is_basic_prologue(elf.arch, elf.is_le, is_thumb, dec) {
                    insert_candidate(
                        &mut map,
                        FunctionEntry {
                            va: dec.va,
                            size: 0,
                            name: format!("sub_{:X}", dec.va),
                            source: FunctionSource::Prologue,
                            is_named: false,
                        },
                    );
                }
                true
            });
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

fn is_basic_prologue(arch: Arch, is_le: bool, is_thumb: bool, dec: &DecodedInsn) -> bool {
    match arch {
        Arch::AArch64 if dec.len == 4 => {
            if let Ok(w) = read_u32(&dec.raw, 0, is_le) {
                (w & 0xFFC0_7FFF) == 0xA980_7BFD || (w & 0xFFFF_FC1F) == 0xD100_03FF
            } else {
                false
            }
        }
        Arch::Arm if !is_thumb && dec.len == 4 => {
            if let Ok(w) = read_u32(&dec.raw, 0, is_le) {
                (w & 0xFFFF_0000) == 0xE92D_0000 && (w & 0x4000) != 0
            } else {
                false
            }
        }
        Arch::Arm if is_thumb => {
            dec.mnemonic == "push" && dec.operands.contains("lr")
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
        };

        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(find_containing_function(&funcs, 0x1004).unwrap().va, 0x1000);
    }
}
