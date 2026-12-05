//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{arm32, arm64};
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
        let mut off = start_off;
        while off + 4 <= end_off {
            let va = text_va + (off - start_off) as u64;
            let w = read_u32(data, off).unwrap_or(0);
            match elf.arch {
                Arch::AArch64 => {
                    if let Some(target) = arm64::fast_a64_bl_target(va, w) {
                        if target >= text_va && target < text_end_va {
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
                    if arm64::is_a64_prologue(w) {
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
                Arch::Arm32 => {
                    if let Some((target, true)) = arm32::fast_a32_branch_target(va, w) {
                        if target >= text_va && target < text_end_va {
                            insert_candidate(
                                &mut map,
                                FunctionEntry {
                                    va: target & !1,
                                    size: 0,
                                    name: format!("sub_{:X}", target & !1),
                                    source: FunctionSource::CallTarget,
                                    is_named: false,
                                },
                            );
                        }
                    }
                    if arm32::is_a32_prologue(w) {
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
                _ => break,
            }
            off += 4;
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
        };

        let funcs = discover_functions(&bytes, &elf);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].va, 0x1000);
        assert_eq!(funcs[1].va, 0x1010);
        assert_eq!(find_containing_function(&funcs, 0x1004).unwrap().va, 0x1000);
    }
}
