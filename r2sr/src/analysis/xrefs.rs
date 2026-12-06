//! Bitwise zero-alloc Xref scanner (Called By / Xrefs To) and per-function flow analyzer (Calls To / Data Refs).

use crate::arch::{decode_instruction_ex, scan_instructions};
use crate::binary::elf::{read_u32, Arch, ArmMode, ElfBinary};
use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct XrefRecord {
    pub site_va: u64,
    pub target_va: u64,
    pub label: String,
    pub op: String,
    pub kind: &'static str,
}

#[derive(Debug, Clone)]
pub struct FunctionFlow {
    pub func_name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub callees: Vec<XrefRecord>,
    pub data_refs: Vec<XrefRecord>,
}

const MAX_XREF_HITS: usize = 500;
const ADRP_WINDOW_INSNS: usize = 16;

pub fn find_xrefs_to(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
) -> (Vec<XrefRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let Some((text_va, start_off, len)) = elf.text_range() else {
        return (out, 0);
    };
    let end_off = start_off.saturating_add(len).min(data.len());
    let norm_target = if elf.arch == Arch::Arm { target_va & !1 } else { target_va };
    let target_page = target_va & !0xFFF;

    for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
        let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut insn_idx = 0usize;
        scan_instructions(elf.arch, elf.is_le, is_thumb, &data[s_off..e_off], reg_va, |dec| {
            let va = dec.va;

            if let Some(bt) = dec.branch_target {
                let norm_bt = if elf.arch == Arch::Arm { bt & !1 } else { bt };
                if norm_bt == norm_target {
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(
                            funcs,
                            va,
                            target_va,
                            if dec.is_call { "CALL" } else { "JUMP" },
                            "CODE",
                        ));
                    }
                }
            }

            if let Some((rd, page)) = dec.adrp_reg {
                adrp_pages[(rd & 31) as usize] = Some((page, insn_idx));
            } else if let Some((_, rn, imm)) = dec.add_imm_pair {
                if let Some((page, aidx)) = adrp_pages[(rn & 31) as usize] {
                    if insn_idx - aidx <= ADRP_WINDOW_INSNS
                        && page == target_page
                        && (page as i64).wrapping_add(imm) as u64 == target_va
                    {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(funcs, va, target_va, "ADRP+ADD", "DATA"));
                        }
                    }
                }
            } else if let Some((rn, imm)) = dec.mem_base_imm {
                if let Some((page, aidx)) = adrp_pages[(rn & 31) as usize] {
                    if insn_idx - aidx <= ADRP_WINDOW_INSNS
                        && page == target_page
                        && (page as i64).wrapping_add(imm) as u64 == target_va
                    {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(funcs, va, target_va, "ADRP+MEM", "DATA"));
                        }
                    }
                }
            }

            if let Some(lit) = dec.literal_va {
                let mut matched_tag: Option<&'static str> = None;
                if lit == target_va {
                    matched_tag = Some(if matches!(elf.arch, Arch::X86 | Arch::X86_64) {
                        "RIP-REL"
                    } else {
                        "ADR"
                    });
                } else if elf.arch == Arch::Arm {
                    if let Some(pool_off) = elf.va_to_offset(lit) {
                        if let Ok(ptr_val) = read_u32(data, pool_off, elf.is_le) {
                            if (ptr_val as u64) == target_va || (ptr_val as u64 & !1) == norm_target {
                                matched_tag = Some("LDR [PC]");
                            }
                        }
                    }
                }
                if let Some(tag) = matched_tag {
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(funcs, va, target_va, tag, "DATA"));
                    }
                }
            }

            insn_idx += 1;
            true
        });
    }

    (out, total)
}

pub fn inspect_function_flow(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    strings_by_va: &HashMap<u64, &StringEntry>,
    syms_by_va: &HashMap<u64, &str>,
    target_va: u64,
) -> FunctionFlow {
    let active = find_containing_function(funcs, target_va);
    let (func_name, start_va, size) = match active {
        Some(f) => (f.name.clone(), f.va, f.size.clamp(4, 0x4000)),
        None => (format!("loc_{target_va:X}"), target_va, 0x200),
    };
    let end_va = start_va.saturating_add(size);

    let mut callees = Vec::new();
    let mut data_refs = Vec::new();
    let mut seen_callees: HashSet<u64> = HashSet::new();
    let mut seen_data: HashSet<u64> = HashSet::new();

    let Some(start_off) = elf.va_to_offset(start_va) else {
        return FunctionFlow {
            func_name,
            start_va,
            end_va,
            callees,
            data_refs,
        };
    };

    let max_bytes = (size as usize).min(data.len().saturating_sub(start_off)).min(16 * 1024);
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut pos = 0usize;
    let mut idx = 0usize;

    while pos < max_bytes {
        let va = start_va + pos as u64;
        let arm_mode = elf.arm_mode_at(va);
        if arm_mode == ArmMode::Data {
            let next_map = elf.next_arm_map_va(va).unwrap_or(end_va);
            let skip = next_map.saturating_sub(va).min((max_bytes - pos) as u64).max(1) as usize;
            pos += skip;
            continue;
        }
        let is_thumb = arm_mode == ArmMode::Thumb;
        let dec = decode_instruction_ex(elf.arch, va, &data[start_off + pos..], elf.is_le, is_thumb);

        if let Some((rd, page)) = dec.adrp_reg {
            adrp_pages[(rd & 31) as usize] = Some((page, idx));
        }

        if let Some(bt) = dec.branch_target {
            if dec.is_call || bt < start_va || bt >= end_va {
                if seen_callees.insert(bt) {
                    let callee_name = syms_by_va
                        .get(&bt)
                        .map(|s| (*s).to_string())
                        .or_else(|| elf.plt_by_va.get(&bt).cloned())
                        .or_else(|| find_containing_function(funcs, bt).map(|f| f.name.clone()))
                        .unwrap_or_else(|| format!("sub_{bt:X}"));
                    callees.push(XrefRecord {
                        site_va: va,
                        target_va: bt,
                        label: callee_name,
                        op: dec.mnemonic.clone(),
                        kind: "CALL",
                    });
                }
            }
        }

        let mut resolved_data: Option<(u64, &'static str)> = None;
        if let Some((_, rn, imm)) = dec.add_imm_pair {
            if let Some((page, aidx)) = adrp_pages[(rn & 31) as usize] {
                if idx - aidx <= ADRP_WINDOW_INSNS {
                    resolved_data = Some(((page as i64).wrapping_add(imm) as u64, "ADRP+ADD"));
                }
            }
        } else if let Some((rn, imm)) = dec.mem_base_imm {
            if let Some((page, aidx)) = adrp_pages[(rn & 31) as usize] {
                if idx - aidx <= ADRP_WINDOW_INSNS {
                    resolved_data = Some(((page as i64).wrapping_add(imm) as u64, "ADRP+LDR"));
                }
            }
        } else if let Some(lit) = dec.literal_va {
            resolved_data = Some((lit, "LIT"));
        }

        if let Some((dva, op_tag)) = resolved_data {
            if let Some(label) = describe_data_target(data, elf, strings_by_va, syms_by_va, dva) {
                if seen_data.insert(dva) {
                    data_refs.push(XrefRecord {
                        site_va: va,
                        target_va: dva,
                        label,
                        op: op_tag.to_string(),
                        kind: "DATA",
                    });
                }
            }
        }

        pos += dec.len.max(1) as usize;
        idx += 1;
    }

    FunctionFlow {
        func_name,
        start_va,
        end_va,
        callees,
        data_refs,
    }
}

pub fn describe_data_target(
    data: &[u8],
    elf: &ElfBinary,
    strings_by_va: &HashMap<u64, &StringEntry>,
    syms_by_va: &HashMap<u64, &str>,
    va: u64,
) -> Option<String> {
    if let Some(se) = strings_by_va.get(&va) {
        return Some(format!("\"{}\"", se.read_preview(data, 48)));
    }
    if let Some(sym) = syms_by_va.get(&va) {
        return Some((*sym).to_string());
    }
    if let Some(plt) = elf.plt_by_va.get(&va) {
        return Some(plt.clone());
    }
    None
}

fn make_caller_record(
    funcs: &[FunctionEntry],
    site_va: u64,
    target_va: u64,
    op: &str,
    kind: &'static str,
) -> XrefRecord {
    let label = match find_containing_function(funcs, site_va) {
        Some(f) => {
            let delta = site_va.saturating_sub(f.va);
            if delta == 0 {
                f.name.clone()
            } else {
                format!("{}+0x{delta:X}", f.name)
            }
        }
        None => format!("loc_{site_va:X}"),
    };
    XrefRecord {
        site_va,
        target_va,
        label,
        op: op.to_string(),
        kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo};
    use crate::analysis::functions::FunctionSource;

    #[test]
    fn finds_adrp_add_string_xref_and_bl_caller_xref() {
        // Text at 0x1000:
        // 0x1000: STP X29, X30, [SP, #-16]! -> 0xA9BF7BFD
        // 0x1004: ADRP X0, 0x3000           -> +2 pages from 0x1000 = 0x3000 -> 0xD0000000? Let's encode imm=2: immlo=2 (10b<<29=0x40000000), immhi=0 => 0xD0000000
        // 0x1008: ADD X0, X0, #0x20         -> 0x91008000
        // 0x100C: BL 0x1014                 -> +2 insns -> 0x94000002
        // 0x1010: RET                       -> 0xD65F03C0
        // 0x1014: RET                       -> 0xD65F03C0
        let adrp_x0_plus2 = 0x9000_0000u32 | (2 << 29);
        let add_x0_0x20 = 0x9100_0000u32 | (0x20 << 10);
        let words = [0xA9BF_7BFDu32, adrp_x0_plus2, add_x0_0x20, 0x9400_0002, 0xD65F_03C0, 0xD65F_03C0];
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
        let funcs = vec![
            FunctionEntry { va: 0x1000, size: 0x14, name: "caller_fn".to_string(), source: FunctionSource::Symbol, is_named: true },
            FunctionEntry { va: 0x1014, size: 0x4, name: "helper_fn".to_string(), source: FunctionSource::Symbol, is_named: true },
        ];

        let (str_hits, str_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x3020);
        assert_eq!(str_total, 1);
        assert_eq!(str_hits[0].site_va, 0x1008);
        assert_eq!(str_hits[0].label, "caller_fn+0x8");

        let (call_hits, call_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x1014);
        assert_eq!(call_total, 1);
        assert_eq!(call_hits[0].site_va, 0x100C);
        assert_eq!(call_hits[0].label, "caller_fn+0xC");
    }

    #[test]
    fn finds_arm_pc_literal_and_skips_dollar_d_pool() {
        use crate::binary::elf::ArmMapEntry;
        // 0x1000: ldr r0, [pc, #0]  -> reads literal at 0x1008 (0x5000)
        // 0x1004: bx lr
        // 0x1008 ($d): 0x00005000
        // 0x100C ($d): 0xEB000001 (would look like `bl 0x1018` if mistakenly decoded!)
        let words = [0xE59F_0000u32, 0xE12F_FF1E, 0x0000_5000, 0xEB00_0001];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }

        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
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
            arm_map: vec![
                ArmMapEntry { va: 0x1000, mode: ArmMode::Arm, priority: 3 },
                ArmMapEntry { va: 0x1008, mode: ArmMode::Data, priority: 3 },
            ],
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 8,
            name: "arm_fn".to_string(),
            source: FunctionSource::Symbol,
            is_named: true,
        }];

        let (lit_hits, lit_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        assert_eq!(lit_total, 1);
        assert_eq!(lit_hits[0].site_va, 0x1000);
        assert_eq!(lit_hits[0].op, "LDR [PC]");

        // Must NOT treat 0x100C ($d word) as `bl 0x1018`.
        let (_, bogus_total) = find_xrefs_to(&bytes, &elf, &funcs, 0x1018);
        assert_eq!(bogus_total, 0);
    }
}
