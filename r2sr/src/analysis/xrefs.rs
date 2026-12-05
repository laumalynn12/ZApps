//! Bitwise zero-alloc Xref scanner (Called By / Xrefs To) and per-function flow analyzer (Calls To / Data Refs).

use crate::arch::{arm32, arm64, decode_instruction};
use crate::binary::elf::{read_u32, Arch, ElfBinary};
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
    let target_page = target_va & !0xFFF;

    // Sliding stack-only ADRP tracker: [Option<(page_va, insn_idx)>; 32]
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut movw_vals: [Option<(u32, usize)>; 16] = [None; 16];

    let mut off = start_off;
    let mut insn_idx = 0usize;
    while off + 4 <= end_off {
        let va = text_va + (off - start_off) as u64;
        let w = read_u32(data, off).unwrap_or(0);

        match elf.arch {
            Arch::AArch64 => {
                // 1. Direct code branches / calls.
                if let Some((b_target, is_call)) = arm64::fast_a64_branch_target(va, w) {
                    if b_target == target_va {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(
                                funcs,
                                va,
                                target_va,
                                if is_call { "CALL (BL)" } else { "JUMP (B)" },
                                "CODE",
                            ));
                        }
                    }
                }

                // 2. ADR direct literal/code ref.
                if (w & 0x9F00_0000) == 0x1000_0000 {
                    let dec = arm64::decode_a64(va, w);
                    if dec.literal_va == Some(target_va) {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(funcs, va, target_va, "ADR", "DATA"));
                        }
                    }
                }

                // 3. ADRP + ADD/LDR pair tracking (0 heap alloc).
                if (w & 0x9F00_0000) == 0x9000_0000 {
                    let rd = (w & 0x1F) as usize;
                    let immlo = ((w >> 29) & 0x3) as i64;
                    let immhi = ((w >> 5) & 0x7_FFFF) as i64;
                    let mut imm = (immhi << 2) | immlo;
                    if (imm & (1 << 20)) != 0 {
                        imm |= !((1 << 21) - 1);
                    }
                    let page = ((va & !0xFFF) as i64).wrapping_add(imm << 12) as u64;
                    adrp_pages[rd] = Some((page, insn_idx));
                } else if (w & 0x9F80_0000) == 0x9100_0000 {
                    // ADD Xd, Xn, #imm12
                    let rn = ((w >> 5) & 0x1F) as usize;
                    if let Some((page, idx)) = adrp_pages[rn] {
                        if insn_idx - idx <= ADRP_WINDOW_INSNS && page == target_page {
                            let shift = if ((w >> 22) & 0x3) == 1 { 12 } else { 0 };
                            let eff = page.wrapping_add((((w >> 10) & 0xFFF) as u64) << shift);
                            if eff == target_va {
                                total += 1;
                                if out.len() < MAX_XREF_HITS {
                                    out.push(make_caller_record(funcs, va, target_va, "ADRP+ADD", "DATA"));
                                }
                            }
                        }
                    }
                } else if (w & 0x3B00_0000) == 0x3900_0000 {
                    // LDR/STR unsigned imm offset [Xn, #off]
                    let rn = ((w >> 5) & 0x1F) as usize;
                    if let Some((page, idx)) = adrp_pages[rn] {
                        if insn_idx - idx <= ADRP_WINDOW_INSNS && page == target_page {
                            let size = (w >> 30) & 0x3;
                            let is_simd = (w & 0x0400_0000) != 0;
                            let opc = (w >> 22) & 0x3;
                            let scale = if is_simd && opc >= 2 { 4 } else { size };
                            let eff = page.wrapping_add((((w >> 10) & 0xFFF) as u64) << scale);
                            if eff == target_va {
                                total += 1;
                                if out.len() < MAX_XREF_HITS {
                                    out.push(make_caller_record(funcs, va, target_va, "ADRP+MEM", "DATA"));
                                }
                            }
                        }
                    }
                }
            }
            Arch::Arm32 => {
                if let Some((b_target, is_call)) = arm32::fast_a32_branch_target(va, w) {
                    if (b_target & !1) == target_va {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(
                                funcs,
                                va,
                                target_va,
                                if is_call { "BL" } else { "B" },
                                "CODE",
                            ));
                        }
                    }
                }
                // LDR Rt, [PC, #off] pointer lookup into literal pool.
                if (w & 0x0F7F_0000) == 0x051F_0000 {
                    let u = (w & 0x0080_0000) != 0;
                    let off12 = (w & 0xFFF) as i64;
                    let pool_va = ((va as i64) + 8 + if u { off12 } else { -off12 }) as u64;
                    if let Some(pool_file_off) = elf.va_to_offset(pool_va) {
                        if let Ok(ptr_val) = read_u32(data, pool_file_off) {
                            if (ptr_val as u64) == target_va {
                                total += 1;
                                if out.len() < MAX_XREF_HITS {
                                    out.push(make_caller_record(funcs, va, target_va, "LDR [PC]", "DATA"));
                                }
                            }
                        }
                    }
                }
                // MOVW / MOVT 32-bit constant pair.
                if (w & 0x0FB0_0000) == 0x0300_0000 {
                    let is_top = (w & 0x0040_0000) != 0;
                    let rd = ((w >> 12) & 0xF) as usize;
                    let imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF);
                    if !is_top {
                        movw_vals[rd] = Some((imm16, insn_idx));
                    } else if let Some((lo, idx)) = movw_vals[rd] {
                        if insn_idx - idx <= 8 {
                            let val = ((imm16 << 16) | lo) as u64;
                            if val == target_va {
                                total += 1;
                                if out.len() < MAX_XREF_HITS {
                                    out.push(make_caller_record(funcs, va, target_va, "MOVW+MOVT", "DATA"));
                                }
                            }
                        }
                    }
                }
            }
            _ => break,
        }

        off += 4;
        insn_idx += 1;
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

    while pos + 4 <= max_bytes {
        let va = start_va + pos as u64;
        let dec = decode_instruction(elf.arch, va, &data[start_off + pos..]);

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

        pos += dec.len.max(2) as usize;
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
}
