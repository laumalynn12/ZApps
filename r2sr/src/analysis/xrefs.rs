//! Fast prefiltered & Capstone-backed Xref scanner (Called By / Xrefs To) and per-function flow analyzer.

use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::arch::{
    decode_instruction_ex, fast_a64_adr, fast_a64_adrp, fast_a64_branch_target, scan_instructions,
    DecodedInsn,
};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{demangle_raw_with_scratch, read_u32, Arch, ArmMode, ElfBinary};
use std::borrow::Cow;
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
pub const ADRP_WINDOW_INSNS: usize = 16;

/// Advances AArch64 ADRP page tracker with Capstone `ADD`/`MEM` extraction and register-clobber invalidation.
pub fn step_adrp_state(
    adrp_pages: &mut [Option<(u64, usize)>; 32],
    idx: usize,
    dec: &DecodedInsn,
) -> Option<(u64, &'static str)> {
    let resolved = if let Some((_, rn, imm)) = dec.add_imm_pair {
        adrp_pages[(rn & 31) as usize]
            .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
            .map(|(page, _)| ((page as i64).wrapping_add(imm) as u64, "ADRP+ADD"))
    } else if let Some((rn, imm)) = dec.mem_base_imm {
        adrp_pages[(rn & 31) as usize]
            .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
            .map(|(page, _)| ((page as i64).wrapping_add(imm) as u64, "ADRP+LDR"))
    } else {
        None
    };

    let mut wmask = dec.a64_regs_written;
    while wmask != 0 {
        let bit = wmask.trailing_zeros() as usize;
        if bit < 32 {
            adrp_pages[bit] = None;
        }
        wmask &= wmask - 1;
    }

    if let Some((rd, page)) = dec.adrp_reg {
        adrp_pages[(rd & 31) as usize] = Some((page, idx));
    }

    resolved
}

/// Tracks ARM32 / Thumb PC-relative PIC sequences:
/// - `ldr rX, [pc, #off]` (pool value) -> `add rX, pc, rX` / `add rX, pc`
/// - `movw rX, #lo16; movt rX, #hi16` -> optional `add rX, pc, rX`
pub struct ArmPicState {
    vals: [Option<(u32, usize, &'static str)>; 16],
    movw_lo: [Option<(u16, usize)>; 16],
}

impl ArmPicState {
    pub fn new() -> Self {
        Self {
            vals: [None; 16],
            movw_lo: [None; 16],
        }
    }

    pub fn step(
        &mut self,
        data: &[u8],
        elf: &ElfBinary,
        thumb: bool,
        idx: usize,
        dec: &DecodedInsn,
    ) -> [Option<(u64, &'static str)>; 2] {
        let mut hits: [Option<(u64, &'static str)>; 2] = [None, None];

        if let Some((rd, pool_va)) = dec.arm_ldr_pc {
            if let Some(pool_off) = elf.va_to_offset(pool_va) {
                if let Ok(pool_val) = read_u32(data, pool_off, elf.is_le) {
                    if pool_val != 0 {
                        hits[0] = Some((pool_val as u64, "LDR [PC]"));
                    }
                    self.vals[(rd & 15) as usize] = Some((pool_val, idx, "PIC LDR+ADD PC"));
                }
            }
        } else if let Some((rd, lo)) = dec.arm_movw {
            self.movw_lo[(rd & 15) as usize] = Some((lo, idx));
        } else if let Some((rd, hi)) = dec.arm_movt {
            if let Some((lo, midx)) = self.movw_lo[(rd & 15) as usize] {
                if idx.saturating_sub(midx) <= 8 {
                    let full = ((hi as u32) << 16) | (lo as u32);
                    if full != 0 {
                        hits[0] = Some((full as u64, "MOVW+MOVT"));
                    }
                    self.vals[(rd & 15) as usize] = Some((full, idx, "PIC MOVW/T+ADD PC"));
                }
            }
        } else if let Some((rd, rs)) = dec.arm_add_pc {
            if let Some((offset_val, vidx, tag)) = self.vals[(rs & 15) as usize] {
                if idx.saturating_sub(vidx) <= 8 {
                    let pc_val = dec.va.wrapping_add(if thumb { 4 } else { 8 });
                    let pic_va = (pc_val.wrapping_add_signed(offset_val as i32 as i64)) & 0xFFFF_FFFF;
                    hits[0] = Some((pic_va, tag));
                    let _ = rd;
                }
            }
        }

        // Invalidate overwritten ARM registers after evaluating current instruction.
        let mut wmask = dec.arm_regs_written;
        while wmask != 0 {
            let r = wmask.trailing_zeros() as usize;
            if r < 16 {
                let preserve_pool = dec.arm_ldr_pc.map(|(rd, _)| rd as usize == r).unwrap_or(false)
                    || dec.arm_movt.map(|(rd, _)| rd as usize == r).unwrap_or(false);
                if !preserve_pool {
                    self.vals[r] = None;
                }
                if !dec.arm_movw.map(|(rd, _)| rd as usize == r).unwrap_or(false) {
                    self.movw_lo[r] = None;
                }
            }
            wmask &= wmask - 1;
        }

        hits
    }
}

pub fn find_xrefs_to(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
) -> (Vec<XrefRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let norm_target = if elf.arch == Arch::Arm { target_va & !1 } else { target_va };

    // 1. Data relocation xrefs (.rel/.rela, Android packed .rela.dyn, .relr.dyn)
    let relocs = elf.relocs(data);
    for key in [target_va, norm_target] {
        if key == 0 {
            continue;
        }
        if !relocs.is_empty() {
            for slot_va in relocs.slots(key) {
                total += 1;
                if out.len() < MAX_XREF_HITS {
                    out.push(make_caller_record(data, elf, funcs, slot_va, target_va, "RELOC", "DATA"));
                }
            }
        }
        if key == norm_target {
            break;
        }
    }

    let Some((text_va, start_off, len)) = elf.text_range() else {
        return (out, total);
    };
    let end_off = start_off.saturating_add(len).min(data.len());
    let target_page = target_va & !0xFFF;

    for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
        if elf.arch == Arch::AArch64 {
            // Ultra-fast parallel A64 prefilter: 0 heap allocs across `.text` except inside active `target_page` ADRP windows.
            let reg_len = e_off.saturating_sub(s_off);
            let n_threads = if reg_len >= 512 * 1024 {
                std::thread::available_parallelism().map(|n| n.get().clamp(1, 4)).unwrap_or(1)
            } else {
                1
            };
            let total_words = reg_len / 4;
            if n_threads <= 1 || total_words < 1024 {
                let (mut chunk_hits, chunk_total) = scan_a64_xref_chunk(
                    data,
                    elf,
                    funcs,
                    target_va,
                    target_page,
                    reg_va,
                    s_off,
                    e_off,
                    s_off,
                    MAX_XREF_HITS.saturating_sub(out.len()),
                );
                total += chunk_total;
                out.append(&mut chunk_hits);
            } else {
                let words_per = total_words.div_ceil(n_threads);
                let chunk_results: Vec<(Vec<XrefRecord>, usize)> = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(n_threads);
                    for tid in 0..n_threads {
                        let w_start = tid * words_per;
                        if w_start >= total_words {
                            break;
                        }
                        let w_end = ((tid + 1) * words_per).min(total_words);
                        let chunk_rec_off = s_off + w_start * 4;
                        let chunk_end_off = s_off + w_end * 4;
                        let warmup_insns = w_start.min(ADRP_WINDOW_INSNS);
                        let scan_start_off = chunk_rec_off - warmup_insns * 4;
                        let scan_reg_va = reg_va.wrapping_add((scan_start_off - s_off) as u64);
                        handles.push(scope.spawn(move || {
                            scan_a64_xref_chunk(
                                data,
                                elf,
                                funcs,
                                target_va,
                                target_page,
                                scan_reg_va,
                                scan_start_off,
                                chunk_end_off,
                                chunk_rec_off,
                                MAX_XREF_HITS,
                            )
                        }));
                    }
                    handles.into_iter().map(|h| h.join().unwrap()).collect()
                });
                for (mut chunk_hits, chunk_total) in chunk_results {
                    total += chunk_total;
                    if out.len() < MAX_XREF_HITS {
                        let rem = MAX_XREF_HITS - out.len();
                        if chunk_hits.len() > rem {
                            chunk_hits.truncate(rem);
                        }
                        out.extend(chunk_hits);
                    }
                }
            }
            continue;
        }

        let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut arm_pic = ArmPicState::new();
        let mut insn_idx = 0usize;
        scan_instructions(elf.arch, elf.is_le, is_thumb, &data[s_off..e_off], reg_va, |dec| {
            let va = dec.va;

            if let Some(bt) = dec.branch_target {
                let norm_bt = if elf.arch == Arch::Arm { bt & !1 } else { bt };
                if norm_bt == norm_target {
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(
                            data,
                            elf,
                            funcs,
                            va,
                            target_va,
                            if dec.is_call { "CALL" } else { "JUMP" },
                            "CODE",
                        ));
                    }
                }
            }

            if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, insn_idx, dec) {
                if dva == target_va {
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(data, elf, funcs, va, target_va, tag, "DATA"));
                    }
                }
            }

            if elf.arch == Arch::Arm {
                for (dva, tag) in arm_pic.step(data, elf, is_thumb, insn_idx, dec).into_iter().flatten() {
                    let norm_dva = dva & !1;
                    if dva == target_va || norm_dva == norm_target {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(data, elf, funcs, va, target_va, tag, "DATA"));
                        }
                    }
                }
                if let Some(lit) = dec.literal_va {
                    if lit == target_va || (lit & !1) == norm_target {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(data, elf, funcs, va, target_va, "ADR", "DATA"));
                        }
                    }
                }
            } else if let Some(lit) = dec.literal_va {
                if lit == target_va {
                    let tag = if matches!(elf.arch, Arch::X86 | Arch::X86_64) {
                        "RIP-REL"
                    } else {
                        "ADR"
                    };
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(data, elf, funcs, va, target_va, tag, "DATA"));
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
    inspect_function_flow_with(
        data,
        elf,
        funcs,
        |va| strings_by_va.get(&va).copied(),
        |va| syms_by_va.get(&va).map(|&s| Cow::Borrowed(s)),
        target_va,
    )
}

pub fn inspect_function_flow_with<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: FStr,
    get_sym: FSym,
    target_va: u64,
) -> FunctionFlow
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let mut scratch = DemangleScratch::default();
    let active = find_containing_function(funcs, target_va);
    let (func_name, start_va, size) = match active {
        Some(f) => (f.display_name(data, elf, &mut scratch), f.va, f.size.clamp(4, 0x4000)),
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

    let max_bytes = usize::try_from(size)
        .unwrap_or(16 * 1024)
        .min(data.len().saturating_sub(start_off))
        .min(16 * 1024);
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut arm_pic = ArmPicState::new();
    let mut pos = 0usize;
    let mut idx = 0usize;

    while pos < max_bytes {
        let va = start_va.wrapping_add(pos as u64);
        let arm_mode = elf.arm_mode_at(va);
        if arm_mode == ArmMode::Data {
            let next_map = elf.next_arm_map_va(va).unwrap_or(end_va);
            let skip = next_map.saturating_sub(va).min((max_bytes - pos) as u64).max(1) as usize;
            pos += skip;
            continue;
        }
        let is_thumb = arm_mode == ArmMode::Thumb;
        let dec = decode_instruction_ex(elf.arch, va, &data[start_off + pos..], elf.is_le, is_thumb);

        if let Some(bt) = dec.branch_target {
            if dec.is_call || bt < start_va || bt >= end_va {
                if seen_callees.insert(bt) {
                    let callee_name = get_sym(bt)
                        .map(|s| s.into_owned())
                        .or_else(|| elf.plt_by_va.get(&bt).cloned())
                        .or_else(|| find_containing_function(funcs, bt).map(|f| f.display_name(data, elf, &mut scratch)))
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
        } else if dec.is_call {
            if let Some(lit) = dec.literal_va {
                if let Some(imp) = elf.lookup_got_import(data, lit) {
                    if seen_callees.insert(lit) {
                        let dem = demangle_raw_with_scratch(&imp, &mut scratch);
                        callees.push(XrefRecord {
                            site_va: va,
                            target_va: lit,
                            label: format!("{dem}@got"),
                            op: dec.mnemonic.clone(),
                            kind: "CALL",
                        });
                    }
                }
            }
        }

        let mut candidate_data: Vec<(u64, &'static str)> = Vec::new();
        if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, idx, &dec) {
            candidate_data.push((dva, tag));
        } else if let Some(lit) = dec.literal_va {
            candidate_data.push((lit, "LIT"));
        }
        if elf.arch == Arch::Arm {
            for hit in arm_pic.step(data, elf, is_thumb, idx, &dec).into_iter().flatten() {
                candidate_data.push(hit);
            }
        }

        for (dva, op_tag) in candidate_data {
            if let Some(label) = describe_data_target_with(data, elf, &get_str, &get_sym, dva) {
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
    describe_data_target_with(
        data,
        elf,
        |v| strings_by_va.get(&v).copied(),
        |v| syms_by_va.get(&v).map(|&s| Cow::Borrowed(s)),
        va,
    )
}

pub fn describe_data_target_with<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    get_str: FStr,
    get_sym: FSym,
    va: u64,
) -> Option<String>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    if let Some(se) = get_str(va) {
        return Some(format!("\"{}\"", se.read_preview(data, 48)));
    }
    if let Some(sym) = get_sym(va) {
        return Some(sym.into_owned());
    }
    if let Some(plt) = elf.plt_by_va.get(&va) {
        return Some(plt.clone());
    }
    if let Some(got) = elf.lookup_got_import(data, va) {
        let mut scratch = DemangleScratch::default();
        let dem = demangle_raw_with_scratch(&got, &mut scratch);
        return Some(format!("{dem}@got"));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn scan_a64_xref_chunk(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
    target_page: u64,
    scan_reg_va: u64,
    scan_start_off: usize,
    e_off: usize,
    record_from_off: usize,
    max_hits: usize,
) -> (Vec<XrefRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut active_mask: u32 = 0;
    let mut off = scan_start_off;
    let mut idx = 0usize;
    let is_le = elf.is_le;

    while off + 4 <= e_off {
        let va = scan_reg_va.wrapping_add((off - scan_start_off) as u64);
        let b = &data[off..off + 4];
        let w = if is_le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };

        if active_mask != 0 {
            let mut m = active_mask;
            while m != 0 {
                let r = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some((_, aidx)) = adrp_pages[r] {
                    if idx.saturating_sub(aidx) > ADRP_WINDOW_INSNS {
                        adrp_pages[r] = None;
                        active_mask &= !(1u32 << r);
                    }
                }
            }
        }

        let need_full = active_mask != 0
            || ((w & 0x9F00_0000) == 0x9000_0000
                && fast_a64_adrp(va, w).map(|(_, p)| p == target_page).unwrap_or(false))
            || (off >= record_from_off
                && (fast_a64_branch_target(va, w).map(|(bt, _)| bt == target_va).unwrap_or(false)
                    || ((w & 0x9F00_0000) == 0x1000_0000 && fast_a64_adr(va, w) == Some(target_va))));

        if need_full {
            let dec = decode_instruction_ex(Arch::AArch64, va, &data[off..e_off], is_le, false);
            let record = off >= record_from_off;
            if record {
                if let Some(bt) = dec.branch_target {
                    if bt == target_va {
                        total += 1;
                        if out.len() < max_hits {
                            out.push(make_caller_record(
                                data,
                                elf,
                                funcs,
                                va,
                                target_va,
                                if dec.is_call { "CALL" } else { "JUMP" },
                                "CODE",
                            ));
                        }
                    }
                }
                if dec.literal_va == Some(target_va) {
                    total += 1;
                    if out.len() < max_hits {
                        out.push(make_caller_record(data, elf, funcs, va, target_va, "ADR", "DATA"));
                    }
                }
            }
            if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, idx, &dec) {
                if record && dva == target_va {
                    total += 1;
                    if out.len() < max_hits {
                        out.push(make_caller_record(data, elf, funcs, va, target_va, tag, "DATA"));
                    }
                }
            }
            active_mask = 0;
            for (r, slot) in adrp_pages.iter_mut().enumerate() {
                if let Some((p, _)) = *slot {
                    if p == target_page {
                        active_mask |= 1u32 << r;
                    } else {
                        *slot = None;
                    }
                }
            }
        }

        off += 4;
        idx += 1;
    }

    (out, total)
}

fn make_caller_record(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    site_va: u64,
    target_va: u64,
    op: &str,
    kind: &'static str,
) -> XrefRecord {
    let mut scratch = DemangleScratch::default();
    let label = match find_containing_function(funcs, site_va) {
        Some(f) => {
            let name = f.display_name(data, elf, &mut scratch);
            let delta = site_va.saturating_sub(f.va);
            if delta == 0 {
                name
            } else {
                format!("{name}+0x{delta:X}")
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
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo, SymbolKind};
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

        let mut elf = ElfBinary {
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
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let s0 = elf.make_owned_symbol("caller_fn", 0x1000, 0x14, 2, 1, SymbolKind::Export);
        let s1 = elf.make_owned_symbol("helper_fn", 0x1014, 0x4, 2, 1, SymbolKind::Export);
        elf.symbols.push(s0);
        elf.symbols.push(s1);
        let funcs = vec![
            FunctionEntry { va: 0x1000, size: 0x14, sym_idx: 0, source: FunctionSource::Symbol, is_named: true },
            FunctionEntry { va: 0x1014, size: 0x4, sym_idx: 1, source: FunctionSource::Symbol, is_named: true },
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
            init_funcs: vec![],
            arm_map: vec![
                ArmMapEntry { va: 0x1000, mode: ArmMode::Arm, priority: 3 },
                ArmMapEntry { va: 0x1008, mode: ArmMode::Data, priority: 3 },
            ],
            file_len: bytes.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 8,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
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

    #[test]
    fn rejects_sub_and_clobbered_adrp_false_positives() {
        // 0x1000: ADRP X0, 0x3000 (imm=+2 pages)
        // 0x1004: SUB X0, X0, #0x20 -> 0xD1008000 (not ADD; also clobbers X0!)
        // 0x1008: ADD X0, X0, #0x20 -> must NOT pair with stale ADRP X0
        let adrp = 0x9000_0000u32 | (2 << 29);
        let sub_x0 = 0xD100_8000u32;
        let add_x0 = 0x9100_8000u32;
        let mut bytes = Vec::new();
        for w in [adrp, sub_x0, add_x0, 0xD65F_03C0u32] {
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
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        assert_eq!(find_xrefs_to(&bytes, &elf, &funcs, 0x2FE0).1, 0);
        assert_eq!(find_xrefs_to(&bytes, &elf, &funcs, 0x3020).1, 0);
    }

    #[test]
    fn finds_arm32_pic_and_reloc_xrefs() {
        use crate::binary::elf::ArmMapEntry;
        // 0x1000: ldr r0, [pc, #4] -> pool at 0x100C (0x3FF4)
        // 0x1004: add r0, pc, r0   -> pc = 0x100C -> 0x100C + 0x3FF4 = 0x5000!
        // 0x1008: bx lr
        // 0x100C ($d): 0x00003FF4
        let words = [0xE59F_0004u32, 0xE08F_0000, 0xE12F_FF1E, 0x0000_3FF4];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut relocs = HashMap::new();
        relocs.insert(0x5000u64, vec![0x8000u64]);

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
            init_funcs: vec![],
            arm_map: vec![
                ArmMapEntry { va: 0x1000, mode: ArmMode::Arm, priority: 3 },
                ArmMapEntry { va: 0x100C, mode: ArmMode::Data, priority: 3 },
            ],
            file_len: bytes.len(),
            relocs_by_target: relocs.into(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 12,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let (hits, total) = find_xrefs_to(&bytes, &elf, &funcs, 0x5000);
        assert_eq!(total, 2);
        assert!(hits.iter().any(|h| h.site_va == 0x8000 && h.op == "RELOC"));
        assert!(hits.iter().any(|h| h.site_va == 0x1004 && h.op == "PIC LDR+ADD PC"));
    }
}
