//! Lazy per-function Control-Flow Graph (CFG) and switch/jump-table resolver.

use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::xrefs::step_adrp_state;
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{read_u16, read_u32, read_u64, Arch, ArmMode, ElfBinary};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_CFG_BYTES: u64 = 0x4_0000; // 256 KiB cap for giant functions
const MAX_CFG_INSNS: usize = 8192;
const MAX_CFG_BLOCKS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTailKind {
    Fallthrough,
    UncondJump,
    CondBranch,
    IndirectJump,
    SwitchJump,
    TailCall,
    Return,
    NoreturnCall,
    Truncated,
}

impl BlockTailKind {
    pub fn label(self) -> &'static str {
        match self {
            BlockTailKind::Fallthrough => "FALL",
            BlockTailKind::UncondJump => "JUMP",
            BlockTailKind::CondBranch => "COND",
            BlockTailKind::IndirectJump => "IJUMP",
            BlockTailKind::SwitchJump => "SWITCH",
            BlockTailKind::TailCall => "TAIL",
            BlockTailKind::Return => "RET",
            BlockTailKind::NoreturnCall => "NORET",
            BlockTailKind::Truncated => "TRUNC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEdgeKind {
    Fallthrough,
    UncondJump,
    CondTrue,
    CondFalse,
    SwitchCase,
    TailCall,
}

impl CfgEdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            CfgEdgeKind::Fallthrough => "FALL",
            CfgEdgeKind::UncondJump => "JMP",
            CfgEdgeKind::CondTrue => "TRUE",
            CfgEdgeKind::CondFalse => "FALSE",
            CfgEdgeKind::SwitchCase => "SWITCH",
            CfgEdgeKind::TailCall => "TAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub id: usize,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<DecodedInsn>,
    pub tail: BlockTailKind,
}

#[derive(Debug, Clone)]
pub struct CfgEdge {
    pub from_block: usize,
    pub to_block: Option<usize>,
    pub to_va: u64,
    pub kind: CfgEdgeKind,
    pub switch_case: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct FunctionCfg {
    pub func_name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub truncated: bool,
    pub switch_tables: usize,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
}

pub fn build_function_cfg(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
) -> FunctionCfg {
    let mut scratch = DemangleScratch::default();
    let containing = find_containing_function(funcs, target_va);
    let func_name = containing
        .map(|f| f.display_name(data, elf, &mut scratch))
        .unwrap_or_else(|| format!("sub_{target_va:X}"));
    let func_start = containing.map(|f| f.va).unwrap_or(target_va);
    let raw_size = containing.map(|f| f.size).unwrap_or(0);
    let mut truncated = raw_size > MAX_CFG_BYTES;
    let span = if raw_size > 0 {
        raw_size.min(MAX_CFG_BYTES)
    } else {
        0x4000
    };
    let func_end = func_start.saturating_add(span);

    let mut insns_by_va: BTreeMap<u64, DecodedInsn> = BTreeMap::new();
    let mut block_starts: BTreeSet<u64> = BTreeSet::new();
    let mut raw_tails: BTreeMap<u64, BlockTailKind> = BTreeMap::new();
    let mut raw_edges: Vec<(u64, u64, CfgEdgeKind, Option<usize>)> = Vec::new();
    let mut work: VecDeque<u64> = VecDeque::new();
    let mut switch_tables = 0usize;

    block_starts.insert(func_start);
    work.push_back(func_start);
    if target_va >= func_start && target_va < func_end && target_va != func_start {
        block_starts.insert(target_va);
        work.push_back(target_va);
    }

    while let Some(run_va) = work.pop_front() {
        if insns_by_va.contains_key(&run_va) {
            continue;
        }
        if insns_by_va.len() >= MAX_CFG_INSNS || block_starts.len() >= MAX_CFG_BLOCKS {
            truncated = true;
            break;
        }

        let mut cur_va = run_va;
        let mut run_insns: Vec<DecodedInsn> = Vec::new();
        while cur_va >= func_start && cur_va < func_end {
            if insns_by_va.contains_key(&cur_va) {
                if let Some(prev) = run_insns.last() {
                    raw_tails.entry(prev.va).or_insert(BlockTailKind::Fallthrough);
                    raw_edges.push((prev.va, cur_va, CfgEdgeKind::Fallthrough, None));
                    block_starts.insert(cur_va);
                }
                break;
            }
            if insns_by_va.len() >= MAX_CFG_INSNS {
                if let Some(prev) = run_insns.last() {
                    raw_tails.insert(prev.va, BlockTailKind::Truncated);
                }
                truncated = true;
                break;
            }

            let Some(off) = elf.va_to_offset(cur_va) else {
                if let Some(prev) = run_insns.last() {
                    raw_tails.insert(prev.va, BlockTailKind::Truncated);
                }
                break;
            };
            let arm_mode = elf.arm_mode_at(cur_va);
            if arm_mode == ArmMode::Data {
                let next_map = elf.next_arm_map_va(cur_va).unwrap_or(func_end);
                let skip = next_map.saturating_sub(cur_va).max(1);
                cur_va = cur_va.saturating_add(skip);
                continue;
            }
            let is_thumb = arm_mode == ArmMode::Thumb && elf.arch == Arch::Arm;
            let dec = decode_instruction_ex(elf.arch, cur_va, &data[off..], elf.is_le, is_thumb);
            let step = dec.len.max(1) as u64;
            let next_va = cur_va.wrapping_add(step);

            insns_by_va.insert(cur_va, dec.clone());
            run_insns.push(dec.clone());

            if dec.is_ret {
                raw_tails.insert(cur_va, BlockTailKind::Return);
                break;
            }

            if dec.is_call {
                if is_call_noreturn(data, elf, funcs, &dec) {
                    raw_tails.insert(cur_va, BlockTailKind::NoreturnCall);
                    break;
                }
                cur_va = next_va;
                continue;
            }

            if dec.is_cond_branch {
                raw_tails.insert(cur_va, BlockTailKind::CondBranch);
                if let Some(bt) = dec.branch_target {
                    let norm_bt = norm_target(elf, bt);
                    if norm_bt >= func_start && norm_bt < func_end {
                        block_starts.insert(norm_bt);
                        work.push_back(norm_bt);
                        raw_edges.push((cur_va, norm_bt, CfgEdgeKind::CondTrue, None));
                    } else {
                        raw_edges.push((cur_va, bt, CfgEdgeKind::TailCall, None));
                    }
                }
                if next_va < func_end {
                    block_starts.insert(next_va);
                    work.push_back(next_va);
                    raw_edges.push((cur_va, next_va, CfgEdgeKind::CondFalse, None));
                }
                break;
            }

            if dec.is_jump {
                if let Some(bt) = dec.branch_target {
                    let norm_bt = norm_target(elf, bt);
                    if norm_bt >= func_start && norm_bt < func_end {
                        raw_tails.insert(cur_va, BlockTailKind::UncondJump);
                        block_starts.insert(norm_bt);
                        work.push_back(norm_bt);
                        raw_edges.push((cur_va, norm_bt, CfgEdgeKind::UncondJump, None));
                    } else {
                        raw_tails.insert(cur_va, BlockTailKind::TailCall);
                        raw_edges.push((cur_va, bt, CfgEdgeKind::TailCall, None));
                    }
                } else if let Some(targets) =
                    try_resolve_switch_table(data, elf, &insns_by_va, cur_va, func_start, func_end)
                {
                    switch_tables += 1;
                    raw_tails.insert(cur_va, BlockTailKind::SwitchJump);
                    for (case_idx, tgt) in targets.into_iter().enumerate() {
                        let norm_t = norm_target(elf, tgt);
                        block_starts.insert(norm_t);
                        work.push_back(norm_t);
                        raw_edges.push((cur_va, norm_t, CfgEdgeKind::SwitchCase, Some(case_idx)));
                    }
                } else {
                    raw_tails.insert(cur_va, BlockTailKind::IndirectJump);
                }
                break;
            }

            if next_va >= func_end {
                raw_tails.insert(cur_va, BlockTailKind::Truncated);
                break;
            }
            cur_va = next_va;
        }
    }

    // Materialize split, non-overlapping basic blocks sorted by start VA.
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut cur_insns: Vec<DecodedInsn> = Vec::new();
    let mut cur_start = 0u64;
    let mut prev_end = 0u64;

    let flush_block = |blocks: &mut Vec<BasicBlock>,
                       insns: &mut Vec<DecodedInsn>,
                       start_va: u64,
                       raw_tails: &BTreeMap<u64, BlockTailKind>,
                       raw_edges: &mut Vec<(u64, u64, CfgEdgeKind, Option<usize>)>| {
        if insns.is_empty() {
            return;
        }
        let last = insns.last().unwrap();
        let last_va = last.va;
        let end_va = last_va.wrapping_add(last.len.max(1) as u64);
        let tail = raw_tails.get(&last_va).copied().unwrap_or_else(|| {
            if !last.is_ret && !last.is_jump {
                BlockTailKind::Fallthrough
            } else {
                BlockTailKind::UncondJump
            }
        });
        if tail == BlockTailKind::Fallthrough
            && !raw_edges
                .iter()
                .any(|&(f, _, k, _)| f == last_va && k == CfgEdgeKind::Fallthrough)
        {
            raw_edges.push((last_va, end_va, CfgEdgeKind::Fallthrough, None));
        }
        let id = blocks.len();
        blocks.push(BasicBlock {
            id,
            start_va,
            end_va,
            insns: std::mem::take(insns),
            tail,
        });
    };

    for (va, insn) in insns_by_va {
        let should_split = !cur_insns.is_empty()
            && (block_starts.contains(&va)
                || va != prev_end
                || raw_tails.contains_key(&cur_insns.last().unwrap().va));
        if should_split {
            flush_block(
                &mut blocks,
                &mut cur_insns,
                cur_start,
                &raw_tails,
                &mut raw_edges,
            );
        }
        if cur_insns.is_empty() {
            cur_start = va;
        }
        prev_end = va.wrapping_add(insn.len.max(1) as u64);
        cur_insns.push(insn);
    }
    flush_block(
        &mut blocks,
        &mut cur_insns,
        cur_start,
        &raw_tails,
        &mut raw_edges,
    );

    let mut va_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    let mut last_va_to_block: BTreeMap<u64, usize> = BTreeMap::new();
    for b in &blocks {
        va_to_block.insert(b.start_va, b.id);
        if let Some(last) = b.insns.last() {
            last_va_to_block.insert(last.va, b.id);
        }
    }

    let mut edges: Vec<CfgEdge> = Vec::with_capacity(raw_edges.len());
    for (from_va, to_va, kind, switch_case) in raw_edges {
        let Some(&from_block) = last_va_to_block.get(&from_va) else {
            continue;
        };
        let to_block = va_to_block.get(&to_va).copied();
        if kind == CfgEdgeKind::Fallthrough && to_block.is_none() {
            continue;
        }
        edges.push(CfgEdge {
            from_block,
            to_block,
            to_va,
            kind,
            switch_case,
        });
    }

    let computed_end = blocks
        .iter()
        .map(|b| b.end_va)
        .max()
        .unwrap_or(func_end)
        .max(func_end);

    FunctionCfg {
        func_name,
        start_va: func_start,
        end_va: computed_end,
        truncated,
        switch_tables,
        blocks,
        edges,
    }
}

#[inline]
fn norm_target(elf: &ElfBinary, va: u64) -> u64 {
    if elf.arch == Arch::Arm { va & !1 } else { va }
}

fn is_call_noreturn(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    dec: &DecodedInsn,
) -> bool {
    let mut candidate_name: Option<String> = None;
    if let Some(bt) = dec.branch_target {
        if let Some(plt) = elf.plt_by_va.get(&bt) {
            candidate_name = Some(plt.clone());
        } else if let Some(f) = find_containing_function(funcs, bt).filter(|f| f.va == bt) {
            let mut scratch = DemangleScratch::default();
            candidate_name = Some(f.display_name(data, elf, &mut scratch));
        }
    } else if let Some(lit) = dec.literal_va {
        if let Some(got) = elf.lookup_got_import(data, lit) {
            candidate_name = Some(got.into_owned());
        }
    }
    let Some(raw) = candidate_name else {
        return false;
    };
    let clean = raw
        .strip_suffix("@plt")
        .or_else(|| raw.strip_suffix("@got"))
        .unwrap_or(&raw);
    matches!(
        clean,
        "abort"
            | "__assert"
            | "__assert2"
            | "__assert_fail"
            | "__cxa_throw"
            | "__cxa_rethrow"
            | "_Unwind_Resume"
            | "__stack_chk_fail"
            | "exit"
            | "_exit"
            | "_Exit"
            | "__android_log_assert"
    ) || clean.starts_with("std::__throw_")
}

/// Resolves intra-function jump/switch tables (`AArch64`, `Thumb TBB/TBH`, `x86_64`).
/// Requires an explicit bounds check (`cmp reg, #N`) AND every entry inside `[func_start, func_end)`.
fn try_resolve_switch_table(
    data: &[u8],
    elf: &ElfBinary,
    insns_by_va: &BTreeMap<u64, DecodedInsn>,
    tail_va: u64,
    func_start: u64,
    func_end: u64,
) -> Option<Vec<u64>> {
    let mut rev: Vec<DecodedInsn> = insns_by_va
        .range(..=tail_va)
        .rev()
        .take(18)
        .map(|(_, d)| d.clone())
        .collect();
    rev.reverse();
    let window = rev.as_slice();
    let tail = window.last()?;

    let max_idx = window.iter().rev().find_map(|d| d.cmp_imm.map(|(_, v)| v))?;
    if max_idx == 0 || max_idx > 255 {
        return None;
    }
    let count = (max_idx as usize) + 1;

    match elf.arch {
        Arch::Arm if tail.is_table_branch => {
            let is_half = tail.mnemonic == "tbh";
            let table_va = tail.va.wrapping_add(4);
            let table_off = elf.va_to_offset(table_va)?;
            let stride = if is_half { 2 } else { 1 };
            let need = count.checked_mul(stride)?;
            let slice = data.get(table_off..table_off.checked_add(need)?)?;
            let mut targets = Vec::with_capacity(count);
            for i in 0..count {
                let raw_off = if is_half {
                    read_u16(slice, i * 2, elf.is_le).ok()? as u64
                } else {
                    slice[i] as u64
                };
                let target = table_va.wrapping_add(raw_off * 2);
                if target < func_start || target >= func_end {
                    return None;
                }
                targets.push(target);
            }
            Some(targets)
        }
        Arch::AArch64 => {
            let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
            let mut table_candidates: Vec<(u64, u64)> = Vec::new();
            let mut anchors: Vec<u64> = Vec::new();
            let mut elem_width: u8 = 0;

            for (idx, insn) in window.iter().enumerate() {
                if let Some((dva, _)) = step_adrp_state(&mut adrp_pages, idx, insn) {
                    table_candidates.push((dva, insn.va));
                }
                if insn.mnemonic == "adr" {
                    if let Some(lit) = insn.literal_va {
                        anchors.push(lit);
                        table_candidates.push((lit, insn.va));
                    }
                }
                if let Some(m) = insn.mem_op {
                    if !m.is_write && m.index.is_some() {
                        elem_width = m.width_bytes;
                    }
                }
            }
            if elem_width == 0 {
                return None;
            }
            anchors.push(tail.va);

            for &(table_va, _) in table_candidates.iter().rev() {
                let Some(toff) = elf.va_to_offset(table_va) else {
                    continue;
                };
                if elem_width == 8 {
                    let need = count.checked_mul(8)?;
                    let Some(slice) = data.get(toff..toff.checked_add(need)?) else {
                        continue;
                    };
                    let mut out = Vec::with_capacity(count);
                    let mut ok = true;
                    for i in 0..count {
                        let tgt = read_u64(slice, i * 8, elf.is_le).unwrap_or(0);
                        if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                            ok = false;
                            break;
                        }
                        out.push(tgt);
                    }
                    if ok {
                        return Some(out);
                    }
                } else if elem_width == 4 {
                    let need = count.checked_mul(4)?;
                    let Some(slice) = data.get(toff..toff.checked_add(need)?) else {
                        continue;
                    };
                    for &base in anchors.iter().chain(std::iter::once(&table_va)) {
                        for shift in [0i64, 2i64] {
                            let mut out = Vec::with_capacity(count);
                            let mut ok = true;
                            for i in 0..count {
                                let v = read_u32(slice, i * 4, elf.is_le).unwrap_or(0) as i32 as i64;
                                let tgt = (base as i64).wrapping_add(v.wrapping_shl(shift as u32)) as u64;
                                if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                                    ok = false;
                                    break;
                                }
                                out.push(tgt);
                            }
                            if ok {
                                return Some(out);
                            }
                        }
                    }
                } else if elem_width == 1 || elem_width == 2 {
                    let stride = elem_width as usize;
                    let need = count.checked_mul(stride)?;
                    let Some(slice) = data.get(toff..toff.checked_add(need)?) else {
                        continue;
                    };
                    for &base in &anchors {
                        let mut out = Vec::with_capacity(count);
                        let mut ok = true;
                        for i in 0..count {
                            let v = if stride == 2 {
                                read_u16(slice, i * 2, elf.is_le).unwrap_or(0) as i64
                            } else {
                                slice[i] as i64
                            };
                            let tgt = base.wrapping_add((v * 4) as u64);
                            if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                                ok = false;
                                break;
                            }
                            out.push(tgt);
                        }
                        if ok {
                            return Some(out);
                        }
                    }
                }
            }
            None
        }
        Arch::X86_64 => {
            let table_va = window
                .iter()
                .rev()
                .find(|d| d.mnemonic == "lea" && d.literal_va.is_some())
                .and_then(|d| d.literal_va)?;
            let toff = elf.va_to_offset(table_va)?;
            let need = count.checked_mul(4)?;
            let slice = data.get(toff..toff.checked_add(need)?)?;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let disp = read_u32(slice, i * 4, true).ok()? as i32 as i64;
                let tgt = (table_va as i64).wrapping_add(disp) as u64;
                if tgt < func_start || tgt >= func_end {
                    return None;
                }
                out.push(tgt);
            }
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::functions::FunctionSource;
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    fn make_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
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
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    #[test]
    fn builds_cfg_with_conditional_loop_and_tail_call() {
        // 0x1000: mov w0, #0          (52800000)
        // 0x1004: cmp w0, #3          (71000C1F)  [loop head target]
        // 0x1008: b.eq +0xC (->1014)  (54000060)
        // 0x100C: add w0, w0, #1      (11000400)
        // 0x1010: b -0xC (->1004)     (17FFFFFD)
        // 0x1014: b +0xEC (->1100)    (1400003B) [tail call outside fn]
        let words = [
            0x5280_0000u32,
            0x7100_0C1F,
            0x5400_0060,
            0x1100_0400,
            0x17FF_FFFD,
            0x1400_003B,
        ];
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);

        // Expect 4 blocks:
        // B0: [0x1000] (Fallthrough -> B1)
        // B1: [0x1004, 0x1008] (CondTrue -> B3 @ 0x1014, CondFalse -> B2 @ 0x100C)
        // B2: [0x100C, 0x1010] (UncondJump -> B1 @ 0x1004)
        // B3: [0x1014] (TailCall -> 0x1100)
        assert_eq!(cfg.blocks.len(), 4);
        assert_eq!(cfg.blocks[0].start_va, 0x1000);
        assert_eq!(cfg.blocks[0].tail, BlockTailKind::Fallthrough);
        assert_eq!(cfg.blocks[1].start_va, 0x1004);
        assert_eq!(cfg.blocks[1].tail, BlockTailKind::CondBranch);
        assert_eq!(cfg.blocks[2].start_va, 0x100C);
        assert_eq!(cfg.blocks[2].tail, BlockTailKind::UncondJump);
        assert_eq!(cfg.blocks[3].start_va, 0x1014);
        assert_eq!(cfg.blocks[3].tail, BlockTailKind::TailCall);

        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::CondTrue && e.to_block == Some(3)));
        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::CondFalse && e.to_block == Some(2)));
        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::UncondJump && e.to_block == Some(1)));
        assert!(cfg.edges.iter().any(|e| e.kind == CfgEdgeKind::TailCall && e.to_va == 0x1100));
    }

    #[test]
    fn resolves_thumb_tbb_switch_table() {
        // Thumb-2 switch at 0x1000..0x1020:
        // 0x1000: cmp r0, #2          (2802)
        // 0x1002: bhi +0x10 (->1016)  (D808)
        // 0x1004: tbb [pc, r0]        (E8DF F000) -> table at 0x1008
        // 0x1008 ($d table): [0x03, 0x05, 0x07] -> +6 (0x100E), +10 (0x1012), +14 (0x1016)
        // Pad byte at 0x100B: 0x00
        // 0x100E: movs r0, #1; bx lr  (2001 4770)
        // 0x1012: movs r0, #2; bx lr  (2002 4770)
        // 0x1016: movs r0, #9; bx lr  (2009 4770)
        let bytes: Vec<u8> = vec![
            0x02, 0x28,             // 0x1000: cmp r0, #2
            0x08, 0xD8,             // 0x1002: bhi 0x1016
            0xDF, 0xE8, 0x00, 0xF0, // 0x1004: tbb [pc, r0]
            0x03, 0x05, 0x07, 0x00, // 0x1008: jump table bytes + pad
            0x00, 0xBF,             // 0x100C: nop
            0x01, 0x20, 0x70, 0x47, // 0x100E: case 0
            0x02, 0x20, 0x70, 0x47, // 0x1012: case 1
            0x09, 0x20, 0x70, 0x47, // 0x1016: case 2 / default
        ];
        use crate::binary::elf::ArmMapEntry;
        let elf = ElfBinary {
            is_64: false,
            is_le: true,
            arch: Arch::Arm,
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
            arm_map: vec![
                ArmMapEntry { va: 0x1000, mode: ArmMode::Thumb, priority: 3 },
                ArmMapEntry { va: 0x1008, mode: ArmMode::Data, priority: 3 },
                ArmMapEntry { va: 0x100E, mode: ArmMode::Thumb, priority: 3 },
            ],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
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
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        let switch_targets: Vec<u64> = cfg
            .edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .map(|e| e.to_va)
            .collect();
        assert_eq!(switch_targets, vec![0x100E, 0x1012, 0x1016]);
    }
}
