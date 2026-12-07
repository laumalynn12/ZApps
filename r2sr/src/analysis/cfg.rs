//! Lazy per-function Control-Flow Graph (CFG) and switch/jump-table resolver.

use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{read_u16, read_u32, read_u64, Arch, ArmMode, ElfBinary};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_CFG_BYTES: u64 = 0x4_0000; // 256 KiB cap for giant functions
const MAX_CFG_INSNS: usize = 8192;
const MAX_CFG_BLOCKS: usize = 512;
/// Largest switch table resolved (entries = bound + 1). Tables larger than
/// this are left unresolved rather than risking a bogus thousand-edge fan-out.
const MAX_SWITCH_CASES: u64 = 1024;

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
    /// `(br_va, default_va)` for each resolved switch: the default
    /// target is the bounds-check branch target (`cmp; b.hi default`)
    /// from the predecessor block that falls through into the switch
    /// block. The lift uses it to fill `BlockTerm::Switch::default_block`.
    pub switch_defaults: Vec<(u64, u64)>,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
}

impl FunctionCfg {
    /// Default target VA of the switch whose `br` is at `br_va`, if the
    /// bounds-check predecessor exposes one.
    pub fn switch_default_va(&self, br_va: u64) -> Option<u64> {
        self.switch_defaults
            .iter()
            .find(|(b, _)| *b == br_va)
            .map(|(_, d)| *d)
    }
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

    // Decode passes: the worklist drains reachable blocks; a second pass
    // then retries switch resolution for still-unresolved indirect jumps
    // (a `cmp` in a predecessor block may only decode after the `br`) and
    // resolves constant `br` targets as tail calls. Newly resolved switch
    // cases are queued and decoded by the next drain; the loop ends once a
    // pass converts no further indirect jump.
    loop {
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
                        raw_tails
                            .entry(prev.va)
                            .or_insert(BlockTailKind::Fallthrough);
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
                let dec =
                    decode_instruction_ex(elf.arch, cur_va, &data[off..], elf.is_le, is_thumb);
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

                let pc_add_jump = elf.arch == Arch::Arm
                    && dec.mnemonic == "add"
                    && dec.cond.is_none()
                    && dec.branch_target.is_none()
                    && (dec.arm_regs_written >> 15) & 1 != 0;
                if dec.is_jump || pc_add_jump {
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
                    } else if let Some(targets) = try_resolve_switch_table(
                        data,
                        elf,
                        &insns_by_va,
                        cur_va,
                        func_start,
                        func_end,
                    ) {
                        switch_tables += 1;
                        raw_tails.insert(cur_va, BlockTailKind::SwitchJump);
                        for (case_idx, tgt) in targets.into_iter().enumerate() {
                            let norm_t = norm_target(elf, tgt);
                            block_starts.insert(norm_t);
                            work.push_back(norm_t);
                            raw_edges.push((
                                cur_va,
                                norm_t,
                                CfgEdgeKind::SwitchCase,
                                Some(case_idx),
                            ));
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

        let mut progressed = false;
        let unresolved: Vec<u64> = raw_tails
            .iter()
            .filter(|(_, t)| **t == BlockTailKind::IndirectJump)
            .map(|(va, _)| *va)
            .collect();
        for br_va in unresolved {
            if let Some(targets) =
                try_resolve_switch_table(data, elf, &insns_by_va, br_va, func_start, func_end)
            {
                switch_tables += 1;
                raw_tails.insert(br_va, BlockTailKind::SwitchJump);
                for (case_idx, tgt) in targets.into_iter().enumerate() {
                    let norm_t = norm_target(elf, tgt);
                    if block_starts.insert(norm_t) {
                        work.push_back(norm_t);
                    }
                    raw_edges.push((br_va, norm_t, CfgEdgeKind::SwitchCase, Some(case_idx)));
                }
                progressed = true;
            } else if let Some((tail_kind, to_va, kind)) = resolve_br_tail_call(
                elf,
                &insns_by_va,
                &block_starts,
                br_va,
                func_start,
                func_end,
            ) {
                raw_tails.insert(br_va, tail_kind);
                if kind == CfgEdgeKind::UncondJump && block_starts.insert(to_va) {
                    work.push_back(to_va);
                }
                raw_edges.push((br_va, to_va, kind, None));
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    // Stripped ARM32 libs lose $d mapping symbols, so literal-pool words
    // decode as instructions. Drop instructions at pc-relative load
    // targets inside this function (never branch targets) so the CFG
    // matches the unstripped shape; iterate since pool words decoded as
    // instructions can fabricate further targets.
    if elf.arch == Arch::Arm {
        let protected: BTreeSet<u64> = raw_edges
            .iter()
            .filter(|(_, _, kind, _)| *kind != CfgEdgeKind::Fallthrough)
            .map(|(_, to, _, _)| *to)
            .collect();
        for _ in 0..4 {
            let pool: BTreeSet<u64> = insns_by_va
                .values()
                .filter_map(|i| i.arm_ldr_pc.map(|(_, va)| va))
                .filter(|t| {
                    *t >= func_start
                        && *t < func_end
                        && t % 4 == 0
                        && !protected.contains(t)
                        && insns_by_va.contains_key(t)
                })
                .collect();
            if pool.is_empty() {
                break;
            }
            let in_pool = |va: u64| pool.range(..=va).next_back().is_some_and(|t| va < t + 4);
            insns_by_va.retain(|va, _| !in_pool(*va));
            raw_tails.retain(|va, _| !in_pool(*va));
            raw_edges.retain(|(from, _, _, _)| !in_pool(*from));
        }
    }

    // Materialize split, non-overlapping basic blocks sorted by start VA.
    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut cur_insns: Vec<DecodedInsn> = Vec::new();
    let mut cur_start = 0u64;
    let mut prev_end = 0u64;

    let flush_block =
        |blocks: &mut Vec<BasicBlock>,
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
            let tail = raw_tails.get(&last_va).copied().unwrap_or({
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

    // Default target per switch. The bounds check lives in a
    // predecessor block that ends in a `CondBranch`: one edge falls
    // through into the switch block, the other (the `b.hi` target)
    // is the default. The default block may also be a case target
    // (Tick: cases 4 and 9 == default 0x2f7b91c), so case targets are
    // deliberately *not* excluded here.
    let mut switch_defaults: Vec<(u64, u64)> = Vec::new();
    for b in &blocks {
        if b.tail != BlockTailKind::SwitchJump {
            continue;
        }
        let Some(br_insn) = b.insns.last() else {
            continue;
        };
        let br_va = br_insn.va;
        'outer: for e in &edges {
            if e.to_block != Some(b.id)
                || !matches!(e.kind, CfgEdgeKind::CondTrue | CfgEdgeKind::CondFalse)
            {
                continue;
            }
            for sib in &edges {
                if sib.from_block != e.from_block || sib.to_va == e.to_va {
                    continue;
                }
                let sib_is_other_cond = matches!(
                    (e.kind, sib.kind),
                    (CfgEdgeKind::CondTrue, CfgEdgeKind::CondFalse)
                        | (CfgEdgeKind::CondFalse, CfgEdgeKind::CondTrue)
                );
                if sib_is_other_cond
                    && sib.to_va >= func_start
                    && sib.to_va < func_end
                    && sib.to_va != b.start_va
                {
                    switch_defaults.push((br_va, sib.to_va));
                    break 'outer;
                }
            }
        }
    }
    switch_defaults.sort_unstable();
    switch_defaults.dedup();

    FunctionCfg {
        func_name,
        start_va: func_start,
        end_va: computed_end,
        truncated,
        switch_tables,
        switch_defaults,
        blocks,
        edges,
    }
}

#[inline]
fn norm_target(elf: &ElfBinary, va: u64) -> u64 {
    if elf.arch == Arch::Arm {
        va & !1
    } else {
        va
    }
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
    // Demangled C++ names carry namespaces and argument lists
    // (`FDebug::AssertFailed(char const*,...)`), so exact matching never
    // fires for them; strip the argument list first, then match the
    // remaining qualified name exactly or by stable substring.
    let base = clean.split('(').next().unwrap_or(clean);
    matches!(
        base,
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
            | "FDebug::AssertFailed"
            | "_ZSt9terminatev"
    ) || base.contains("AssertFailed")
        || base.starts_with("FDebug::AssertFailed")
        || base.contains("__android_log_assert")
        || base.contains("__cxa_throw")
        || base.contains("__cxa_rethrow")
        || base.contains("__builtin_trap")
        || base.contains("_Unwind_Resume")
        || base.contains("__stack_chk_fail")
        || base.starts_with("std::__throw_")
        || base.ends_with("::terminate")
        || base == "terminate"
}

/// Straight-line AArch64 register tracker shared by the switch resolver
/// and the `br` tail-call resolver: folds ADRP+ADD / ADR / `mov` imm /
/// `mov` reg into per-register resolved addresses (`addr`) and constants
/// (`konst`). Any other write clears both slots for that register, so a
/// value only survives while the register is provably untouched.
fn track_a64_reg(
    addr: &mut [Option<u64>; 32],
    konst: &mut [Option<u64>; 32],
    insn: &DecodedInsn,
    elf: &ElfBinary,
) {
    let mut written = insn.a64_regs_written;
    if let Some((rd, page)) = insn.adrp_reg {
        addr[(rd & 31) as usize] = Some(page);
        konst[(rd & 31) as usize] = None;
        written &= !(1u32 << rd);
    } else if let Some((rd, rn, imm)) = insn.add_imm_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni].map(|p| (p as i64).wrapping_add(imm) as u64);
        konst[rdi] = konst[rni].map(|c| (c as i64).wrapping_add(imm) as u64);
        written &= !(1u32 << rd);
    } else if let Some((rd, rn, imm)) = insn.sub_imm_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni].map(|p| (p as i64).wrapping_sub(imm) as u64);
        konst[rdi] = konst[rni].map(|c| (c as i64).wrapping_sub(imm) as u64);
        written &= !(1u32 << rd);
    } else if let Some((rd, rn)) = insn.mov_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni];
        konst[rdi] = konst[rni];
        written &= !(1u32 << rd);
    } else if let Some((rd, v)) = insn.mov_imm {
        let rdi = (rd & 31) as usize;
        addr[rdi] = if elf.va_to_offset(v).is_some() {
            Some(v)
        } else {
            None
        };
        konst[rdi] = Some(v);
        written &= !(1u32 << rd);
    }
    while written != 0 {
        let b = written.trailing_zeros() as usize;
        if b < 32 {
            addr[b] = None;
            konst[b] = None;
        }
        written &= written - 1;
    }
}

/// Parses an AArch64 GPR token (`x0`..`x30`, `w0`..`w30`) from an operand
/// string; `None` for the zero register, `sp`, and unparsable tokens.
fn parse_a64_gpr_token(tok: &str) -> Option<u8> {
    let t = tok.trim();
    let num = t.strip_prefix('x').or_else(|| t.strip_prefix('w'))?;
    if num.is_empty() {
        return None;
    }
    let n: u8 = num.parse().ok()?;
    if n > 30 {
        None
    } else {
        Some(n)
    }
}

/// `and xD, xS, #0xffffffff` (and the 64-bit `#0xffffffffffffffff` form)
/// is a plain 32-bit copy of xS into xD — the pattern the Tick switch uses
/// (`and x8, x21, #0xffffffff`). Returns (dst, src) for such a copy.
fn and_copy_pair(insn: &DecodedInsn) -> Option<(u8, u8)> {
    if insn.mnemonic != "and" {
        return None;
    }
    let mut parts = insn.operands.split(',');
    let rd = parse_a64_gpr_token(parts.next()?)?;
    let rn = parse_a64_gpr_token(parts.next()?)?;
    let mask = parts.next()?.trim().strip_prefix('#')?;
    let mask_val = mask
        .strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())?;
    if mask_val == 0xffff_ffff || mask_val == 0xffff_ffff_ffff_ffff {
        Some((rd, rn))
    } else {
        None
    }
}

/// Follows `mov` / `and`-mask copies from `start`, returning the chain of
/// registers that may hold the same switch index (innermost first).
/// Bounded so a copy cycle can never loop forever.
fn alias_chain(copy_src: &[Option<u8>; 32], start: u8) -> Vec<u8> {
    let mut chain = vec![start & 31];
    let mut cur = start & 31;
    for _ in 0..4 {
        match copy_src[cur as usize] {
            Some(src) if !chain.contains(&src) => {
                chain.push(src);
                cur = src;
            }
            _ => break,
        }
    }
    chain
}

/// An indexed table load seen by the switch scan, with the table base live
/// at the load and the alias chain of its index register snapshotted there.
struct IndexedLoad {
    base: u8,
    base_addr: Option<u64>,
    chain: Vec<u8>,
    width: u8,
}

/// A register-offset `add` (`add rd, rn, rm, <ext> #shift`) seen by the
/// switch scan, with the base address live at the `add` and the alias
/// chain of its index register snapshotted there.
struct RegAdd {
    rd: u8,
    base_addr: Option<u64>,
    chain: Vec<u8>,
    shift: u32,
}

/// Tries one AArch64 jump-table candidate: reads `count` entries of
/// `elem_width` bytes at `table_va` for each base in `bases` (first match
/// wins) and validates every target (inside the function, 4-aligned).
/// 8-byte entries are absolute addresses; 4-byte entries are signed
/// offsets from the base, scaled by each shift in `shifts`; 1/2-byte
/// entries are offsets scaled by 4.
fn try_a64_table(
    data: &[u8],
    elf: &ElfBinary,
    bases: &[u64],
    shifts: &[u32],
    elem_width: u8,
    count: usize,
    func_range: std::ops::Range<u64>,
) -> Option<Vec<u64>> {
    let (func_start, func_end) = (func_range.start, func_range.end);
    for &table_va in bases {
        let Some(toff) = elf.va_to_offset(table_va) else {
            continue;
        };
        match elem_width {
            8 => {
                let need = count.checked_mul(8)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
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
            }
            4 => {
                let need = count.checked_mul(4)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
                for &shift in shifts {
                    let mut out = Vec::with_capacity(count);
                    let mut ok = true;
                    for i in 0..count {
                        let v = read_u32(slice, i * 4, elf.is_le).unwrap_or(0) as i32 as i64;
                        let tgt = (table_va as i64).wrapping_add(v.wrapping_shl(shift)) as u64;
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
            1 | 2 => {
                let stride = elem_width as usize;
                let need = count.checked_mul(stride)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
                let mut out = Vec::with_capacity(count);
                let mut ok = true;
                for i in 0..count {
                    let v = if stride == 2 {
                        read_u16(slice, i * 2, elf.is_le).unwrap_or(0) as i64
                    } else {
                        slice[i] as i64
                    };
                    let tgt = table_va.wrapping_add((v * 4) as u64);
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
            _ => {}
        }
    }
    None
}

/// Resolves a constant `br xN` target by simulating the straight-line run
/// of instructions ending at the `br` (never crossing a block start, so
/// only values set on this path are visible). Returns the tail kind, the
/// target VA, and the edge kind: an in-function target is an unconditional
/// jump, an out-of-function target is a tail call.
fn resolve_br_tail_call(
    elf: &ElfBinary,
    insns_by_va: &BTreeMap<u64, DecodedInsn>,
    block_starts: &BTreeSet<u64>,
    br_va: u64,
    func_start: u64,
    func_end: u64,
) -> Option<(BlockTailKind, u64, CfgEdgeKind)> {
    let br = insns_by_va.get(&br_va)?;
    let target_reg = br.indirect_reg?;
    let mut run: Vec<DecodedInsn> = Vec::new();
    let mut cur_va = br_va;
    for _ in 0..64 {
        if block_starts.contains(&cur_va) {
            break;
        }
        let Some((&prev_va, prev)) = insns_by_va.range(..cur_va).next_back() else {
            break;
        };
        if prev_va.wrapping_add(prev.len.max(1) as u64) != cur_va {
            break;
        }
        if prev.is_call || prev.is_jump || prev.is_cond_branch || prev.is_ret {
            break;
        }
        run.push(prev.clone());
        cur_va = prev_va;
    }
    run.reverse();
    let mut addr: [Option<u64>; 32] = [None; 32];
    let mut konst: [Option<u64>; 32] = [None; 32];
    for insn in &run {
        track_a64_reg(&mut addr, &mut konst, insn, elf);
    }
    let target = addr[(target_reg & 31) as usize].or(konst[(target_reg & 31) as usize])?;
    if target >= func_start && target < func_end {
        Some((
            BlockTailKind::UncondJump,
            norm_target(elf, target),
            CfgEdgeKind::UncondJump,
        ))
    } else {
        Some((BlockTailKind::TailCall, target, CfgEdgeKind::TailCall))
    }
}

/// Resolves intra-function jump/switch tables (`AArch64`, `Thumb TBB/TBH`, `x86_64`).
/// Requires an explicit bounds check (`cmp reg, #N`, `cmp` reg-reg with a
/// known constant, or `subs`) AND every entry inside `[func_start, func_end)`.
/// The AArch64 scan covers the whole function prefix (no instruction-window
/// cap): table bases hoisted far above the `br` resolve, and the bound and
/// the table load are tied to the SAME index register (following `mov` /
/// `and`-mask copies), so an unrelated indexed load or `cmp` cannot hijack
/// either one. The resolver is run once when the `br` decodes and again as
/// a second pass after all blocks are decoded,
/// because a `cmp` in a predecessor block may decode after the `br`.
/// Immediate of `add rd, pc, #imm` (ARM mode), if `insn` has that shape.
fn arm_add_pc_imm_value(insn: &DecodedInsn, rd: u8) -> Option<u64> {
    if insn.len != 4 {
        return None;
    }
    let w = u32::from_le_bytes(insn.raw[..4].try_into().ok()?);
    if (w >> 21) & 0x7F != 0b001_0100 || (w >> 16) & 0xF != 15 || (w >> 12) & 0xF != rd as u32 {
        return None;
    }
    let imm8 = (w & 0xFF) as u32;
    let rot = ((w >> 8) & 0xF) * 2;
    Some(imm8.rotate_right(rot) as u64)
}

fn try_resolve_switch_table(
    data: &[u8],
    elf: &ElfBinary,
    insns_by_va: &BTreeMap<u64, DecodedInsn>,
    tail_va: u64,
    func_start: u64,
    func_end: u64,
) -> Option<Vec<u64>> {
    // The whole function prefix up to the `br` — no instruction-window cap,
    // so table bases hoisted far above the `br` (30 insns in Tick) are seen.
    let window: Vec<DecodedInsn> = insns_by_va
        .range(func_start..=tail_va)
        .map(|(_, d)| d.clone())
        .collect();
    let tail = window.last()?;

    match elf.arch {
        Arch::Arm if tail.is_table_branch => {
            let max_idx = window
                .iter()
                .rev()
                .find_map(|d| d.cmp_imm.map(|(_, v)| v))?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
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
        Arch::Arm => {
            // `add rn, pc, #imm; ldr rt, [rn, ri, lsl #2]; add pc, rn, rt`:
            // table entries are signed byte offsets from the table base.
            // ponytail: ARM-mode encoding only; Thumb `add pc` tables use
            // `tbb` or a literal load, already handled above / via ldr pc.
            if elf.arm_mode_at(tail.va) != ArmMode::Arm {
                return None;
            }
            let tail_off = elf.va_to_offset(tail.va)?;
            let w = read_u32(data, tail_off, elf.is_le).ok()?;
            if (w >> 21) & 0x7F != 0b000_0100 || (w >> 12) & 0xF != 15 {
                return None;
            }
            let rn = ((w >> 16) & 0xF) as u8;
            let rm = (w & 0xF) as u8;
            let load = window.iter().rev().find(|d| {
                d.mem_op.is_some_and(|m| {
                    !m.is_write
                        && m.base == rn
                        && m.index.is_some()
                        && m.reg == rm
                        && m.width_bytes == 4
                })
            })?;
            // Register-offset load scaled by 4 (`lsl #2`); mem_op.shift is
            // unset for ARM, so read the scale from the raw encoding.
            let lw = u32::from_le_bytes(load.raw[..4].try_into().ok()?);
            if (lw >> 25) & 1 != 1 || (lw >> 7) & 0x1F != 2 || (lw >> 5) & 0b11 != 0 {
                return None;
            }
            let load_idx = load.mem_op?.index?;
            let max_idx = window.iter().rev().find_map(|d| match d.cmp_imm {
                Some((r, v)) if r == load_idx => Some(v),
                _ => None,
            })?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
            let base_insn = window
                .iter()
                .rev()
                .find(|d| d.va < load.va && arm_add_pc_imm_value(d, rn).is_some())?;
            let table_va = base_insn
                .va
                .wrapping_add(8)
                .wrapping_add(arm_add_pc_imm_value(base_insn, rn)?);
            let table_off = elf.va_to_offset(table_va)?;
            let mut targets = Vec::with_capacity(count);
            for i in 0..count {
                let entry = read_u32(data, table_off + i * 4, elf.is_le).ok()?
                    as i32 as i64;
                let target = (table_va as i64).wrapping_add(entry) as u64;
                if target < func_start || target >= func_end {
                    return None;
                }
                targets.push(target);
            }
            Some(targets)
        }
        Arch::AArch64 => {
            // Forward pass over the whole function prefix: per-register
            // resolved addresses/constants, reg-copy aliases, indexed
            // loads (with the table base live at the load), comparison
            // bounds, `adr` anchors, and register-offset `add`s.
            let mut addr: [Option<u64>; 32] = [None; 32];
            let mut konst: [Option<u64>; 32] = [None; 32];
            let mut copy_src: [Option<u8>; 32] = [None; 32];
            let mut loads: Vec<IndexedLoad> = Vec::new();
            let mut bounds: Vec<(u8, u64)> = Vec::new();
            let mut anchors: Vec<u64> = Vec::new();
            let mut add_exts: Vec<RegAdd> = Vec::new();
            for insn in &window {
                if let Some((r, v)) = insn.cmp_imm {
                    bounds.push((r, v));
                }
                if let Some((rn, rm)) = insn.cmp_reg {
                    if let Some(c) = konst[(rm & 31) as usize] {
                        bounds.push((rn, c));
                    }
                }
                if insn.mnemonic == "subs" {
                    if let Some((_rd, rn, imm)) = insn.sub_imm_pair {
                        bounds.push((rn, imm as u64));
                    }
                }
                if insn.mnemonic == "adds" {
                    // `adds xzr, rn, #imm` is the `cmn rn, #imm` alias: it
                    // compares rn against -imm.
                    if let Some((rd, rn, imm)) = insn.add_imm_pair {
                        if rd == 31 {
                            bounds.push((rn, (imm as u64).wrapping_neg()));
                        }
                    }
                }
                if insn.mnemonic == "adr" {
                    if let Some(lit) = insn.literal_va {
                        anchors.push(lit);
                    }
                }
                if let Some((rd, rn, rm, _ext, shift)) = insn.add_reg_extend {
                    add_exts.push(RegAdd {
                        rd,
                        base_addr: addr[(rn & 31) as usize],
                        chain: alias_chain(&copy_src, rm),
                        shift,
                    });
                }
                if let Some(m) = insn.mem_op {
                    if !m.is_write {
                        if let Some(idx) = m.index {
                            loads.push(IndexedLoad {
                                base: m.base,
                                base_addr: addr[(m.base & 31) as usize],
                                chain: alias_chain(&copy_src, idx),
                                width: m.width_bytes,
                            });
                        }
                    }
                }
                let copy_dst = insn
                    .mov_pair
                    .map(|(rd, _)| rd)
                    .or_else(|| and_copy_pair(insn).map(|(rd, _)| rd));
                if let Some((rd, rn)) = insn.mov_pair {
                    copy_src[(rd & 31) as usize] = Some(rn & 31);
                } else if let Some((rd, rn)) = and_copy_pair(insn) {
                    copy_src[(rd & 31) as usize] = Some(rn);
                }
                track_a64_reg(&mut addr, &mut konst, insn, elf);
                // A copy alias dies when its destination is rewritten by
                // anything other than the copy itself.
                let mut w = insn.a64_regs_written;
                while w != 0 {
                    let b = w.trailing_zeros() as usize;
                    if b < 32 && Some(b as u8) != copy_dst.map(|r| r & 31) {
                        copy_src[b] = None;
                    }
                    w &= w - 1;
                }
            }

            // The `br` target register: the table load's destination (after
            // the `add base` step) or the no-load `add` destination.
            let br_reg = tail.indirect_reg;
            // Shifts: a no-load `add` pins its own shift; otherwise both
            // i32-offset conventions (raw and word-scaled) are tried.
            let mut shifts: Vec<u32> = Vec::new();
            if let Some(add) = add_exts.iter().rev().find(|a| Some(a.rd) == br_reg) {
                shifts.push(add.shift);
            }
            for s in [0u32, 2] {
                if !shifts.contains(&s) {
                    shifts.push(s);
                }
            }
            anchors.push(tail.va);

            // Bound lookup: the nearest comparison (in VA order) on the
            // load's own index register or one of its copies.
            let bound_for = |chain: &[u8]| -> Option<u64> {
                bounds
                    .iter()
                    .rev()
                    .find(|(r, _)| chain.contains(r))
                    .map(|(_, v)| *v)
            };

            // 1. Indexed-load tables (nearest the `br` first).
            for load in loads.iter().rev() {
                let Some(max_idx) = bound_for(&load.chain) else {
                    continue;
                };
                if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                    continue;
                }
                let count = (max_idx as usize) + 1;
                // The base live at the load first, then the base live at
                // the `br` (same register, set in a block that decodes
                // later in VA order), then `adr` anchors and the `br` VA.
                let mut bases: Vec<u64> = Vec::new();
                if let Some(b) = load.base_addr {
                    bases.push(b);
                }
                if let Some(b) = addr[(load.base & 31) as usize] {
                    if !bases.contains(&b) {
                        bases.push(b);
                    }
                }
                for a in &anchors {
                    if !bases.contains(a) {
                        bases.push(*a);
                    }
                }
                if let Some(targets) = try_a64_table(
                    data,
                    elf,
                    &bases,
                    &shifts,
                    load.width,
                    count,
                    func_start..func_end,
                ) {
                    return Some(targets);
                }
            }

            // 2. No-load branch tables: `adr xBase; add xTgt, xBase, wOff,
            // <ext> #n; br xTgt` — the targets are the table entries
            // themselves (one branch instruction per case), spaced by the
            // shift the `add` carries.
            for add in add_exts.iter().rev() {
                if Some(add.rd) != br_reg {
                    continue;
                }
                let Some(base) = add.base_addr else {
                    continue;
                };
                if add.shift > 4 {
                    continue;
                }
                let Some(max_idx) = bound_for(&add.chain) else {
                    continue;
                };
                if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                    continue;
                }
                let count = (max_idx as usize) + 1;
                let Some(stride) = 1u64.checked_shl(add.shift) else {
                    continue;
                };
                let mut out = Vec::with_capacity(count);
                let mut ok = true;
                for i in 0..count {
                    let tgt = base.wrapping_add((i as u64).wrapping_mul(stride));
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
            None
        }
        Arch::X86_64 => {
            let max_idx = window
                .iter()
                .rev()
                .find_map(|d| d.cmp_imm.map(|(_, v)| v))?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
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

    fn make_arm_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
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
    fn stripped_arm_literal_pool_is_not_decoded_as_code() {
        // 0x1000: ldr r0, [pc, #0x10] (->0x1018)   E59F0010
        // 0x1004: ldr r1, [pc, #0x10] (->0x101c)   E59F1010
        // 0x1008: add r0, r0, r1                   E0800001
        // 0x100c: cmp r0, #0                       E3500000
        // 0x1010: b.eq 0x1024                      0A000003
        // 0x1014: add r0, r0, #1                   E2800001
        // 0x1018: pool word 0x10                   00000010
        // 0x101c: pool word 0x3c                   0000003C
        // 0x1020: add r2, r2, #2                   E2822002
        // 0x1024: bx lr                            E12FFF1E
        let words = [
            0xE59F_0010u32,
            0xE59F_1010,
            0xE080_0001,
            0xE350_0000,
            0x0A00_0003,
            0xE280_0001,
            0x0000_0010,
            0x0000_003C,
            0xE282_2002,
            0xE12F_FF1E,
        ];
        let (bytes, elf, funcs) = make_arm_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        for block in &cfg.blocks {
            for insn in &block.insns {
                assert!(
                    !(0x1018..0x1020).contains(&insn.va),
                    "pool word at {:#x} decoded as code",
                    insn.va
                );
            }
        }
        assert!(cfg
            .blocks
            .iter()
            .any(|b| b.start_va == 0x1020 && b.insns.len() == 1));
    }

    #[test]
    fn stripped_arm_add_pc_switch_table_resolves() {
        // 0x1000: and r1, r0, #7                  E2001007
        // 0x1004: cmp r1, #3                      E3510003
        // 0x1008: bhi 0x1028                      8A000006
        // 0x100c: add r2, pc, #4 (->0x1018)       E28F2004
        // 0x1010: ldr r1, [r2, r1, lsl #2]        E7921101
        // 0x1014: add pc, r2, r1                  E082F001
        // 0x1018..0x1028: table entries 0x10,0x14,0x18,0x1c
        // 0x1028: add r0, r0, #1                  E2800001
        // 0x102c: add r0, r0, #2                  E2800002
        // 0x1030: add r0, r0, #3                  E2800003
        // 0x1034: bx lr                           E12FFF1E
        let words = [
            0xE200_1007u32,
            0xE351_0003,
            0x8A00_0006,
            0xE28F_2004,
            0xE792_1101,
            0xE082_F001,
            0x0000_0010,
            0x0000_0014,
            0x0000_0018,
            0x0000_001C,
            0xE280_0001,
            0xE280_0002,
            0xE280_0003,
            0xE12F_FF1E,
        ];
        let (bytes, elf, funcs) = make_arm_elf(&words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let cases = cfg
            .edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .count();
        assert_eq!(cases, 4, "edges: {:?}", cfg.edges);
        for block in &cfg.blocks {
            for insn in &block.insns {
                assert!(
                    !(0x1018..0x1028).contains(&insn.va),
                    "table word at {:#x} decoded as code",
                    insn.va
                );
            }
        }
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

        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::CondTrue && e.to_block == Some(3)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::CondFalse && e.to_block == Some(2)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::UncondJump && e.to_block == Some(1)));
        assert!(cfg
            .edges
            .iter()
            .any(|e| e.kind == CfgEdgeKind::TailCall && e.to_va == 0x1100));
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
            0x02, 0x28, // 0x1000: cmp r0, #2
            0x08, 0xD8, // 0x1002: bhi 0x1016
            0xDF, 0xE8, 0x00, 0xF0, // 0x1004: tbb [pc, r0]
            0x03, 0x05, 0x07, 0x00, // 0x1008: jump table bytes + pad
            0x00, 0xBF, // 0x100C: nop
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
                ArmMapEntry {
                    va: 0x1000,
                    mode: ArmMode::Thumb,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x1008,
                    mode: ArmMode::Data,
                    priority: 3,
                },
                ArmMapEntry {
                    va: 0x100E,
                    mode: ArmMode::Thumb,
                    priority: 3,
                },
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

    /// The fixture, parsed with real layer-1 functions.
    /// Returns `None` (and skips the test) when the fixture is absent.
    fn fixture() -> Option<(Vec<u8>, ElfBinary, Vec<FunctionEntry>)> {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return None;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let funcs = crate::analysis::functions::discover_layer1_functions(&elf);
        Some((data, elf, funcs))
    }

    fn switch_case_targets(cfg: &FunctionCfg) -> Vec<u64> {
        cfg.edges
            .iter()
            .filter(|e| e.kind == CfgEdgeKind::SwitchCase)
            .map(|e| e.to_va)
            .collect()
    }

    #[test]
    fn resolves_tick_switch_with_hoisted_table_base() {
        // FAppEventManager::Tick (0x2f7b488): the table base is hoisted 30
        // instructions above the `br` (adrp x24 at 0x2f7b594, add at
        // 0x2f7b5ac) — outside the old 18-instruction window — and the
        // index reaches the table load through `and x8, x21, #0xffffffff`
        // while the bound is `cmp w21, #0xc`.
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x2f7b488);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 13, "targets: {targets:04X?}");
        assert!(targets.contains(&0x2f7b610), "targets: {targets:04X?}");
        assert!(targets.contains(&0x2f7b91c), "targets: {targets:04X?}");
        assert!(
            targets
                .iter()
                .all(|t| *t >= cfg.start_va && *t < cfg.end_va),
            "targets: {targets:04X?}"
        );
        let br_block = cfg
            .blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va == 0x2f7b60c))
            .expect("block with the switch br");
        assert_eq!(br_block.tail, BlockTailKind::SwitchJump);
    }

    #[test]
    fn resolves_release_resources_switch_with_hoisted_table_base() {
        // FVulkanRHI::FDeferredDeletionQueue::ReleaseResources (0x337c71c):
        // adrp x26 28 instructions above the `br`, add 22 above; the
        // index is the compared register itself (`cmp w9, #0xc`).
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x337c71c);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 13, "targets: {targets:04X?}");
        // The 13 case targets are the blocks right after the `br`
        // (0x337c7d8..0x337c868, table 0x5d57720); the default 0x337c888
        // is reached via the `b.hi`, not a table entry.
        assert!(targets.contains(&0x337c7d8), "targets: {targets:04X?}");
        assert!(targets.contains(&0x337c868), "targets: {targets:04X?}");
        assert!(
            targets
                .iter()
                .all(|t| *t >= cfg.start_va && *t < cfg.end_va),
            "targets: {targets:04X?}"
        );
        assert!(
            cfg.edges
                .iter()
                .any(|e| e.kind == CfgEdgeKind::CondTrue && e.to_va == 0x337c888),
            "default 0x337c888 must be reachable via the b.hi CondTrue edge"
        );
        let br_block = cfg
            .blocks
            .iter()
            .find(|b| b.insns.iter().any(|i| i.va == 0x337c7d4))
            .expect("block with the switch br");
        assert_eq!(br_block.tail, BlockTailKind::SwitchJump);
    }

    #[test]
    fn keeps_transition_resource_switch_resolving() {
        // Control positive: FTransitionAndLayoutManager::TransitionResource
        // (0x3399ec8) — 8 cases, index via `mov w8, w2` after `cmp w2, #7`,
        // with an unrelated indexed load (`ldr w9, [x10, w9, sxtw #2]`)
        // earlier in the window that must not hijack the table.
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x3399ec8);
        assert!(
            cfg.switch_tables >= 1,
            "switch_tables={}",
            cfg.switch_tables
        );
        let targets = switch_case_targets(&cfg);
        assert_eq!(targets.len(), 8, "targets: {targets:04X?}");
        assert!(targets.contains(&0x3399f7c), "targets: {targets:04X?}");
        assert!(targets.contains(&0x339a020), "targets: {targets:04X?}");
    }

    /// Synthetic AArch64 switch ELF: code words at 0x1000 plus a 4-byte
    /// entry table at 0x2010 (single section spanning both so the table
    /// is addressable).
    fn make_switch_elf(
        code_words: &[u32],
        table: &[u8],
    ) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = vec![0u8; 0x1010 + table.len()];
        for (i, w) in code_words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes[0x1010..0x1010 + table.len()].copy_from_slice(table);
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
            size: (code_words.len() * 4) as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    #[test]
    fn resolves_switch_with_cmp_reg_reg_bound() {
        // Bound from `cmp w0, w1` where w1 was `mov w1, #2`, index via
        // `mov x8, x0`.
        // 0x1000: mov w1, #2          (52800041)
        // 0x1004: cmp w0, w1          (6B01001F)
        // 0x1008: b.hi 0x1028         (54000108)
        // 0x100C: mov x8, x0          (AA0003E8)
        // 0x1010: adrp x9, 0x2000     (B0000009)
        // 0x1014: add x9, x9, #0x10   (91004129)
        // 0x1018: ldrsw x8,[x9,x8,lsl #2] (B8A87928)
        // 0x101C: add x8, x8, x9      (8B090108)
        // 0x1020: br x8               (D61F0100)
        // 0x1024: ret                 (D65F03C0)
        // 0x1028/0x102C/0x1030: ret (cases)
        let code = [
            0x5280_0041u32,
            0x6B01_001F,
            0x5400_0108,
            0xAA00_03E8,
            0xB000_0009,
            0x9100_4129,
            0xB8A8_7928,
            0x8B09_0108,
            0xD61F_0100,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        // Table at 0x2010, i32 offsets from 0x2010 to 0x1028/0x102C/0x1030.
        let table: Vec<u8> = [-0xFE8i32, -0xFE4i32, -0xFE0i32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let (bytes, elf, funcs) = make_switch_elf(&code, &table);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1028, 0x102C, 0x1030]);
    }

    #[test]
    fn resolves_switch_with_subs_bound() {
        // Bound from `subs w9, w0, #2` (a `cmp` that never fills cmp_imm).
        // 0x1000: subs w9, w0, #2     (71000809)
        // 0x1004: b.hi 0x1024         (54000108)
        // 0x1008: mov x8, x0          (AA0003E8)
        // 0x100C: adrp x9, 0x2000     (B0000009)
        // 0x1010: add x9, x9, #0x10   (91004129)
        // 0x1014: ldrsw x8,[x9,x8,lsl #2] (B8A87928)
        // 0x1018: add x8, x8, x9      (8B090108)
        // 0x101C: br x8               (D61F0100)
        // 0x1020: ret                 (D65F03C0)
        // 0x1024/0x1028/0x102C: ret (cases)
        let code = [
            0x7100_0809u32,
            0x5400_0108,
            0xAA00_03E8,
            0xB000_0009,
            0x9100_4129,
            0xB8A8_7928,
            0x8B09_0108,
            0xD61F_0100,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let table: Vec<u8> = [-0xFECi32, -0xFE8i32, -0xFE4i32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let (bytes, elf, funcs) = make_switch_elf(&code, &table);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1024, 0x1028, 0x102C]);
    }

    #[test]
    fn resolves_no_load_branch_table() {
        // `adr x9, table; add x10, x9, w0, sxtw #2; br x10` — no table
        // load at all; the targets are the branch-table entries
        // themselves (one 4-byte instruction per case, stride from the
        // `add`'s shift). No real no-load example was found in the
        // sampled fixture switches, so this is synthetic-only.
        // 0x1000: cmp w0, #2          (7100081F)
        // 0x1004: b.hi 0x1014         (54000088)
        // 0x1008: adr x9, #0x18       (100000C9)  -> table 0x1020
        // 0x100C: add x10,x9,w0,sxtw #2 (8B20C92A)
        // 0x1010: br x10              (D61F0140)
        // 0x1014: ret                 (D65F03C0)  (default)
        // 0x1018/0x101C: nop          (D503201F)
        // 0x1020/0x1024/0x1028: ret (cases)
        let words = [
            0x7100_081Fu32,
            0x5400_0088,
            0x1000_00C9,
            0x8B20_C92A,
            0xD61F_0140,
            0xD65F_03C0,
            0xD503_201F,
            0xD503_201F,
            0xD65F_03C0,
            0xD65F_03C0,
            0xD65F_03C0,
        ];
        let (bytes, elf, funcs) = make_a64_elf(&words);
        // The decoder must expose the register-offset add.
        let dec =
            crate::arch::decode_instruction_ex(Arch::AArch64, 0x100C, &bytes[0xC..], true, false);
        assert_eq!(dec.add_reg_extend, Some((10, 9, 0, 1, 2)));
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert_eq!(cfg.switch_tables, 1);
        assert_eq!(switch_case_targets(&cfg), vec![0x1020, 0x1024, 0x1028]);
    }

    /// Builds a caller (`bl` to `callee_va`) plus a callee whose raw name
    /// is `callee_name`, to test noreturn matching on demangled names.
    fn make_noreturn_elf(callee_name: &str) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        // 0x1000: bl 0x1100 (94000040); 0x1004: ret (D65F03C0)
        // 0x1100: ret
        let words = [0x9400_0040u32, 0xD65F_03C0, 0xD65F_03C0];
        let (mut bytes, mut elf, mut funcs) = make_a64_elf(&words);
        bytes.resize(0x104, 0);
        elf.file_len = bytes.len();
        elf.owned_sym_names = vec![callee_name.to_string()];
        elf.symbols = vec![crate::binary::elf::SymbolInfo {
            va: 0x1100,
            size: 4,
            name_off: crate::binary::elf::OWNED_SYM_FLAG,
            name_len: callee_name.len() as u32,
            sym_type: 2,
            bind: 1,
            kind: crate::binary::elf::SymbolKind::Export,
        }];
        funcs.push(FunctionEntry {
            va: 0x1100,
            size: 4,
            sym_idx: 0,
            source: FunctionSource::Symbol,
            is_named: true,
        });
        (bytes, elf, funcs)
    }

    #[test]
    fn mov_from_zero_register_decodes_as_immediate_zero() {
        // `mov w2, wzr` (2a1f03e2) and `mov x2, xzr` (aa1f03e2) are the
        // zero idiom: they must fill mov_imm (rd, 0), not mov_pair, so the
        // dataflow sees x2 = Const(0) instead of a copy of SP (31).
        let dec = crate::arch::decode_instruction_ex(
            Arch::AArch64,
            0x1000,
            &0x2a1f_03e2u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((2, 0)));
        assert_eq!(dec.mov_pair, None);
        let dec = crate::arch::decode_instruction_ex(
            Arch::AArch64,
            0x1000,
            &0xaa1f_03e2u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((2, 0)));
        assert_eq!(dec.mov_pair, None);
    }

    #[test]
    fn noreturn_matches_demangled_assert_failed() {
        // The demangled callee name carries an argument list, so an exact
        // match on "FDebug::AssertFailed" can never fire — substring
        // matching must.
        let (bytes, elf, funcs) = make_noreturn_elf("_ZN6FDebug12AssertFailedEv");
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert!(
            cfg.blocks
                .iter()
                .any(|b| b.tail == BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn noreturn_does_not_match_assert_something_else() {
        let (bytes, elf, funcs) = make_noreturn_elf("_ZN6FDebug12AssertSomethingElseEv");
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        assert!(
            cfg.blocks
                .iter()
                .all(|b| b.tail != BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn noreturn_abort_plt_on_fixture() {
        // FGenericPlatformMisc::RequestExit(bool) (0x340d8e4) calls
        // abort@plt at 0x340d904; the block must end NoreturnCall.
        // (FDebug::AssertFailed / __cxa_throw / __android_log_assert do
        // NOT exist in this libUE4.so's.dynsym, so the PLT path is the
        // only fixture-grounded noreturn check.)
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        assert!(
            elf.plt_by_va
                .values()
                .any(|n| n.strip_suffix("@plt") == Some("abort")),
            "no abort@plt in fixture PLT map"
        );
        let cfg = build_function_cfg(&data, &elf, &funcs, 0x340d8e4);
        assert!(
            cfg.blocks
                .iter()
                .any(|b| b.tail == BlockTailKind::NoreturnCall),
            "blocks: {:?}",
            cfg.blocks
                .iter()
                .map(|b| (b.start_va, b.tail))
                .collect::<Vec<_>>()
        );
    }
}
