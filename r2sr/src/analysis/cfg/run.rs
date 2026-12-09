use super::*;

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
