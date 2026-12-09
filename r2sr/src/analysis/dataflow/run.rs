use super::*;

pub fn analyze_function_dataflow<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    cfg: &FunctionCfg,
    get_str: FStr,
    get_sym: FSym,
) -> FunctionDataflow
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let n_blocks = cfg.blocks.len();
    let mut in_states: Vec<Option<AbsState>> = vec![None; n_blocks];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut visits = vec![0usize; n_blocks];

    if n_blocks > 0 {
        in_states[0] = Some(AbsState::entry(elf.arch));
        queue.push_back(0);
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n_blocks];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if !succs[e.from_block].contains(&tb) {
                succs[e.from_block].push(tb);
            }
        }
    }

    let mut call_map: BTreeMap<u64, CallSiteAnalysis> = BTreeMap::new();
    let mut access_map: BTreeMap<u64, StructAccess> = BTreeMap::new();
    let mut ret_vals: Vec<AbsVal> = Vec::new();
    let mut max_stack_slots = 0usize;
    let max_visits_per_block = 6usize;
    let mut hit_visit_cap = false;
    let mut evicted_any = false;
    // The vtable of the containing class, for resolving `this` virtual
    // calls (`blr`/`br` through the object's own vptr). `None` when the
    // function has no class (free function / `sub_XXX`).
    let this_vtable = vtable_va_for_this(data, elf, &cfg.func_name);
    let arg_vtables = arg_vtables_for_function(data, elf, &cfg.func_name, this_vtable);

    while let Some(bid) = queue.pop_front() {
        if visits[bid] >= max_visits_per_block {
            hit_visit_cap = true;
            continue;
        }
        visits[bid] += 1;
        let Some(mut state) = in_states[bid].clone() else {
            continue;
        };

        let blk = &cfg.blocks[bid];
        for (idx, insn) in blk.insns.iter().enumerate() {
            // The switch `br` is the last instruction of a `SwitchJump`
            // block: it jumps to a case block, it is not a tail call.
            let is_switch_br = blk.tail == BlockTailKind::SwitchJump && idx + 1 == blk.insns.len();
            let calls_here = step_instruction(
                data,
                elf,
                funcs,
                blk.id,
                insn,
                &mut state,
                &get_str,
                &get_sym,
                &mut access_map,
                this_vtable,
                &arg_vtables,
                is_switch_br,
            );
            if let Some(cs) = calls_here {
                call_map.insert(cs.site_va, cs);
            }
            if insn.is_ret {
                let r_idx = match elf.arch {
                    Arch::AArch64 | Arch::Arm | Arch::X86_64 | Arch::X86 => 0,
                    _ => 0,
                };
                if state.regs[r_idx] != AbsVal::Unknown {
                    ret_vals.push(state.regs[r_idx]);
                }
            }
        }
        if state.stack_evicted {
            evicted_any = true;
        }
        // `stack_used` only grows inside a block, so the block-end state
        // holds that path's high-water mark; taking the max over all
        // visited block-end states is the function's high-water mark.
        if state.stack_used > max_stack_slots {
            max_stack_slots = state.stack_used;
        }

        for &sb in &succs[bid] {
            match &mut in_states[sb] {
                None => {
                    in_states[sb] = Some(state.clone());
                    queue.push_back(sb);
                }
                Some(existing) => {
                    if existing.join_from(&state) {
                        queue.push_back(sb);
                    }
                }
            }
        }
    }

    let return_val = if ret_vals.is_empty() {
        None
    } else {
        let mut first = ret_vals[0];
        for &rv in &ret_vals[1..] {
            first = first.join(rv);
        }
        if first == AbsVal::Unknown {
            None
        } else {
            Some(format_abs_val(data, elf, funcs, &get_str, &get_sym, first))
        }
    };

    FunctionDataflow {
        func_name: cfg.func_name.clone(),
        start_va: cfg.start_va,
        end_va: cfg.end_va,
        block_count: cfg.blocks.len(),
        edge_count: cfg.edges.len(),
        switch_tables: cfg.switch_tables,
        truncated: hit_visit_cap || evicted_any,
        max_stack_slots,
        call_sites: call_map.into_values().collect(),
        struct_accesses: access_map.into_values().collect(),
        return_val,
    }
}

/// The vtable address (`_ZTV...`) of the class a (member) function belongs
