//! Cross-block bitmask liveness and intra-block expression propagation.

use crate::analysis::cfg::FunctionCfg;
use crate::decomp::ir::{BlockTerm, Expr, LVal, LiftedBlock, Stmt};

pub struct PropResult {
    pub param_count: usize,
    pub returns_value: bool,
    pub total_vars: u32,
}

pub fn propagate_function(cfg: &FunctionCfg, blocks: &mut [LiftedBlock]) -> PropResult {
    let n = blocks.len();
    if n == 0 {
        return PropResult {
            param_count: 0,
            returns_value: false,
            total_vars: 0,
        };
    }

    // Build successor adjacency list (filtered to valid intra-function blocks).
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if e.from_block < n && tb < n && !succs[e.from_block].contains(&tb) {
                succs[e.from_block].push(tb);
            }
        }
    }

    // Step 1: Per-block upward-exposed use and def bitmasks (regs 0..30).
    let mut blk_use = vec![0u32; n];
    let mut blk_def = vec![0u32; n];
    let mut reg_ever_written = 0u32;
    for (i, b) in blocks.iter().enumerate() {
        let (u, d, w) = compute_block_use_def(b);
        blk_use[i] = u;
        blk_def[i] = d;
        reg_ever_written |= w;
    }

    // Step 2: Backward iterative liveness over blocks (capped for safety).
    let mut live_in = vec![0u32; n];
    let mut live_out = vec![0u32; n];
    for _iter in 0..64 {
        let mut changed = false;
        for b in (0..n).rev() {
            let mut out_m = 0u32;
            for &s in &succs[b] {
                out_m |= live_in[s];
            }
            let in_m = blk_use[b] | (out_m & !blk_def[b]);
            if out_m != live_out[b] || in_m != live_in[b] {
                live_out[b] = out_m;
                live_in[b] = in_m;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Determine incoming parameter count from x0..x7 live at entry (block 0),
    // and check if x0 is ever produced as a return value.
    let entry_live: u8 = (live_in[0] & 0xFF) as u8;
    let mut param_count = if entry_live == 0 {
        0
    } else {
        (8 - entry_live.leading_zeros() as usize).min(8)
    };
    let returns_value = (reg_ever_written & 1) != 0;

    // Step 3: Allocate consistent variable IDs (v1..) for registers that cross block boundaries.
    let mut cross_block_mask = 0u32;
    for b in 0..n {
        cross_block_mask |= live_in[b] | live_out[b];
    }
    // Keep x0..x7 as arguments at entry unless overwritten and passed across blocks
    let mut reg_to_var: [Option<u32>; 32] = [None; 32];
    let mut next_var_id: u32 = 1;

    // Step 4: Propagate expressions within each block, inline single-use expressions cleanly.
    for b in 0..n {
        let out_live = live_out[b];
        propagate_block(
            &mut blocks[b],
            b == 0,
            entry_live,
            out_live,
            cross_block_mask,
            &mut reg_to_var,
            &mut next_var_id,
            &mut param_count,
        );
    }

    // Infer extra parameter usage if StructAccess or Dataflow added Expr::Arg directly.
    let mut used_arg_mask: u8 = 0;
    for blk in blocks.iter() {
        for st in &blk.stmts {
            match st {
                Stmt::Assign { dst, src, .. } => {
                    if let LVal::Field { base, .. } = dst {
                        base.collect_arg_indices(&mut used_arg_mask);
                    } else if let LVal::Mem { addr, .. } = dst {
                        addr.collect_arg_indices(&mut used_arg_mask);
                    }
                    src.collect_arg_indices(&mut used_arg_mask);
                }
                Stmt::Call { args, .. } => {
                    for a in args {
                        a.collect_arg_indices(&mut used_arg_mask);
                    }
                }
                Stmt::Return { value: Some(v), .. } => v.collect_arg_indices(&mut used_arg_mask),
                _ => {}
            }
        }
        match &blk.term {
            BlockTerm::CondBranch { cond, .. } => cond.collect_arg_indices(&mut used_arg_mask),
            BlockTerm::Switch { index, .. } => index.collect_arg_indices(&mut used_arg_mask),
            BlockTerm::Return { value: Some(v), .. } => v.collect_arg_indices(&mut used_arg_mask),
            BlockTerm::TailCall { args, .. } => {
                for a in args {
                    a.collect_arg_indices(&mut used_arg_mask);
                }
            }
            BlockTerm::IndirectJump { target, .. } => target.collect_arg_indices(&mut used_arg_mask),
            _ => {}
        }
    }
    if used_arg_mask != 0 {
        let extra = 8 - used_arg_mask.leading_zeros() as usize;
        if extra > param_count {
            param_count = extra.min(8);
        }
    }

    // If return register x0 is never written cleanly anywhere, turn `return x0` into void `return;`
    if !returns_value {
        for blk in blocks.iter_mut() {
            if let BlockTerm::Return { value, .. } = &mut blk.term {
                *value = None;
            }
        }
    }

    PropResult {
        param_count,
        returns_value,
        total_vars: next_var_id.saturating_sub(1),
    }
}

fn compute_block_use_def(blk: &LiftedBlock) -> (u32, u32, u32) {
    let mut use_mask = 0u32;
    let mut def_mask = 0u32;
    let mut written_any = 0u32;

    let note_read_expr = |e: &Expr, def: u32, u: &mut u32| {
        for r in 0..31u8 {
            if e.count_reg_uses(r) > 0 && (def & (1u32 << r)) == 0 {
                *u |= 1u32 << r;
            }
        }
    };

    for st in &blk.stmts {
        match st {
            Stmt::Assign { dst, src, .. } => {
                note_read_expr(src, def_mask, &mut use_mask);
                match dst {
                    LVal::Reg(r) if *r < 31 => {
                        def_mask |= 1u32 << *r;
                        written_any |= 1u32 << *r;
                    }
                    LVal::Field { base, .. } => note_read_expr(base, def_mask, &mut use_mask),
                    LVal::Mem { addr, .. } => note_read_expr(addr, def_mask, &mut use_mask),
                    _ => {}
                }
            }
            Stmt::Call { ret_reg, args, .. } => {
                for a in args {
                    note_read_expr(a, def_mask, &mut use_mask);
                }
                if let Some(rr) = ret_reg {
                    if *rr < 31 {
                        def_mask |= 1u32 << *rr;
                        written_any |= 1u32 << *rr;
                    }
                }
                // Caller-saved scratch registers clobbered across calls
                def_mask |= 0x0007_FFFF;
            }
            Stmt::Return { value: Some(v), .. } => {
                if (written_any & 1) != 0 || matches!(v, Expr::Reg(r) if *r != 0) {
                    note_read_expr(v, def_mask, &mut use_mask);
                }
            }
            Stmt::Return { value: None, .. } | Stmt::Asm { .. } => {}
        }
    }

    match &blk.term {
        BlockTerm::CondBranch { cond, .. } => note_read_expr(cond, def_mask, &mut use_mask),
        BlockTerm::Switch { index, .. } => note_read_expr(index, def_mask, &mut use_mask),
        BlockTerm::Return { value: Some(v), .. } => {
            if (written_any & 1) != 0 {
                note_read_expr(v, def_mask, &mut use_mask);
            }
        }
        BlockTerm::TailCall { args, .. } => {
            for a in args {
                note_read_expr(a, def_mask, &mut use_mask);
            }
        }
        BlockTerm::IndirectJump { target, .. } => note_read_expr(target, def_mask, &mut use_mask),
        _ => {}
    }

    (use_mask, def_mask, written_any)
}

#[allow(clippy::too_many_arguments)]
fn propagate_block(
    blk: &mut LiftedBlock,
    is_entry_block: bool,
    entry_live: u8,
    live_out: u32,
    cross_block_mask: u32,
    reg_to_var: &mut [Option<u32>; 32],
    next_var_id: &mut u32,
    _param_count: &mut usize,
) {
    let stmt_count = blk.stmts.len();
    let mut env: [Option<(usize, Expr)>; 31] = std::array::from_fn(|_| None);
    let mut killed: Vec<bool> = vec![false; stmt_count];
    let mut def_raw_uses: Vec<usize> = vec![0; stmt_count];
    let mut def_crosses_barrier: Vec<bool> = vec![false; stmt_count];
    let mut temp_stmts = std::mem::take(&mut blk.stmts);

    // Pre-pass: count raw local uses and detect call/store barriers per reg definition.
    let mut active_def: [Option<(usize, bool)>; 31] = [None; 31];
    for (idx, st) in temp_stmts.iter().enumerate() {
        match st {
            Stmt::Assign { dst, src, .. } => {
                for r in 0..31u8 {
                    let c = src.count_reg_uses(r);
                    if c > 0 {
                        if let Some((d, _)) = active_def[r as usize] {
                            def_raw_uses[d] += c;
                        }
                    }
                    let dc = match dst {
                        LVal::Field { base, .. } => base.count_reg_uses(r),
                        LVal::Mem { addr, .. } => addr.count_reg_uses(r),
                        _ => 0,
                    };
                    if dc > 0 {
                        if let Some((d, _)) = active_def[r as usize] {
                            def_raw_uses[d] += dc;
                        }
                    }
                }
                if matches!(dst, LVal::Field { .. } | LVal::Mem { .. }) {
                    for slot in active_def.iter().flatten() {
                        if slot.1 {
                            def_crosses_barrier[slot.0] = true;
                        }
                    }
                }
                if let LVal::Reg(r) = dst {
                    if *r < 31 {
                        active_def[*r as usize] = Some((idx, src.has_memory_or_call()));
                    }
                }
            }
            Stmt::Call { ret_reg, args, .. } => {
                for a in args {
                    for r in 0..31u8 {
                        let c = a.count_reg_uses(r);
                        if c > 0 {
                            if let Some((d, _)) = active_def[r as usize] {
                                def_raw_uses[d] += c;
                            }
                        }
                    }
                }
                for (r_idx, slot) in active_def.iter_mut().enumerate() {
                    if let Some((d, has_mem)) = *slot {
                        if has_mem || r_idx <= 18 {
                            def_crosses_barrier[d] = true;
                        }
                    }
                    if r_idx <= 18 {
                        *slot = None;
                    }
                }
                if let Some(rr) = ret_reg {
                    if *rr < 31 {
                        active_def[*rr as usize] = None;
                    }
                }
            }
            Stmt::Return { value: Some(v), .. } => {
                for r in 0..31u8 {
                    let c = v.count_reg_uses(r);
                    if c > 0 {
                        if let Some((d, _)) = active_def[r as usize] {
                            def_raw_uses[d] += c;
                        }
                    }
                }
            }
            Stmt::Return { value: None, .. } | Stmt::Asm { .. } => {}
        }
    }
    let count_term_uses = |e: &Expr, act: &[Option<(usize, bool)>; 31], uses: &mut [usize]| {
        for r in 0..31u8 {
            let c = e.count_reg_uses(r);
            if c > 0 {
                if let Some((d, _)) = act[r as usize] {
                    uses[d] += c;
                }
            }
        }
    };
    match &blk.term {
        BlockTerm::CondBranch { cond, .. } => count_term_uses(cond, &active_def, &mut def_raw_uses),
        BlockTerm::Switch { index, .. } => count_term_uses(index, &active_def, &mut def_raw_uses),
        BlockTerm::Return { value: Some(v), .. } => count_term_uses(v, &active_def, &mut def_raw_uses),
        BlockTerm::TailCall { args, .. } => {
            for a in args {
                count_term_uses(a, &active_def, &mut def_raw_uses);
            }
        }
        BlockTerm::IndirectJump { target, .. } => count_term_uses(target, &active_def, &mut def_raw_uses),
        _ => {}
    }

    // Seed entry block parameters x0..x7 -> Arg(r) so expressions use `a1..a8`.
    let mut written_mask = 0u32;

    let rewrite_expr = |e: Expr, env: &[Option<(usize, Expr)>; 31], is_entry: bool, wmask: u32| -> Expr {
        let mut cur = e;
        for r in 0..31u8 {
            if cur.count_reg_uses(r) == 0 {
                continue;
            }
            if let Some((_, repl)) = &env[r as usize] {
                cur = cur.subst_reg(r, repl);
            } else if is_entry && r < 8 && (wmask & (1u32 << r)) == 0 && ((entry_live >> r) & 1) != 0 {
                cur = cur.subst_reg(r, &Expr::Arg(r));
            }
        }
        cur
    };

    // Pass A: Forward scan to inline eligible single-use definitions into subsequent expressions.
    let mut inlined_def = vec![false; stmt_count];
    for (idx, st) in temp_stmts.iter_mut().enumerate() {
        match st {
            Stmt::Assign { dst, src, .. } => {
                *src = rewrite_expr(src.clone(), &env, is_entry_block, written_mask);
                if let LVal::Field { base, .. } = dst {
                    *base = rewrite_expr(base.clone(), &env, is_entry_block, written_mask);
                } else if let LVal::Mem { addr, .. } = dst {
                    *addr = rewrite_expr(addr.clone(), &env, is_entry_block, written_mask);
                }

                // Store barriers invalidate any active env expression that reads memory.
                if matches!(dst, LVal::Field { .. } | LVal::Mem { .. }) {
                    for slot in env.iter_mut() {
                        if let Some((_, e)) = slot {
                            if e.has_memory_or_call() {
                                *slot = None;
                            }
                        }
                    }
                }

                if let LVal::Reg(r) = dst {
                    let ru = *r as usize;
                    if ru < 31 {
                        written_mask |= 1u32 << ru;
                        let live_after = (live_out & (1u32 << ru)) != 0;
                        let allow_inline = src.is_trivial_atom()
                            || (!live_after && !def_crosses_barrier[idx] && def_raw_uses[idx] <= 1 && src.depth() <= 6);
                        if allow_inline {
                            env[ru] = Some((idx, src.clone()));
                            inlined_def[idx] = !live_after;
                        } else {
                            env[ru] = None;
                        }
                    }
                }
            }
            Stmt::Call { ret_reg, args, .. } => {
                for a in args.iter_mut() {
                    *a = rewrite_expr(a.clone(), &env, is_entry_block, written_mask);
                }
                for (r_idx, slot) in env.iter_mut().enumerate() {
                    if let Some((_, e)) = slot {
                        if e.has_memory_or_call() || r_idx <= 18 {
                            *slot = None;
                        }
                    }
                }
                if let Some(rr) = ret_reg {
                    if *rr < 31 {
                        written_mask |= 1u32 << *rr;
                    }
                }
            }
            Stmt::Return { value: Some(v), .. } => {
                *v = rewrite_expr(v.clone(), &env, is_entry_block, written_mask);
            }
            Stmt::Return { value: None, .. } | Stmt::Asm { .. } => {}
        }
    }

    // Rewrite terminator expressions too
    match &mut blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            *cond = rewrite_expr(cond.clone(), &env, is_entry_block, written_mask);
        }
        BlockTerm::Switch { index, .. } => {
            *index = rewrite_expr(index.clone(), &env, is_entry_block, written_mask);
        }
        BlockTerm::Return { value: Some(v), .. } => {
            *v = rewrite_expr(v.clone(), &env, is_entry_block, written_mask);
        }
        BlockTerm::TailCall { args, .. } => {
            for a in args.iter_mut() {
                *a = rewrite_expr(a.clone(), &env, is_entry_block, written_mask);
            }
        }
        BlockTerm::IndirectJump { target, .. } => {
            *target = rewrite_expr(target.clone(), &env, is_entry_block, written_mask);
        }
        _ => {}
    }

    // Pass B: Convert remaining register names in statements & terminator to stable `vN` vars
    // and kill purely inlined local assignments when `src` was already propagated and not live-out.
    // Wait: in Pass A above, we stored `(idx, src)` in `env[r]` BEFORE killing `temp_stmts[idx]`,
    // and we ALREADY substituted `src` into subsequent `Expr`s via `rewrite_expr`!
    // Wait — let's check if any remaining `Expr::Reg(r)` exists anywhere in `temp_stmts` or `blk.term`!
    // Only regs that were NOT substituted in `env` remain as `Expr::Reg(r)`.
    // So any `Stmt::Assign { dst: LVal::Reg(r), .. }` whose reg IS NOT in `live_out`, did NOT cross a barrier
    // before redefinition, and WAS placed in `env` (so every consumer in this block received its substituted copy!)
    // can be eliminated cleanly UNLESS `src` itself was skipped from `env`!
    // Wait: let's double check: if `r` was overwritten later in the same block BEFORE being used twice, OR used once and never read again:
    // Because Pass A replaced EVERY use of `r` while `env[r]` was active with `src`, wait — what if `src` is large and read twice (`use_counts[idx] >= 2`)? Then we'd have duplicated `src` twice unless we allocate a var!
    // Good catch! Let's fix that cleanly right here: only inline into subsequent statements when the def IS only used <= 1 time! Even simpler & cleaner: in Pass A we only inlined simple expressions; let's check `live_out` AND map remaining `Reg(r)` -> consistent `vN` vars!
    // Better yet: track `env` replacements cleanly by marking `inlined_var`: if a statement's LHS register is live-out or used across calls/blocks (`(cross_block_mask & (1 << r)) != 0` or `(live_out & (1 << r)) != 0`), it gets a stable `vK` from `reg_to_var[r]`, and any still-present `Expr::Reg(r)` maps to that `vK`!
    let mut assign_var = |r: u8| -> u32 {
        if (r as usize) < 32 {
            if let Some(v) = reg_to_var[r as usize] {
                return v;
            }
            let id = *next_var_id;
            *next_var_id += 1;
            reg_to_var[r as usize] = Some(id);
            id
        } else {
            0
        }
    };

    // Determine which Env defs actually got substituted into live expressions vs dead-eliminated
    let mut still_referenced_var_mask = 0u32;
    let collect_regs_in_stmt = |s: &Stmt, mask: &mut u32| match s {
        Stmt::Assign { dst, src, .. } => {
            for r in 0..31u8 {
                if src.count_reg_uses(r) > 0 {
                    *mask |= 1u32 << r;
                }
            }
            if let LVal::Field { base, .. } = dst {
                for r in 0..31u8 {
                    if base.count_reg_uses(r) > 0 {
                        *mask |= 1u32 << r;
                    }
                }
            } else if let LVal::Mem { addr, .. } = dst {
                for r in 0..31u8 {
                    if addr.count_reg_uses(r) > 0 {
                        *mask |= 1u32 << r;
                    }
                }
            }
        }
        Stmt::Call { args, .. } => {
            for a in args {
                for r in 0..31u8 {
                    if a.count_reg_uses(r) > 0 {
                        *mask |= 1u32 << r;
                    }
                }
            }
        }
        Stmt::Return { value: Some(v), .. } => {
            for r in 0..31u8 {
                if v.count_reg_uses(r) > 0 {
                    *mask |= 1u32 << r;
                }
            }
        }
        _ => {}
    };

    for st in &temp_stmts {
        collect_regs_in_stmt(st, &mut still_referenced_var_mask);
    }
    match &blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            for r in 0..31u8 {
                if cond.count_reg_uses(r) > 0 {
                    still_referenced_var_mask |= 1u32 << r;
                }
            }
        }
        BlockTerm::Switch { index, .. } => {
            for r in 0..31u8 {
                if index.count_reg_uses(r) > 0 {
                    still_referenced_var_mask |= 1u32 << r;
                }
            }
        }
        BlockTerm::Return { value: Some(v), .. } => {
            for r in 0..31u8 {
                if v.count_reg_uses(r) > 0 {
                    still_referenced_var_mask |= 1u32 << r;
                }
            }
        }
        BlockTerm::TailCall { args, .. } => {
            for a in args {
                for r in 0..31u8 {
                    if a.count_reg_uses(r) > 0 {
                        still_referenced_var_mask |= 1u32 << r;
                    }
                }
            }
        }
        BlockTerm::IndirectJump { target, .. } => {
            for r in 0..31u8 {
                if target.count_reg_uses(r) > 0 {
                    still_referenced_var_mask |= 1u32 << r;
                }
            }
        }
        _ => {}
    }

    // Kill local definitions whose values were cleanly inlined and are no longer referenced or live-out.
    for (idx, st) in temp_stmts.iter().enumerate() {
        if let Stmt::Assign { dst: LVal::Reg(r), .. } = st {
            let ru = *r as usize;
            if ru < 31 {
                let bit = 1u32 << ru;
                let live_after_block = (live_out & bit) != 0;
                let ref_remaining = (still_referenced_var_mask & bit) != 0;
                if inlined_def[idx] && !live_after_block && !ref_remaining {
                    killed[idx] = true;
                }
            }
        }
    }

    let replace_regs_with_vars = |mut e: Expr, assign_v: &mut dyn FnMut(u8) -> u32| -> Expr {
        for r in 0..31u8 {
            if e.count_reg_uses(r) > 0 {
                if is_entry_block && r < 8 && (cross_block_mask & (1u32 << r)) == 0 && (written_mask & (1u32 << r)) == 0 {
                    e = e.subst_reg(r, &Expr::Arg(r));
                } else {
                    let vid = assign_v(r);
                    e = e.subst_reg(r, &Expr::Var(vid));
                }
            }
        }
        e
    };

    let mut final_stmts = Vec::with_capacity(stmt_count);
    for (idx, st) in temp_stmts.into_iter().enumerate() {
        if killed[idx] {
            continue;
        }
        match st {
            Stmt::Assign { va, dst, src } => {
                let new_src = replace_regs_with_vars(src, &mut assign_var);
                let new_dst = match dst {
                    LVal::Reg(r) if r < 31 => LVal::Var(assign_var(r)),
                    LVal::Field { base, off, width } => LVal::Field {
                        base: replace_regs_with_vars(base, &mut assign_var),
                        off,
                        width,
                    },
                    LVal::Mem { addr, width } => LVal::Mem {
                        addr: replace_regs_with_vars(addr, &mut assign_var),
                        width,
                    },
                    other => other,
                };
                // Skip self-assignment vN = vN
                if let (LVal::Var(d), Expr::Var(s)) = (&new_dst, &new_src) {
                    if d == s {
                        continue;
                    }
                }
                final_stmts.push(Stmt::Assign {
                    va,
                    dst: new_dst,
                    src: new_src,
                });
            }
            Stmt::Call {
                va,
                ret_reg,
                target_va,
                target,
                args,
                is_tail,
                ..
            } => {
                let new_args = args
                    .into_iter()
                    .map(|a| replace_regs_with_vars(a, &mut assign_var))
                    .collect();
                let new_ret_var = ret_reg.and_then(|r| {
                    if (still_referenced_var_mask & (1u32 << r)) != 0 || (live_out & (1u32 << r)) != 0 {
                        Some(assign_var(r))
                    } else {
                        None
                    }
                });
                final_stmts.push(Stmt::Call {
                    va,
                    ret_reg,
                    ret_var: new_ret_var,
                    target_va,
                    target,
                    args: new_args,
                    is_tail,
                });
            }
            Stmt::Return { va, value } => {
                final_stmts.push(Stmt::Return {
                    va,
                    value: value.map(|v| replace_regs_with_vars(v, &mut assign_var)),
                });
            }
            Stmt::Asm { va, text } => final_stmts.push(Stmt::Asm { va, text }),
        }
    }
    blk.stmts = final_stmts;

    match &mut blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            *cond = replace_regs_with_vars(cond.clone(), &mut assign_var);
        }
        BlockTerm::Switch { index, .. } => {
            *index = replace_regs_with_vars(index.clone(), &mut assign_var);
        }
        BlockTerm::Return { value: Some(v), .. } => {
            *v = replace_regs_with_vars(v.clone(), &mut assign_var);
        }
        BlockTerm::TailCall { args, .. } => {
            let mut updated = Vec::with_capacity(args.len());
            for a in args.drain(..) {
                updated.push(replace_regs_with_vars(a, &mut assign_var));
            }
            *args = updated;
        }
        BlockTerm::IndirectJump { target, .. } => {
            *target = replace_regs_with_vars(target.clone(), &mut assign_var);
        }
        _ => {}
    }
}
