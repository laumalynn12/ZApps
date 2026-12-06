//! Versioned SSA-lite propagation, constant/idiom folding, pointer/width inference, and liveness DSE.

use crate::analysis::cfg::FunctionCfg;
use crate::decomp::ir::{
    mark_ptr_base_arg, ArgUsage, BinOp, BlockTerm, Expr, LVal, LiftedBlock, Stmt, UnaryOp,
    ValType,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ParamKind {
    Int32,
    UInt32,
    Int64,
    Ptr,
}

pub struct PropResult {
    pub param_count: usize,
    pub param_kinds: [ParamKind; 8],
    pub returns_value: bool,
    pub var_types: HashMap<u32, ValType>,
    pub single_def_vars: HashSet<u32>,
}

pub fn propagate_function(cfg: &FunctionCfg, blocks: &mut [LiftedBlock]) -> PropResult {
    let n = blocks.len();
    if n == 0 {
        return PropResult {
            param_count: 0,
            param_kinds: [ParamKind::Int64; 8],
            returns_value: false,
            var_types: HashMap::new(),
            single_def_vars: HashSet::new(),
        };
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if e.from_block < n && tb < n && !succs[e.from_block].contains(&tb) {
                succs[e.from_block].push(tb);
            }
        }
    }

    // 1. Cross-block register liveness using lifted IR merged with a64_regs_read/written.
    let mut blk_use = vec![0u32; n];
    let mut blk_def = vec![0u32; n];
    let mut reg_ever_written = 0u32;
    for (i, b) in blocks.iter().enumerate() {
        let (u, d, w) = compute_block_use_def(b);
        blk_use[i] = u | (b.regs_read & 0x1FFF_FFFF & !d);
        blk_def[i] = d;
        reg_ever_written |= w;
    }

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

    // Compute live registers at entry block and return status
    let entry_live: u8 = (live_in[0] & 0xFF) as u8;
    let returns_value = (reg_ever_written & 1) != 0;

    // Cross-block variables get reserved persistent IDs across blocks.
    let mut cross_block_mask = 0u32;
    for b in 0..n {
        if b > 0 {
            cross_block_mask |= live_in[b];
        }
        cross_block_mask |= live_out[b];
    }
    cross_block_mask &= 0x1FFF_FFFF;

    let mut cross_var_id: [Option<u32>; 32] = [None; 32];
    let mut next_ver_id: u32 = 1;
    let mut cross_vars = HashSet::new();
    for r in 0..31u8 {
        if (cross_block_mask & (1u32 << r)) != 0 {
            let id = next_ver_id;
            next_ver_id += 1;
            cross_var_id[r as usize] = Some(id);
            cross_vars.insert(id);
        }
    }

    let mut var_types: HashMap<u32, ValType> = HashMap::new();
    for &id in &cross_vars {
        var_types.insert(id, ValType::I64);
    }

    // 2. Per-block versioning, folding, idiom recovery, single-use inlining, and DSE.
    for b in 0..n {
        process_block_ssa(
            &mut blocks[b],
            b == 0,
            entry_live,
            live_in[b],
            live_out[b],
            &cross_var_id,
            &cross_vars,
            &mut next_ver_id,
            &mut var_types,
        );
    }

    // Strip `return x0` if x0 was never written anywhere in the function
    if !returns_value {
        for blk in blocks.iter_mut() {
            if let BlockTerm::Return { value, .. } = &mut blk.term {
                *value = None;
            }
        }
    }

    // 3. Compact renumbering of emitted Var IDs (v1, v2, ...) & param type inference
    let (compact_var_types, single_def_vars) = compact_var_ids(blocks, &var_types);
    let (param_count, param_kinds) = infer_params(blocks, entry_live, &compact_var_types);

    PropResult {
        param_count,
        param_kinds,
        returns_value,
        var_types: compact_var_types,
        single_def_vars,
    }
}

fn compute_block_use_def(blk: &LiftedBlock) -> (u32, u32, u32) {
    let mut use_mask = 0u32;
    let mut def_mask = 0u32;
    let mut written_any = 0u32;

    let note_read_expr = |e: &Expr, def: u32, u: &mut u32| {
        let mut rmask = 0u32;
        e.collect_regs_mask(&mut rmask);
        *u |= rmask & !def;
    };

    for st in &blk.stmts {
        match st {
            Stmt::Assign { dst, src, .. } => {
                note_read_expr(src, def_mask, &mut use_mask);
                match dst {
                    LVal::Reg { reg, .. } if *reg < 31 => {
                        def_mask |= 1u32 << *reg;
                        written_any |= 1u32 << *reg;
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
                def_mask |= 0x0007_FFFF;
            }
            Stmt::Return { value: Some(v), .. } => {
                if (written_any & 1) != 0 || !matches!(v, Expr::Reg { reg: 0, .. }) {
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
fn process_block_ssa(
    blk: &mut LiftedBlock,
    is_entry: bool,
    entry_live: u8,
    live_in: u32,
    live_out: u32,
    cross_var_id: &[Option<u32>; 32],
    cross_vars: &HashSet<u32>,
    next_ver_id: &mut u32,
    var_types: &mut HashMap<u32, ValType>,
) {
    // Phase 1: Lower Reg reads/writes to strict per-definition versioned SSA IDs.
    #[derive(Clone)]
    enum RegSlot {
        Uninit,
        Arg(u8),
        Var(u32),
    }

    let mut cur_slot: [RegSlot; 31] = std::array::from_fn(|r| {
        if is_entry && r < 8 && ((entry_live >> r) & 1) != 0 {
            RegSlot::Arg(r as u8)
        } else if (live_in & (1u32 << r)) != 0 {
            if let Some(vid) = cross_var_id[r] {
                RegSlot::Var(vid)
            } else {
                RegSlot::Uninit
            }
        } else {
            RegSlot::Uninit
        }
    });

    let read_slot_expr = |r: u8, bits: u8, slots: &[RegSlot; 31]| -> Expr {
        if (r as usize) >= 31 {
            return Expr::Reg { reg: r, bits };
        }
        match &slots[r as usize] {
            RegSlot::Arg(idx) => Expr::Arg { index: *idx, bits },
            RegSlot::Var(vid) => Expr::Var { id: *vid, bits },
            RegSlot::Uninit => {
                if is_entry && r < 8 {
                    Expr::Arg { index: r, bits }
                } else {
                    Expr::Reg { reg: r, bits }
                }
            }
        }
    };

    let mut ver_stmts: Vec<Stmt> = Vec::with_capacity(blk.stmts.len() + 2);
    for st in std::mem::take(&mut blk.stmts) {
        match st {
            Stmt::Assign { va, dst, src, ty } => {
                let new_src = src.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
                match dst {
                    LVal::Reg { reg, .. } if reg < 31 => {
                        let new_id = *next_ver_id;
                        *next_ver_id += 1;
                        var_types.insert(new_id, ty);
                        cur_slot[reg as usize] = RegSlot::Var(new_id);
                        ver_stmts.push(Stmt::Assign {
                            va,
                            dst: LVal::Var { id: new_id, ty },
                            src: new_src,
                            ty,
                        });
                    }
                    LVal::Field { base, off, width } => {
                        let new_base =
                            base.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
                        ver_stmts.push(Stmt::Assign {
                            va,
                            dst: LVal::Field {
                                base: new_base,
                                off,
                                width,
                            },
                            src: new_src,
                            ty,
                        });
                    }
                    LVal::Mem { addr, width } => {
                        let new_addr =
                            addr.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
                        ver_stmts.push(Stmt::Assign {
                            va,
                            dst: LVal::Mem {
                                addr: new_addr,
                                width,
                            },
                            src: new_src,
                            ty,
                        });
                    }
                    other => ver_stmts.push(Stmt::Assign {
                        va,
                        dst: other,
                        src: new_src,
                        ty,
                    }),
                }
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
                    .map(|a| a.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot)))
                    .collect();
                // Caller-saved scratch invalidated across calls
                for slot in &mut cur_slot[..=18] {
                    *slot = RegSlot::Uninit;
                }
                let new_ret = ret_reg.and_then(|r| {
                    if r < 31 {
                        let new_id = *next_ver_id;
                        *next_ver_id += 1;
                        var_types.insert(new_id, ValType::I64);
                        cur_slot[r as usize] = RegSlot::Var(new_id);
                        Some((new_id, ValType::I64))
                    } else {
                        None
                    }
                });
                ver_stmts.push(Stmt::Call {
                    va,
                    ret_reg,
                    ret_var: new_ret,
                    target_va,
                    target,
                    args: new_args,
                    is_tail,
                });
            }
            Stmt::Return { va, value } => {
                let new_val = value.map(|v| {
                    v.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                });
                ver_stmts.push(Stmt::Return { va, value: new_val });
            }
            Stmt::Asm { va, text } => ver_stmts.push(Stmt::Asm { va, text }),
        }
    }

    match &mut blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            *cond = cond
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
        }
        BlockTerm::Switch { index, .. } => {
            *index = index
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
        }
        BlockTerm::Return { value: Some(v), .. } => {
            *v = v
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
        }
        BlockTerm::TailCall { args, .. } => {
            let mut next = Vec::with_capacity(args.len());
            for a in args.drain(..) {
                next.push(a.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot)));
            }
            *args = next;
        }
        BlockTerm::IndirectJump { target, .. } => {
            *target = target
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot));
        }
        _ => {}
    }

    // Bridge final live-out register versions into `cross_var_id[r]` cleanly
    for (r, vid_opt) in cross_var_id.iter().enumerate() {
        if (live_out & (1u32 << r)) == 0 {
            continue;
        }
        let Some(c_id) = *vid_opt else {
            continue;
        };
        if let RegSlot::Var(last_id) = cur_slot[r] {
            if last_id != c_id {
                // Rename `last_id` directly to `c_id` if only defined at end, else insert move
                ver_stmts.push(Stmt::Assign {
                    va: blk.end_va,
                    dst: LVal::Var { id: c_id, ty: ValType::I64 },
                    src: Expr::Var { id: last_id, bits: 64 },
                    ty: ValType::I64,
                });
            }
        }
    }

    // Phase 2: Iterative passes of Constant Folding + Div/Mod Idioms + Safe Single-Use Inlining + DSE
    for _pass in 0..6 {
        // 2a. Build immutable definition lookup for this pass (local SSA vars only)
        let defs: HashMap<u32, (usize, Expr, ValType)> = ver_stmts
            .iter()
            .enumerate()
            .filter_map(|(idx, st)| match st {
                Stmt::Assign {
                    dst: LVal::Var { id, ty },
                    src,
                    ..
                } => Some((*id, (idx, src.clone(), *ty))),
                _ => None,
            })
            .collect();

        // 2b. Constant folding + movz/movk + smull/umull division & modulo idiom recovery
        for st in ver_stmts.iter_mut() {
            match st {
                Stmt::Assign { dst, src, .. } => {
                    *src = simplify_and_recover_idioms(src.clone(), &defs);
                    if let LVal::Field { base, .. } = dst {
                        *base = simplify_and_recover_idioms(base.clone(), &defs);
                    } else if let LVal::Mem { addr, .. } = dst {
                        *addr = simplify_and_recover_idioms(addr.clone(), &defs);
                    }
                }
                Stmt::Call { args, .. } => {
                    for a in args.iter_mut() {
                        *a = simplify_and_recover_idioms(a.clone(), &defs);
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    *v = simplify_and_recover_idioms(v.clone(), &defs);
                }
                _ => {}
            }
        }
        match &mut blk.term {
            BlockTerm::CondBranch { cond, .. } => {
                *cond = simplify_and_recover_idioms(cond.clone(), &defs);
            }
            BlockTerm::Switch { index, .. } => {
                *index = simplify_and_recover_idioms(index.clone(), &defs);
            }
            BlockTerm::Return { value: Some(v), .. } => {
                *v = simplify_and_recover_idioms(v.clone(), &defs);
            }
            _ => {}
        }

        // 2c. Exact use count & memory-barrier analysis on current `ver_stmts` + `blk.term`
        let mut use_locs: HashMap<u32, Vec<usize>> = HashMap::new();
        for (idx, st) in ver_stmts.iter().enumerate() {
            let mut vars = Vec::new();
            match st {
                Stmt::Assign { dst, src, .. } => {
                    src.collect_vars(&mut vars);
                    if let LVal::Field { base, .. } = dst {
                        base.collect_vars(&mut vars);
                    } else if let LVal::Mem { addr, .. } = dst {
                        addr.collect_vars(&mut vars);
                    }
                }
                Stmt::Call { args, .. } => {
                    for a in args {
                        a.collect_vars(&mut vars);
                    }
                }
                Stmt::Return { value: Some(v), .. } => v.collect_vars(&mut vars),
                _ => {}
            }
            for vid in vars {
                use_locs.entry(vid).or_default().push(idx);
            }
        }
        let term_idx = ver_stmts.len();
        let mut term_vars = Vec::new();
        match &blk.term {
            BlockTerm::CondBranch { cond, .. } => cond.collect_vars(&mut term_vars),
            BlockTerm::Switch { index, .. } => index.collect_vars(&mut term_vars),
            BlockTerm::Return { value: Some(v), .. } => v.collect_vars(&mut term_vars),
            BlockTerm::TailCall { args, .. } => {
                for a in args {
                    a.collect_vars(&mut term_vars);
                }
            }
            BlockTerm::IndirectJump { target, .. } => target.collect_vars(&mut term_vars),
            _ => {}
        }
        for vid in term_vars {
            use_locs.entry(vid).or_default().push(term_idx);
        }

        // Prefix count of call/store barriers for O(1) barrier-in-between checks
        let mut barrier_prefix = Vec::with_capacity(ver_stmts.len() + 1);
        let mut acc = 0usize;
        barrier_prefix.push(0);
        for st in &ver_stmts {
            if matches!(
                st,
                Stmt::Call { .. }
                    | Stmt::Assign {
                        dst: LVal::Field { .. } | LVal::Mem { .. },
                        ..
                    }
            ) {
                acc += 1;
            }
            barrier_prefix.push(acc);
        }

        // Decide which non-cross-block definitions are safe to inline (and thus delete!).
        // Rule:
        // - If pure constant (`Imm`, `SImm`, `StrLit`, `Sym`): inline everywhere and delete def
        // - Else: inline ONLY if used EXACTLY once (`uses.len() == 1`), depth <= 6,
        //         AND no call/store barrier between `def_idx` and `use_idx` when `src.has_memory_or_call()`.
        let mut inline_map: HashMap<u32, Expr> = HashMap::new();
        let mut kill_stmt: Vec<bool> = vec![false; ver_stmts.len()];

        for (def_idx, st) in ver_stmts.iter().enumerate() {
            let Stmt::Assign {
                dst: LVal::Var { id, .. },
                src,
                ..
            } = st
            else {
                continue;
            };
            if cross_vars.contains(id) {
                continue;
            }
            let uses = use_locs.get(id).map(Vec::as_slice).unwrap_or(&[]);
            if uses.is_empty() {
                // Dead Store Elimination (DSE): never read in block or live-out
                kill_stmt[def_idx] = true;
                continue;
            }
            // Resolve any earlier inlined definitions already chosen in this forward pass
            let resolved_src = if inline_map.is_empty() {
                src.clone()
            } else {
                src.clone().map_vars(&mut |vid, bits| {
                    inline_map
                        .get(&vid)
                        .cloned()
                        .unwrap_or(Expr::Var { id: vid, bits })
                })
            };
            let is_const = matches!(
                resolved_src,
                Expr::Imm(_) | Expr::SImm(_) | Expr::StrLit(_) | Expr::Sym { .. }
            );
            let is_ptr_offset = is_simple_ptr_offset(&resolved_src);
            if is_const {
                inline_map.insert(*id, resolved_src);
                kill_stmt[def_idx] = true;
            } else if uses.len() == 1 && uses[0] > def_idx && resolved_src.depth() <= 7 {
                let use_idx = uses[0];
                let crossed = if resolved_src.has_memory_or_call() {
                    let b_after_def = barrier_prefix[def_idx + 1];
                    let b_at_use = barrier_prefix[use_idx.min(ver_stmts.len())];
                    b_at_use > b_after_def
                } else {
                    false
                };
                if !crossed {
                    inline_map.insert(*id, resolved_src);
                    kill_stmt[def_idx] = true;
                }
            } else if is_ptr_offset && resolved_src.depth() <= 4 && !resolved_src.has_memory_or_call() {
                inline_map.insert(*id, resolved_src);
                kill_stmt[def_idx] = true;
            }
        }

        if inline_map.is_empty() && !kill_stmt.iter().any(|&k| k) {
            break;
        }

        // Apply exact substitutions into non-killed statements + terminator
        let mut next_stmts = Vec::with_capacity(ver_stmts.len());
        let subst = |e: Expr| -> Expr {
            e.map_vars(&mut |vid, bits| {
                if let Some(repl) = inline_map.get(&vid) {
                    repl.clone()
                } else {
                    Expr::Var { id: vid, bits }
                }
            })
        };

        for (idx, st) in ver_stmts.into_iter().enumerate() {
            if kill_stmt[idx] {
                continue;
            }
            match st {
                Stmt::Assign { va, dst, src, ty } => {
                    let new_src = subst(src);
                    let new_dst = match dst {
                        LVal::Field { base, off, width } => LVal::Field {
                            base: subst(base),
                            off,
                            width,
                        },
                        LVal::Mem { addr, width } => LVal::Mem {
                            addr: subst(addr),
                            width,
                        },
                        other => other,
                    };
                    next_stmts.push(Stmt::Assign {
                        va,
                        dst: new_dst,
                        src: new_src,
                        ty,
                    });
                }
                Stmt::Call {
                    va,
                    ret_reg,
                    ret_var,
                    target_va,
                    target,
                    args,
                    is_tail,
                } => {
                    next_stmts.push(Stmt::Call {
                        va,
                        ret_reg,
                        ret_var,
                        target_va,
                        target,
                        args: args.into_iter().map(&subst).collect(),
                        is_tail,
                    });
                }
                Stmt::Return { va, value } => {
                    next_stmts.push(Stmt::Return {
                        va,
                        value: value.map(&subst),
                    });
                }
                Stmt::Asm { va, text } => next_stmts.push(Stmt::Asm { va, text }),
            }
        }
        ver_stmts = next_stmts;

        match &mut blk.term {
            BlockTerm::CondBranch { cond, .. } => *cond = subst(cond.clone()),
            BlockTerm::Switch { index, .. } => *index = subst(index.clone()),
            BlockTerm::Return { value: Some(v), .. } => *v = subst(v.clone()),
            BlockTerm::TailCall { args, .. } => {
                let mut upd = Vec::with_capacity(args.len());
                for a in args.drain(..) {
                    upd.push(subst(a));
                }
                *args = upd;
            }
            BlockTerm::IndirectJump { target, .. } => *target = subst(target.clone()),
            _ => {}
        }
    }

    blk.stmts = ver_stmts;
}

fn is_simple_ptr_offset(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(BinOp::Add | BinOp::Sub, a, b) => {
            matches!(a.as_ref(), Expr::Arg { .. }) && matches!(b.as_ref(), Expr::Imm(_))
        }
        _ => false,
    }
}

fn simplify_and_recover_idioms(
    expr: Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Expr {
    let rewritten = match expr {
        Expr::Field { base, off, width, signed } => Expr::Field {
            base: Box::new(simplify_and_recover_idioms(*base, defs)),
            off,
            width,
            signed,
        },
        Expr::Load { addr, width, signed } => Expr::Load {
            addr: Box::new(simplify_and_recover_idioms(*addr, defs)),
            width,
            signed,
        },
        Expr::Unary(op, inner) => {
            Expr::Unary(op, Box::new(simplify_and_recover_idioms(*inner, defs)))
        }
        Expr::Binary(op, a, b) => Expr::Binary(
            op,
            Box::new(simplify_and_recover_idioms(*a, defs)),
            Box::new(simplify_and_recover_idioms(*b, defs)),
        ),
        Expr::Ternary { cond, t, f } => Expr::Ternary {
            cond: Box::new(simplify_and_recover_idioms(*cond, defs)),
            t: Box::new(simplify_and_recover_idioms(*t, defs)),
            f: Box::new(simplify_and_recover_idioms(*f, defs)),
        },
        other => other,
    };
    let folded = fold_constants(rewritten);
    if let Some(div_or_mod) = try_recover_div_mod(&folded, defs) {
        return fold_constants(div_or_mod);
    }
    folded
}

fn fold_constants(expr: Expr) -> Expr {
    match expr {
        Expr::Field { base, off, width, signed } => Expr::Field {
            base: Box::new(fold_constants(*base)),
            off,
            width,
            signed,
        },
        Expr::Load { addr, width, signed } => Expr::Load {
            addr: Box::new(fold_constants(*addr)),
            width,
            signed,
        },
        Expr::Unary(op, inner) => {
            let e = fold_constants(*inner);
            match (op, &e) {
                (UnaryOp::Neg, Expr::Imm(c)) => Expr::SImm(-(*c as i64)),
                (UnaryOp::BitNot, Expr::Imm(c)) => Expr::Imm(!*c),
                (UnaryOp::Zxt8, Expr::Imm(c)) => Expr::Imm(*c & 0xFF),
                (UnaryOp::Zxt16, Expr::Imm(c)) => Expr::Imm(*c & 0xFFFF),
                (UnaryOp::Zxt32, Expr::Imm(c)) => Expr::Imm(*c & 0xFFFF_FFFF),
                (UnaryOp::Sxt32, Expr::Imm(c)) => Expr::SImm((*c as i32) as i64),
                _ => Expr::Unary(op, Box::new(e)),
            }
        }
        Expr::Binary(op, a, b) => {
            let lhs = fold_constants(*a);
            let rhs = fold_constants(*b);

            if let (Some(lc), Some(rc)) = (as_const_u64(&lhs), as_const_u64(&rhs)) {
                let res = match op {
                    BinOp::Add => Some(lc.wrapping_add(rc)),
                    BinOp::Sub => Some(lc.wrapping_sub(rc)),
                    BinOp::Mul => Some(lc.wrapping_mul(rc)),
                    BinOp::And => Some(lc & rc),
                    BinOp::Or => Some(lc | rc),
                    BinOp::Xor => Some(lc ^ rc),
                    BinOp::Shl => Some(lc.wrapping_shl((rc & 63) as u32)),
                    BinOp::UShr32 => Some(((lc as u32).wrapping_shr((rc & 31) as u32)) as u64),
                    BinOp::UShr64 => Some(lc.wrapping_shr((rc & 63) as u32)),
                    BinOp::AShr32 => Some((((lc as i32).wrapping_shr((rc & 31) as u32)) as i64) as u64),
                    BinOp::AShr64 => Some(((lc as i64).wrapping_shr((rc & 63) as u32)) as u64),
                    _ => None,
                };
                if let Some(v) = res {
                    return Expr::Imm(v);
                }
            }

            // Algebraic & movk mask simplifications
            if op == BinOp::And && matches!(rhs, Expr::Imm(m) if m == u64::MAX) {
                return lhs;
            }
            if op == BinOp::Add {
                if let (Some((BinOp::Add, p, c1)), Expr::Imm(c2)) = (as_bin(&lhs), &rhs) {
                    if let Some(v1) = as_const_u64(c1) {
                        return Expr::Binary(
                            BinOp::Add,
                            Box::new(p.clone()),
                            Box::new(Expr::Imm(v1.wrapping_add(*c2))),
                        );
                    }
                }
                if let (Expr::Var { id: i1, .. }, Expr::Var { id: i2, .. }) = (&lhs, &rhs) {
                    if i1 == i2 {
                        return Expr::Binary(BinOp::Mul, Box::new(lhs), Box::new(Expr::Imm(2)));
                    }
                }
                if let Some((BinOp::Shl, x2, k_expr)) = as_bin(&rhs) {
                    if let Expr::Imm(k) = *k_expr {
                        if k < 8 && expr_same_var(&lhs, x2) {
                            return Expr::Binary(
                                BinOp::Mul,
                                Box::new(lhs),
                                Box::new(Expr::Imm(1 + (1u64 << k))),
                            );
                        }
                    }
                }
            }
            if matches!(op, BinOp::Add | BinOp::Sub) && matches!(rhs, Expr::Imm(0)) {
                return lhs;
            }
            if op == BinOp::Mul && matches!(rhs, Expr::Imm(1)) {
                return lhs;
            }

            Expr::Binary(op, Box::new(lhs), Box::new(rhs))
        }
        Expr::Ternary { cond, t, f } => Expr::Ternary {
            cond: Box::new(fold_constants(*cond)),
            t: Box::new(fold_constants(*t)),
            f: Box::new(fold_constants(*f)),
        },
        other => other,
    }
}

fn as_const_u64(e: &Expr) -> Option<u64> {
    match e {
        Expr::Imm(v) => Some(*v),
        Expr::SImm(v) => Some(*v as u64),
        _ => None,
    }
}

fn as_bin(e: &Expr) -> Option<(BinOp, &Expr, &Expr)> {
    if let Expr::Binary(op, a, b) = e {
        Some((*op, a.as_ref(), b.as_ref()))
    } else {
        None
    }
}

fn resolve_through_defs<'a>(
    expr: &'a Expr,
    defs: &'a HashMap<u32, (usize, Expr, ValType)>,
    depth: usize,
) -> &'a Expr {
    if depth >= 4 {
        return expr;
    }
    if let Expr::Var { id, .. } = expr {
        if let Some((_, rhs, _)) = defs.get(id) {
            return resolve_through_defs(rhs, defs, depth + 1);
        }
    }
    expr
}

fn expr_same_var(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Var { id: ia, .. }, Expr::Var { id: ib, .. }) => ia == ib,
        (Expr::Arg { index: ia, .. }, Expr::Arg { index: ib, .. }) => ia == ib,
        _ => false,
    }
}

fn unwrap_width_cast<'a>(mut e: &'a Expr) -> &'a Expr {
    while let Expr::Unary(UnaryOp::Sxt32 | UnaryOp::Zxt32, inner) = e {
        e = inner.as_ref();
    }
    e
}

fn expr_equiv(
    a: &Expr,
    b: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
    depth: usize,
) -> bool {
    if depth >= 6 {
        return false;
    }
    let ua = unwrap_width_cast(a);
    let ub = unwrap_width_cast(b);
    if expr_same_var(ua, ub) {
        return true;
    }
    match (ua, ub) {
        (Expr::Imm(x), Expr::Imm(y)) => x == y,
        (Expr::SImm(x), Expr::SImm(y)) => x == y,
        (Expr::Var { .. }, _) => {
            let ra = resolve_through_defs(ua, defs, 0);
            !expr_same_var(ra, ua) && expr_equiv(ra, ub, defs, depth + 1)
        }
        (_, Expr::Var { .. }) => {
            let rb = resolve_through_defs(ub, defs, 0);
            !expr_same_var(rb, ub) && expr_equiv(ua, rb, defs, depth + 1)
        }
        (Expr::Binary(op1, l1, r1), Expr::Binary(op2, l2, r2)) if op1 == op2 => {
            expr_equiv(l1, l2, defs, depth + 1) && expr_equiv(r1, r2, defs, depth + 1)
        }
        _ => false,
    }
}

/// Verifies `ceil(2^s / N) == M` where `N = round(2^s / M)`. Returns `Some(N)` if exact.
fn verify_magic_divisor(m: u64, shift: u64, signed: bool) -> Option<u64> {
    if !(32..=63).contains(&shift) {
        return None;
    }
    let m128 = if signed {
        (m as u32) as u128
    } else {
        m as u128
    };
    if m128 == 0 {
        return None;
    }
    let pow2s = 1u128 << shift;
    let n = (pow2s + (m128 / 2)) / m128;
    if n < 2 || n > u64::MAX as u128 {
        return None;
    }
    let check_m = (pow2s + n - 1) / n;
    if check_m == m128 {
        Some(n as u64)
    } else {
        None
    }
}

fn extract_mul_wide_x_and_m<'a>(
    mul_def: &'a Expr,
    defs: &'a HashMap<u32, (usize, Expr, ValType)>,
    want_signed: bool,
) -> Option<(Expr, u64)> {
    let (op, a, b) = as_bin(unwrap_width_cast(mul_def))?;
    let expected = if want_signed {
        BinOp::MulWideS
    } else {
        BinOp::MulWideU
    };
    if op != expected {
        return None;
    }
    if let Some(m_val) = as_const_u64(resolve_through_defs(b, defs, 0)) {
        return Some((a.clone(), m_val));
    }
    if let Some(m_val) = as_const_u64(resolve_through_defs(a, defs, 0)) {
        return Some((b.clone(), m_val));
    }
    None
}

/// Checks if `expr` represents `(MulWideS/U(x, M) >> shift)` or the sign-adjusted pair.
fn match_magic_div_expr(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, u64, bool)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (op, a, b) = as_bin(e)?;
    match op {
        // Signed pattern: (smull(x, M) >> s) + (smull(x, M) >> 63)
        BinOp::Add => {
            let ra = resolve_through_defs(unwrap_width_cast(a), defs, 0);
            let rb = resolve_through_defs(unwrap_width_cast(b), defs, 0);
            let try_pair = |sh_part: &Expr, sign_part: &Expr| -> Option<(Expr, u64, bool)> {
                let (
                    BinOp::AShr64 | BinOp::UShr64 | BinOp::AShr32 | BinOp::UShr32,
                    mul_a,
                    s_expr,
                ) = as_bin(unwrap_width_cast(sh_part))?
                else {
                    return None;
                };
                let Expr::Imm(s) = *s_expr else {
                    return None;
                };
                let (BinOp::UShr64 | BinOp::AShr64 | BinOp::UShr32 | BinOp::AShr32, mul_b, p_expr) =
                    as_bin(unwrap_width_cast(sign_part))?
                else {
                    return None;
                };
                if !matches!(*p_expr, Expr::Imm(63) | Expr::Imm(31)) {
                    return None;
                }
                let same_wide = expr_equiv(mul_a, mul_b, defs, 0)
                    || matches!(as_bin(resolve_through_defs(mul_b, defs, 0)), Some((_, inner, _)) if expr_equiv(mul_a, inner, defs, 0));
                if !same_wide {
                    return None;
                }
                let mul_def = resolve_through_defs(mul_a, defs, 0);
                let (x_expr, m_val) = extract_mul_wide_x_and_m(mul_def, defs, true)?;
                let n = verify_magic_divisor(m_val, s, true)?;
                Some((x_expr, n, true))
            };
            try_pair(ra, rb).or_else(|| try_pair(rb, ra))
        }
        // Unsigned or direct shift pattern: umull(x, M) >> s  or  smull(x, M) >> s
        BinOp::UShr64 | BinOp::AShr64 | BinOp::UShr32 | BinOp::AShr32 => {
            let Expr::Imm(s) = *b else {
                return None;
            };
            let mul_def = resolve_through_defs(a, defs, 0);
            if let Some((x_expr, m_val)) = extract_mul_wide_x_and_m(mul_def, defs, false) {
                let n = verify_magic_divisor(m_val, s, false)?;
                Some((x_expr, n, false))
            } else if let Some((x_expr, m_val)) = extract_mul_wide_x_and_m(mul_def, defs, true) {
                let n = verify_magic_divisor(m_val, s, true)?;
                Some((x_expr, n, true))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn match_mul_const(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, u64)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (op, a, b) = as_bin(e)?;
    match op {
        BinOp::Mul => {
            if let Expr::Imm(n) = *b {
                Some((a.clone(), n))
            } else if let Expr::Imm(n) = *a {
                Some((b.clone(), n))
            } else {
                None
            }
        }
        BinOp::Add => {
            if let Some((BinOp::Shl, inner, shift_e)) = as_bin(b) {
                if let Expr::Imm(k) = *shift_e {
                    if expr_equiv(a, inner, defs, 0) && k < 8 {
                        return Some((a.clone(), 1 + (1u64 << k)));
                    }
                }
            }
            if expr_equiv(a, b, defs, 0) {
                return Some((a.clone(), 2));
            }
            None
        }
        BinOp::Sub => {
            if let Some((BinOp::Shl, inner, shift_e)) = as_bin(a) {
                if let Expr::Imm(k) = *shift_e {
                    if expr_equiv(b, inner, defs, 0) && k >= 1 && k < 8 {
                        return Some((b.clone(), (1u64 << k) - 1));
                    }
                }
            }
            None
        }
        BinOp::Shl => {
            if let Expr::Imm(k) = *b {
                if k < 8 {
                    return Some((a.clone(), 1u64 << k));
                }
            }
            None
        }
        _ => None,
    }
}

fn try_recover_div_mod(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<Expr> {
    if let Some((x_expr, n, signed)) = match_magic_div_expr(expr, defs) {
        let op = if signed { BinOp::SDiv } else { BinOp::UDiv };
        return Some(Expr::Binary(op, Box::new(x_expr), Box::new(Expr::Imm(n))));
    }

    if let Some((BinOp::Sub, lhs_x, rhs_mul)) = as_bin(expr) {
        if let Some((q_expr, mult_n)) = match_mul_const(rhs_mul, defs) {
            let q_resolved = resolve_through_defs(&q_expr, defs, 0);
            if let Some((div_x, div_n, signed)) = match_magic_div_expr(q_resolved, defs) {
                if div_n == mult_n && expr_equiv(lhs_x, &div_x, defs, 0) {
                    let mod_op = if signed { BinOp::SMod } else { BinOp::UMod };
                    return Some(Expr::Binary(
                        mod_op,
                        Box::new(lhs_x.clone()),
                        Box::new(Expr::Imm(div_n)),
                    ));
                }
            } else if let Some((op @ (BinOp::SDiv | BinOp::UDiv), div_x, div_n_expr)) =
                as_bin(q_resolved)
            {
                if let Expr::Imm(div_n) = *div_n_expr {
                    if div_n == mult_n && expr_equiv(lhs_x, div_x, defs, 0) {
                        let mod_op = if op == BinOp::SDiv {
                            BinOp::SMod
                        } else {
                            BinOp::UMod
                        };
                        return Some(Expr::Binary(
                            mod_op,
                            Box::new(lhs_x.clone()),
                            Box::new(Expr::Imm(div_n)),
                        ));
                    }
                }
            }
        }
    }
    None
}

fn compact_var_ids(
    blocks: &mut [LiftedBlock],
    old_types: &HashMap<u32, ValType>,
) -> (HashMap<u32, ValType>, HashSet<u32>) {
    let mut mapping: HashMap<u32, u32> = HashMap::new();
    let mut new_types: HashMap<u32, ValType> = HashMap::new();
    let mut def_counts: HashMap<u32, usize> = HashMap::new();
    let mut next_id = 1u32;

    let mut remap_id = |old: u32, ty: Option<ValType>| -> u32 {
        let nid = *mapping.entry(old).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            id
        });
        let final_ty = ty.unwrap_or_else(|| old_types.get(&old).copied().unwrap_or(ValType::I64));
        new_types.entry(nid).or_insert(final_ty);
        nid
    };

    for blk in blocks.iter_mut() {
        for st in blk.stmts.iter_mut() {
            match st {
                Stmt::Assign { dst, src, ty, .. } => {
                    *src = src.clone().map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    });
                    match dst {
                        LVal::Var { id, ty: vty } => {
                            let nid = remap_id(*id, Some(*ty));
                            *id = nid;
                            *vty = *ty;
                            *def_counts.entry(nid).or_insert(0) += 1;
                        }
                        LVal::Field { base, .. } => {
                            *base = base.clone().map_vars(&mut |id, bits| Expr::Var {
                                id: remap_id(id, None),
                                bits,
                            });
                        }
                        LVal::Mem { addr, .. } => {
                            *addr = addr.clone().map_vars(&mut |id, bits| Expr::Var {
                                id: remap_id(id, None),
                                bits,
                            });
                        }
                        _ => {}
                    }
                }
                Stmt::Call { ret_var, args, .. } => {
                    for a in args.iter_mut() {
                        *a = a.clone().map_vars(&mut |id, bits| Expr::Var {
                            id: remap_id(id, None),
                            bits,
                        });
                    }
                    if let Some((id, vty)) = ret_var {
                        let nid = remap_id(*id, Some(*vty));
                        *id = nid;
                        *def_counts.entry(nid).or_insert(0) += 1;
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    *v = v.clone().map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    });
                }
                _ => {}
            }
        }
        match &mut blk.term {
            BlockTerm::CondBranch { cond, .. } => {
                *cond = cond.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::Switch { index, .. } => {
                *index = index.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::Return { value: Some(v), .. } => {
                *v = v.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::TailCall { args, .. } => {
                let mut next = Vec::with_capacity(args.len());
                for a in args.drain(..) {
                    next.push(a.map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    }));
                }
                *args = next;
            }
            BlockTerm::IndirectJump { target, .. } => {
                *target = target.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            _ => {}
        }
    }

    let single_defs = def_counts
        .into_iter()
        .filter(|(_, c)| *c == 1)
        .map(|(id, _)| id)
        .collect();
    (new_types, single_defs)
}

fn infer_params(
    blocks: &[LiftedBlock],
    entry_live: u8,
    var_types: &HashMap<u32, ValType>,
) -> (usize, [ParamKind; 8]) {
    let mut usage = [ArgUsage::default(); 8];
    // Collect actual register widths and pointer dereferences before applying live-in fallback.
    let mut def_sources: HashMap<u32, Expr> = HashMap::new();
    for blk in blocks {
        for st in &blk.stmts {
            if let Stmt::Assign {
                dst: LVal::Var { id, .. },
                src,
                ..
            } = st
            {
                def_sources.insert(*id, src.clone());
            }
        }
    }

    let mark_addr_or_field = |base_expr: &Expr, u: &mut [ArgUsage; 8]| {
        mark_ptr_base_arg(base_expr, u);
        if let Expr::Var { id, .. } = base_expr {
            if let Some(src) = def_sources.get(id) {
                mark_ptr_base_arg(src, u);
            }
        }
    };

    for blk in blocks {
        for st in &blk.stmts {
            match st {
                Stmt::Assign { dst, src, .. } => {
                    match dst {
                        LVal::Field { base, .. } => mark_addr_or_field(base, &mut usage),
                        LVal::Mem { addr, .. } => mark_addr_or_field(addr, &mut usage),
                        _ => {}
                    }
                    src.collect_arg_usage(&mut usage);
                }
                Stmt::Call { args, .. } => {
                    for a in args {
                        a.collect_arg_usage(&mut usage);
                    }
                }
                Stmt::Return { value: Some(v), .. } => v.collect_arg_usage(&mut usage),
                _ => {}
            }
        }
        match &blk.term {
            BlockTerm::CondBranch { cond, .. } => cond.collect_arg_usage(&mut usage),
            BlockTerm::Switch { index, .. } => index.collect_arg_usage(&mut usage),
            BlockTerm::Return { value: Some(v), .. } => v.collect_arg_usage(&mut usage),
            BlockTerm::TailCall { args, .. } => {
                for a in args {
                    a.collect_arg_usage(&mut usage);
                }
            }
            BlockTerm::IndirectJump { target, .. } => target.collect_arg_usage(&mut usage),
            _ => {}
        }
    }

    let _ = var_types;
    for r in 0..8 {
        if ((entry_live >> r) & 1) != 0
            && !usage[r].used_as_ptr
            && !usage[r].read_32
            && !usage[r].read_64
        {
            usage[r].read_64 = true;
        }
    }
    let mut highest_used = 0usize;
    let mut kinds = [ParamKind::Int64; 8];
    for (i, u) in usage.iter().enumerate() {
        let used = u.used_as_ptr || u.read_64 || u.read_32;
        if used {
            highest_used = i + 1;
        }
        kinds[i] = if u.used_as_ptr {
            ParamKind::Ptr
        } else if u.read_32 && !u.read_64 {
            ParamKind::Int32
        } else {
            ParamKind::Int64
        };
    }
    (highest_used, kinds)
}
