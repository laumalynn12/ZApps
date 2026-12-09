use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn process_block_ssa(
    blk: &mut LiftedBlock,
    is_entry: bool,
    entry_live: u32,
    arch: Arch,
    live_in: u32,
    live_out: u32,
    cross_var_id: &[Option<u32>; 32],
    cross_vars: &HashSet<u32>,
    fp_cross_var_id: &[Option<u32>; 32],
    fp_cross_vars: &HashSet<u32>,
    fp_cross_ty: &[ValType; 32],
    fp_live_in: u32,
    fp_live_out: u32,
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

    /// FP analogue of `RegSlot`: an FP register's current value in
    /// this block — an incoming argument, a cross-block SSA slot, or
    /// a lift-minted definition (`Var`), or unknown (`Uninit`, which
    /// prints the bare register name, as before).
    #[derive(Clone, Copy)]
    enum FpSlot {
        Uninit,
        Arg(u8, u8),
        Var(u32),
    }

    let fp_read = |r: u8, bits: u8, slots: &[FpSlot; 32]| -> Expr {
        match slots[r as usize] {
            FpSlot::Arg(idx, b) => Expr::FArg {
                index: idx,
                bits: b,
            },
            FpSlot::Var(vid) => Expr::Var { id: vid, bits },
            FpSlot::Uninit => Expr::Raw(fp_reg_name(r, bits)),
        }
    };

    let mut fp_slot: [FpSlot; 32] = std::array::from_fn(|r| {
        if is_entry && (fp_live_in & (1u32 << r)) != 0 {
            let bits = match fp_cross_ty[r] {
                ValType::F64 => 64,
                ValType::F128 => 128,
                _ => 32,
            };
            FpSlot::Arg(r as u8, bits)
        } else if (fp_live_in & (1u32 << r)) != 0 {
            match fp_cross_var_id[r] {
                Some(vid) => FpSlot::Var(vid),
                None => FpSlot::Uninit,
            }
        } else {
            FpSlot::Uninit
        }
    });

    let mut cur_slot: [RegSlot; 31] = std::array::from_fn(|r| {
        if is_entry {
            if let Some(slot) = arg_slot_of(arch, r as u8) {
                if ((entry_live >> r) & 1) != 0 {
                    return RegSlot::Arg(slot);
                }
            }
        }
        if (live_in & (1u32 << r)) != 0 {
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
                if is_entry {
                    if let Some(slot) = arg_slot_of(arch, r) {
                        return Expr::Arg { index: slot, bits };
                    }
                }
                Expr::Reg { reg: r, bits }
            }
        }
    };

    let mut ver_stmts: Vec<Stmt> = Vec::with_capacity(blk.stmts.len() + 2);
    for st in std::mem::take(&mut blk.stmts) {
        match st {
            Stmt::Assign { va, dst, src, ty } => {
                let new_src = src
                    .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                    .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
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
                        let new_base = base
                            .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                            .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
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
                        let new_addr = addr
                            .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                            .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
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
                    other => {
                        // An FP definition (lift-minted `Var`) versions
                        // the whole physical FP register from here on
                        // in this block; a stack-slot definition needs
                        // no slot at all (one stable id per slot).
                        if let LVal::Var { id, .. } = &other {
                            if let Some(reg) = fp_var_reg(*id) {
                                fp_slot[reg as usize] = FpSlot::Var(*id);
                            }
                        }
                        ver_stmts.push(Stmt::Assign {
                            va,
                            dst: other,
                            src: new_src,
                            ty,
                        });
                    }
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
                    .map(|a| {
                        a.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                            .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot))
                    })
                    .collect();
                // Caller-saved scratch invalidated across calls
                for slot in &mut cur_slot[..=18] {
                    *slot = RegSlot::Uninit;
                }
                // A call clobbers only the caller-saved FP registers
                // (AAPCS64: `v0`–`v7`); `v8`–`v15` are callee-saved.
                for slot in &mut fp_slot[..8] {
                    *slot = FpSlot::Uninit;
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
                        .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot))
                });
                ver_stmts.push(Stmt::Return { va, value: new_val });
            }
            Stmt::Asm { va, text, writes } => {
                // An `asm(...)` defines the registers in its `writes`
                // mask — a later read must not reuse the stale SSA
                // slot. An `asm` that mentions an FP register may
                // write one too, so FP slots are dropped as well
                // (other `asm`, e.g. barriers, keeps them).
                for r in 0..31u8 {
                    if (writes & (1u32 << r)) != 0 {
                        cur_slot[r as usize] = RegSlot::Uninit;
                    }
                }
                if asm_mentions_fp(&text) {
                    for slot in fp_slot.iter_mut() {
                        *slot = FpSlot::Uninit;
                    }
                }
                ver_stmts.push(Stmt::Asm { va, text, writes });
            }
        }
    }

    match &mut blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            *cond = cond
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
        }
        BlockTerm::Switch { index, .. } => {
            *index = index
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
        }
        BlockTerm::Return { value: Some(v), .. } => {
            *v = v
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
        }
        BlockTerm::TailCall { args, .. } => {
            let mut next = Vec::with_capacity(args.len());
            for a in args.drain(..) {
                next.push(
                    a.rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                        .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot)),
                );
            }
            *args = next;
        }
        BlockTerm::IndirectJump { target, .. } => {
            *target = target
                .clone()
                .rewrite_regs(&mut |r, bits| read_slot_expr(r, bits, &cur_slot))
                .rewrite_fp_reads(&mut |r, bits| fp_read(r, bits, &fp_slot));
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
                    dst: LVal::Var {
                        id: c_id,
                        ty: ValType::I64,
                    },
                    src: Expr::Var {
                        id: last_id,
                        bits: 64,
                    },
                    ty: ValType::I64,
                });
            }
        }
    }

    // Bridge final live-out FP versions into `fp_cross_var_id[r]`
    // cleanly — the FP analogue of the GPR bridge above, so a value
    // defined in this block and used in another names the same SSA
    // slot instead of printing as raw `sN` in the later block. An
    // incoming FP argument flowing out is bridged from the `FArg`
    // itself.
    for (r, vid_opt) in fp_cross_var_id.iter().enumerate() {
        if (fp_live_out & (1u32 << r)) == 0 {
            continue;
        }
        let Some(c_id) = *vid_opt else {
            continue;
        };
        let ty = fp_cross_ty[r];
        let bits = match ty {
            ValType::F64 => 64,
            ValType::F128 => 128,
            _ => 32,
        };
        let src = match fp_slot[r] {
            FpSlot::Var(last_id) if last_id != c_id => Some(Expr::Var { id: last_id, bits }),
            FpSlot::Arg(idx, b) => Some(Expr::FArg {
                index: idx,
                bits: b,
            }),
            _ => None,
        };
        if let Some(src) = src {
            ver_stmts.push(Stmt::Assign {
                va: blk.end_va,
                dst: LVal::Var { id: c_id, ty },
                src,
                ty,
            });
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
            // `Stmt::Asm` is a barrier too. An `asm(...)` statement
            // may write memory (e.g. `str`/`stlxr`/FP stores that lifting
            // did not model), so a load must not be inlined across it —
            // the re-executed load could observe a different value.
            if matches!(
                st,
                Stmt::Call { .. }
                    | Stmt::Asm { .. }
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
            if cross_vars.contains(id) || fp_cross_vars.contains(id) || is_stack_var_id(*id) {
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
            // `Expr::map_vars` returns an expression unchanged when
            // its depth is `>= MAX_EXPR_DEPTH`, so substitution into (or
            // out of) such an expression silently does nothing. Inlining a
            // definition in that case would leave a use pointing at a `Var`
            // whose definition was killed. Do not inline when substitution
            // did not complete:
            // - the resolved source still names a `Var` that was already
            //   inlined (its definition is killed), or
            // - any use expression is at/over the depth guard, so the
            //   substitution into it would be a no-op.
            // (Dead-store elimination above is unaffected: killing a
            // definition with no uses can never dangle.)
            {
                let mut still_refs = Vec::new();
                resolved_src.collect_vars(&mut still_refs);
                if still_refs.iter().any(|id| inline_map.contains_key(id)) {
                    continue;
                }
            }
            if !uses.iter().all(|&u| {
                if u == term_idx {
                    term_max_expr_depth(&blk.term) < MAX_EXPR_DEPTH
                } else {
                    stmt_max_expr_depth(&ver_stmts[u]) < MAX_EXPR_DEPTH
                }
            }) {
                continue;
            }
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
            } else if is_ptr_offset
                && resolved_src.depth() <= 4
                && !resolved_src.has_memory_or_call()
            {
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
                Stmt::Asm { va, text, writes } => next_stmts.push(Stmt::Asm { va, text, writes }),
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

pub(super) fn is_simple_ptr_offset(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(BinOp::Add | BinOp::Sub, a, b) => {
            matches!(a.as_ref(), Expr::Arg { .. }) && matches!(b.as_ref(), Expr::Imm(_))
        }
        _ => false,
    }
}

/// Deepest expression depth among all expressions a statement reads or
/// writes (sources, call args, field/mem bases).
pub(super) fn stmt_max_expr_depth(st: &Stmt) -> usize {
    let mut m = 0usize;
    match st {
        Stmt::Assign { dst, src, .. } => {
            m = m.max(src.depth());
            match dst {
                LVal::Field { base, .. } | LVal::Mem { addr: base, .. } => {
                    m = m.max(base.depth());
                }
                _ => {}
            }
        }
        Stmt::Call { args, .. } => {
            for a in args {
                m = m.max(a.depth());
            }
        }
        Stmt::Return { value: Some(v), .. } => m = m.max(v.depth()),
        _ => {}
    }
    m
}

/// Deepest expression depth among the block terminator's expressions.
pub(super) fn term_max_expr_depth(term: &BlockTerm) -> usize {
    match term {
        BlockTerm::CondBranch { cond, .. } => cond.depth(),
        BlockTerm::Switch { index, .. } => index.depth(),
        BlockTerm::Return { value: Some(v), .. } => v.depth(),
        BlockTerm::TailCall { args, .. } => args.iter().map(|a| a.depth()).max().unwrap_or(0),
        BlockTerm::IndirectJump { target, .. } => target.depth(),
        _ => 0,
    }
}
