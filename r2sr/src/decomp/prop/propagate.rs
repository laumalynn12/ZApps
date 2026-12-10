use super::*;

pub fn propagate_function(cfg: &FunctionCfg, blocks: &mut [LiftedBlock], arch: Arch) -> PropResult {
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

    // Call arguments the dataflow cannot justify (registers never
    // defined here and outside this function's parameter set) would
    // otherwise be counted as parameters by the liveness fallback
    // below, so they are trimmed before liveness is computed.
    trim_call_args(cfg, blocks, arch);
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
    for (i, b) in blocks.iter().enumerate() {
        let (u, d) = compute_block_use_def(b);
        blk_use[i] = u | (b.regs_read & 0x1FFF_FFFF & !d);
        blk_def[i] = d;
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
    let entry_live: u32 = live_in[0];
    // Slot-indexed live mask for parameter inference (bit = slot).
    let entry_slot_live: u32 = (0..16u8).fold(0u32, |m, r| {
        if (entry_live >> r) & 1 != 0 {
            if let Some(slot) = arg_slot_of(arch, r) {
                return m | (1u32 << slot);
            }
        }
        m
    });
    // `returns_value` is not "x0 was ever written". It is whether
    // the value reaching `ret` was computed inside the function by
    // a plain assignment. A trailing call result does not count:
    // `void f(){ foo(); }` and `int f(){ return foo(); }` look the
    // same in the IR. An untouched entry argument does not count
    // either: a register never defined here just passes through.
    // A bare `return a1` with no assignment is indistinguishable
    // from passthrough; that is the cost of the rule. (Liveness
    // alone cannot decide this: the synthetic `Return` value counts
    // as a use, so every return block that does not define x0 would
    // look live.)
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum X0Def {
        /// x0 was assigned by a plain (non-call) definition inside
        /// the function — the only kind that counts as a return.
        NonCall,
        /// x0 was last produced by a call (or an `asm` clobber).
        Call,
        /// x0 still holds the untouched entry-argument value: no
        /// definition of x0 anywhere on this path. Pure passthrough
        /// is not a return value.
        Entry,
    }
    /// Join for the x0 reaching-definition kind: NonCall dominates
    /// (a path that computed a value), Entry is bottom (a path that
    /// left x0 untouched yields to the other path), Call joins with
    /// itself.
    fn join_x0(a: X0Def, b: X0Def) -> X0Def {
        match (a, b) {
            (X0Def::NonCall, _) | (_, X0Def::NonCall) => X0Def::NonCall,
            (X0Def::Entry, other) | (other, X0Def::Entry) => other,
            (X0Def::Call, X0Def::Call) => X0Def::Call,
        }
    }
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b, ss) in succs.iter().enumerate() {
        for &s in ss {
            preds[s].push(b);
        }
    }
    let mut entry_kind: Vec<Option<X0Def>> = vec![None; n];
    entry_kind[0] = Some(X0Def::Entry);
    // Return-value register per arch (MIPS $v0 is IR register 2).
    let ret_reg: u8 = match arch {
        Arch::Mips32 | Arch::Mips64 => 2,
        _ => 0,
    };
    let block_exit_kind = |entry: X0Def, b: &LiftedBlock| -> X0Def {
        let mut kind = entry;
        for st in &b.stmts {
            match st {
                Stmt::Assign {
                    dst: LVal::Reg { reg, .. },
                    src,
                    ..
                } if *reg == ret_reg => {
                    // `mov x0, x19` restoring `this` for a following
                    // call is argument setup, not a computed return —
                    // unless the block returns with nothing between.
                    let this_restore = matches!(src, Expr::Reg { reg: 19, .. });
                    if !this_restore || matches!(b.term, BlockTerm::Return { .. }) {
                        kind = X0Def::NonCall;
                    }
                }
                Stmt::Assign {
                    dst: LVal::Var { ty, .. },
                    ..
                } if matches!(ty, ValType::F32 | ValType::F64 | ValType::F128) => {
                    // FP-register define in this block: counts like a
                    // computed return for FP-returning functions (the
                    // FP slot-0 version flows into the Return term).
                    kind = X0Def::NonCall;
                }
                Stmt::Call {
                    ret_reg: Some(r),
                    ..
                } if *r == ret_reg => kind = X0Def::Call,
                Stmt::Asm { writes, .. } if (writes & (1u32 << ret_reg)) != 0 => kind = X0Def::Call,
                _ => {}
            }
        }
        kind
    };
    // Fixed-point join: a block's entry kind is the join of its
    // predecessors' exit kinds (mixed NonCall/Call -> NonCall, so a
    // value that may genuinely be returned is kept).
    for _iter in 0..64 {
        let mut changed = false;
        for b in 0..n {
            if b == 0 {
                continue;
            }
            let mut joined: Option<X0Def> = None;
            for &p in &preds[b] {
                if let Some(pk) = entry_kind[p] {
                    let ek = block_exit_kind(pk, &blocks[p]);
                    joined = Some(match joined {
                        None => ek,
                        Some(j) => join_x0(j, ek),
                    });
                }
            }
            if joined.is_some() && joined != entry_kind[b] {
                entry_kind[b] = joined;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut returns_value = false;
    for (i, b) in blocks.iter().enumerate() {
        if !matches!(b.term, BlockTerm::Return { .. }) {
            continue;
        }
        let entry = entry_kind[i].unwrap_or(X0Def::NonCall);
        if block_exit_kind(entry, b) == X0Def::NonCall {
            returns_value = true;
            break;
        }
    }
    if is_ctor_or_dtor_name(&cfg.func_name) {
        returns_value = false;
    }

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

    // 1b. Cross-block FP liveness (item 4): FP values defined in one
    // block and used in another printed as raw `s0` because `lift`
    // versions FP registers per block. Track the same liveness over
    // the 32 FP registers (lift-minted FP `Var` ids + bare `Raw`
    // reads) and give live-across FP registers a persistent SSA slot,
    // exactly like the GPR `cross_var_id` bridge above.
    let mut fp_blk_use = vec![0u32; n];
    let mut fp_blk_def = vec![0u32; n];
    let mut fp_def_ty: [ValType; 32] = [ValType::Unknown; 32];
    for (i, b) in blocks.iter().enumerate() {
        let (u, d, tys, raw_bits) = compute_block_fp_use_def(b);
        fp_blk_use[i] = u;
        fp_blk_def[i] = d;
        for r in 0..32 {
            if tys[r] != ValType::Unknown {
                fp_def_ty[r] = tys[r];
            } else if fp_def_ty[r] == ValType::Unknown && raw_bits[r] != 0 {
                fp_def_ty[r] = ValType::from_fp_width(raw_bits[r] / 8);
            }
        }
    }
    let mut fp_live_in = vec![0u32; n];
    let mut fp_live_out = vec![0u32; n];
    for _iter in 0..64 {
        let mut changed = false;
        for b in (0..n).rev() {
            let mut out_m = 0u32;
            for &s in &succs[b] {
                out_m |= fp_live_in[s];
            }
            let in_m = fp_blk_use[b] | (out_m & !fp_blk_def[b]);
            if out_m != fp_live_out[b] || in_m != fp_live_in[b] {
                fp_live_out[b] = out_m;
                fp_live_in[b] = in_m;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut fp_cross_mask = 0u32;
    for b in 0..n {
        if b > 0 {
            fp_cross_mask |= fp_live_in[b];
        }
        fp_cross_mask |= fp_live_out[b];
    }
    let mut fp_cross_var_id: [Option<u32>; 32] = [None; 32];
    let mut fp_cross_vars = HashSet::new();
    // Entry-block argument seeding in `process_block_ssa` reads
    // `fp_cross_ty` for every live-in FP register — including ones
    // that never cross a block boundary (e.g. a single-block function
    // reading `d0` has no cross-block FP mask at all). Seed it from
    // the best-known type for every register, defaulting to F32 when
    // nothing is known, so an argument's width is never lost.
    let mut fp_cross_ty: [ValType; 32] = std::array::from_fn(|r| {
        if fp_def_ty[r] == ValType::Unknown {
            ValType::F32
        } else {
            fp_def_ty[r]
        }
    });
    for r in 0..32u8 {
        if (fp_cross_mask & (1u32 << r)) != 0 {
            let id = next_ver_id;
            next_ver_id += 1;
            fp_cross_var_id[r as usize] = Some(id);
            fp_cross_vars.insert(id);
            let ty = if fp_def_ty[r as usize] == ValType::Unknown {
                ValType::F32
            } else {
                fp_def_ty[r as usize]
            };
            fp_cross_ty[r as usize] = ty;
            var_types.insert(id, ty);
        }
    }

    // 2. Per-block versioning, folding, idiom recovery, single-use inlining, and DSE.
    for b in 0..n {
        process_block_ssa(
            &mut blocks[b],
            b == 0,
            entry_live,
            arch,
            live_in[b],
            live_out[b],
            &cross_var_id,
            &cross_vars,
            &fp_cross_var_id,
            &fp_cross_vars,
            &fp_cross_ty,
            fp_live_in[b],
            fp_live_out[b],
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

    // 3. Compact renumbering of emitted Var IDs (v1, v2,...) & param type inference
    let (compact_var_types, single_def_vars) = compact_var_ids(blocks, &var_types);
    let (param_count, param_kinds) = infer_params(blocks, entry_slot_live, &compact_var_types);

    PropResult {
        param_count,
        param_kinds,
        returns_value,
        var_types: compact_var_types,
        single_def_vars,
    }
}
