//! Versioned SSA-lite propagation, constant/idiom folding, pointer/width inference, and liveness DSE.

use crate::analysis::cfg::FunctionCfg;
use crate::binary::elf::Arch;
use crate::decomp::ir::{
    fp_reg_name, fp_var_reg, is_stack_var_id, mark_ptr_base_arg, parse_fp_reg_name, ArgUsage,
    BinOp, BlockTerm, Expr, LVal, LiftedBlock, Stmt, UnaryOp, ValType, MAX_EXPR_DEPTH,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ParamKind {
    Int32,
    UInt32,
    Int64,
    Ptr,
    F32,
    F64,
}

pub struct PropResult {
    pub param_count: usize,
    pub param_kinds: [ParamKind; 8],
    pub returns_value: bool,
    pub var_types: HashMap<u32, ValType>,
    pub single_def_vars: HashSet<u32>,
}

// Drop trailing call arguments no register justifies. An argument
// register counts only when it was defined earlier in the function
// or belongs to the function's own parameter set (an entry-live
// register actually read outside call arguments). Only a trailing
// run is dropped, so the arguments that stay keep their positions.
// With no parameter set at all (a pure forwarder), the arguments
// are left alone. Tail calls are never trimmed: forwarding all
// arguments is what a wrapper does.
fn trim_call_args(cfg: &FunctionCfg, blocks: &mut [LiftedBlock], arch: Arch) {
    let n = blocks.len();
    if n == 0 {
        return;
    }
    // Parameter set: GPR argument registers read anywhere except as
    // a `Stmt::Call` argument (those reads are the circularity this
    // trim breaks: an argument register passed to a call is not, by
    // that alone, a parameter of this function).
    let mut param_set = [false; 8];
    {
        let mut usage = [ArgUsage::default(); 8];
        // Pre-versioning reads are still `Expr::Reg`, so mark those
        // too (by argument slot): without this, functions whose entry
        // reads never took Arg form (e.g. x86 stores of edi) computed
        // an empty parameter set and trimming was skipped entirely.
        let collect = |e: &Expr, usage: &mut [ArgUsage; 8]| {
            e.collect_arg_usage(usage);
            let _ = e.clone().rewrite_regs(&mut |r, bits| {
                if let Some(slot) = arg_slot_of(arch, r) {
                    if bits == 32 {
                        usage[slot as usize].read_32 = true;
                    } else {
                        usage[slot as usize].read_64 = true;
                    }
                }
                Expr::Reg { reg: r, bits }
            });
        };
        for blk in blocks.iter() {
            for st in &blk.stmts {
                match st {
                    Stmt::Assign { dst, src, .. } => {
                        match dst {
                            LVal::Field { base, .. } => collect(base, &mut usage),
                            LVal::Mem { addr, .. } => collect(addr, &mut usage),
                            _ => {}
                        }
                        collect(src, &mut usage);
                    }
                    Stmt::Call { .. } => {}
                    Stmt::Return { value: Some(v), .. } => collect(v, &mut usage),
                    _ => {}
                }
            }
            match &blk.term {
                BlockTerm::CondBranch { cond, .. } => collect(cond, &mut usage),
                BlockTerm::Switch { index, .. } => collect(index, &mut usage),
                BlockTerm::Return { value: Some(v), .. } => collect(v, &mut usage),
                BlockTerm::TailCall { args, .. } => {
                    for a in args {
                        collect(a, &mut usage);
                    }
                }
                BlockTerm::IndirectJump { target, .. } => collect(target, &mut usage),
                _ => {}
            }
        }
        for (i, u) in usage.iter().enumerate() {
            param_set[i] = u.used_as_ptr || u.read_32 || u.read_64;
        }
    }
    if !param_set.iter().any(|b| *b) {
        return;
    }
    // Definitions reaching each block: plain assignments, call
    // results, and `asm` clobbers only (no call-clobber mask: a
    // clobbered register holds no value this function produced).
    let mut blk_def = vec![0u32; n];
    for (i, b) in blocks.iter().enumerate() {
        let mut d = 0u32;
        for st in &b.stmts {
            match st {
                Stmt::Assign {
                    dst: LVal::Reg { reg, .. },
                    ..
                } if *reg < 31 => d |= 1u32 << *reg,
                Stmt::Call {
                    ret_reg: Some(rr), ..
                } if *rr < 31 => d |= 1u32 << *rr,
                Stmt::Asm { writes, .. } => d |= *writes & 0x1FFF_FFFF,
                _ => {}
            }
        }
        blk_def[i] = d;
    }
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if e.from_block < n && tb < n {
                preds[tb].push(e.from_block);
            }
        }
    }
    let mut def_before = vec![0u32; n];
    for _ in 0..64 {
        let mut changed = false;
        for b in 0..n {
            let mut m = 0u32;
            for &p in &preds[b] {
                m |= def_before[p] | blk_def[p];
            }
            if m != def_before[b] {
                def_before[b] = m;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Walk each block in statement order, trimming trailing
    // unjustified argument registers from every call.
    for (bi, blk) in blocks.iter_mut().enumerate() {
        let mut defined = def_before[bi];
        for st in blk.stmts.iter_mut() {
            match st {
                Stmt::Assign {
                    dst: LVal::Reg { reg, .. },
                    ..
                } if *reg < 31 => defined |= 1u32 << *reg,
                Stmt::Call { ret_reg, args, .. } => {
                    let mut keep = args.len();
                    while keep > 0 {
                        let last = &args[keep - 1];
                        let keep_it = match last {
                            // An entry argument is kept only when it
                            // is a parameter of this function; a
                            // redefined register would not be
                            // reported as an entry argument at all.
                            Expr::Arg { index, .. } if (*index as usize) < 8 => {
                                param_set[*index as usize]
                            }
                            // A bare register placeholder stands for
                            // whatever the register holds: a value
                            // defined here, or a parameter.
                            Expr::Reg { reg, .. } => {
                                ((defined >> *reg) & 1) == 1
                                    || arg_slot_of(arch, *reg)
                                        .map(|s| param_set[s as usize])
                                        .unwrap_or(false)
                            }
                            _ => true,
                        };
                        if keep_it {
                            break;
                        }
                        keep -= 1;
                    }
                    args.truncate(keep);
                    if let Some(rr) = ret_reg {
                        if *rr < 31 {
                            defined |= 1u32 << *rr;
                        }
                    }
                }
                Stmt::Asm { writes, .. } => defined |= *writes & 0x1FFF_FFFF,
                _ => {}
            }
        }
    }
}

/// Whether a demangled function name denotes a constructor or
/// destructor (`Class::Class(...)`, `Class::~Class(...)`, including
/// template classes). Those never return a value, whatever scratch
/// writes x0 received along the way.
fn is_ctor_or_dtor_name(name: &str) -> bool {
    let Some(open) = name.find('(') else {
        return false;
    };
    let head = &name[..open];
    let Some((cls, meth)) = head.rsplit_once("::") else {
        return false;
    };
    let cls_last = cls.rsplit("::").next().unwrap_or(cls);
    meth.trim_start_matches('~') == cls_last
}

/// Argument-register slot (0-based, ABI order) for an IR register
/// number, or `None` if the register carries no argument in entry
/// position for this architecture.
fn arg_slot_of(arch: Arch, reg: u8) -> Option<u8> {
    match arch {
        Arch::AArch64 => (reg < 8).then_some(reg),
        Arch::Arm => (reg < 4).then_some(reg),
        Arch::X86_64 => match reg {
            7 => Some(0),
            6 => Some(1),
            2 => Some(2),
            1 => Some(3),
            8 => Some(4),
            9 => Some(5),
            _ => None,
        },
        _ => None,
    }
}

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
    let block_exit_kind = |entry: X0Def, b: &LiftedBlock| -> X0Def {
        let mut kind = entry;
        for st in &b.stmts {
            match st {
                Stmt::Assign {
                    dst: LVal::Reg { reg: 0, .. },
                    src,
                    ..
                } => {
                    // `mov x0, x19` restoring `this` for a following
                    // call is argument setup, not a computed return —
                    // unless the block returns with nothing between.
                    let this_restore = matches!(src, Expr::Reg { reg: 19, .. });
                    if !this_restore || matches!(b.term, BlockTerm::Return { .. }) {
                        kind = X0Def::NonCall;
                    }
                }
                Stmt::Call {
                    ret_reg: Some(0), ..
                } => kind = X0Def::Call,
                Stmt::Asm { writes, .. } if (writes & 1) != 0 => kind = X0Def::Call,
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

fn compute_block_use_def(blk: &LiftedBlock) -> (u32, u32) {
    let mut use_mask = 0u32;
    let mut def_mask = 0u32;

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
                    }
                }
                def_mask |= 0x0007_FFFF;
            }
            // The synthetic `Return` value is a real use of x0 for
            // liveness: a return block that does not define x0 has
            // x0 live-in exactly when the value flows in from a
            // predecessor (a block that defines x0 masks it, as for
            // any other use-after-def).
            Stmt::Return { value: Some(v), .. } => {
                note_read_expr(v, def_mask, &mut use_mask);
            }
            Stmt::Return { value: None, .. } => {}
            // An `asm(...)` statement defines the registers in its
            // `writes` mask, so a later read never reuses a stale
            // value and liveness never treats a register as live
            // across it.
            Stmt::Asm { writes, .. } => {
                def_mask |= *writes & 0x1FFF_FFFF;
            }
        }
    }

    match &blk.term {
        BlockTerm::CondBranch { cond, .. } => note_read_expr(cond, def_mask, &mut use_mask),
        BlockTerm::Switch { index, .. } => note_read_expr(index, def_mask, &mut use_mask),
        BlockTerm::Return { value: Some(v), .. } => {
            note_read_expr(v, def_mask, &mut use_mask);
        }
        BlockTerm::TailCall { args, .. } => {
            for a in args {
                note_read_expr(a, def_mask, &mut use_mask);
            }
        }
        BlockTerm::IndirectJump { target, .. } => note_read_expr(target, def_mask, &mut use_mask),
        _ => {}
    }

    (use_mask, def_mask)
}

/// Notes FP reads of `e` (lift-minted FP `Var` ids and bare `Raw`
/// `sN`/`dN` names) into `use_mask`, masking registers already
/// defined earlier in the block (`def`).
fn note_fp_read_expr(e: &Expr, def: u32, use_mask: &mut u32) {
    let mut vars = Vec::new();
    e.collect_vars(&mut vars);
    for id in vars {
        if let Some(r) = fp_var_reg(id) {
            if (def & (1u32 << r)) == 0 {
                *use_mask |= 1u32 << r;
            }
        }
    }
    let mut raws = Vec::new();
    e.collect_fp_raws(&mut raws);
    for (r, _) in raws {
        if (def & (1u32 << r)) == 0 {
            *use_mask |= 1u32 << r;
        }
    }
}

/// Per-block FP use/def masks over the 32 FP registers, plus the
/// defining `ValType` per register (from `Assign` statements) and the
/// width bits of bare `Raw` reads (for argument registers that are
/// never defined in the function).
fn compute_block_fp_use_def(blk: &LiftedBlock) -> (u32, u32, [ValType; 32], [u8; 32]) {
    let mut use_mask = 0u32;
    let mut def_mask = 0u32;
    let mut def_tys: [ValType; 32] = [ValType::Unknown; 32];
    let mut raw_bits: [u8; 32] = [0; 32];

    let note_raw_bits = |e: &Expr, raw_bits: &mut [u8; 32]| {
        let mut raws = Vec::new();
        e.collect_fp_raws(&mut raws);
        for (r, bits) in raws {
            if raw_bits[r as usize] == 0 {
                raw_bits[r as usize] = bits;
            }
        }
    };

    for st in &blk.stmts {
        match st {
            Stmt::Assign { dst, src, ty, .. } => {
                note_fp_read_expr(src, def_mask, &mut use_mask);
                note_raw_bits(src, &mut raw_bits);
                match dst {
                    LVal::Var { id, .. } => {
                        if let Some(r) = fp_var_reg(*id) {
                            def_mask |= 1u32 << r;
                            def_tys[r as usize] = *ty;
                        }
                    }
                    LVal::Field { base, .. } => {
                        note_fp_read_expr(base, def_mask, &mut use_mask);
                    }
                    LVal::Mem { addr, .. } => {
                        note_fp_read_expr(addr, def_mask, &mut use_mask);
                    }
                    _ => {}
                }
            }
            Stmt::Call { args, .. } => {
                for a in args {
                    note_fp_read_expr(a, def_mask, &mut use_mask);
                    note_raw_bits(a, &mut raw_bits);
                }
                // A call clobbers only the caller-saved FP registers
                // (AAPCS64: `v0`–`v7`); `v8`–`v15` are callee-saved
                // and their values survive across the call.
                def_mask |= 0x0000_00FF;
            }
            Stmt::Return { value: Some(v), .. } => {
                note_fp_read_expr(v, def_mask, &mut use_mask);
                note_raw_bits(v, &mut raw_bits);
            }
            _ => {}
        }
    }

    match &blk.term {
        BlockTerm::CondBranch { cond, .. } => {
            note_fp_read_expr(cond, def_mask, &mut use_mask);
            note_raw_bits(cond, &mut raw_bits);
        }
        BlockTerm::Switch { index, .. } => {
            note_fp_read_expr(index, def_mask, &mut use_mask);
            note_raw_bits(index, &mut raw_bits);
        }
        BlockTerm::Return { value: Some(v), .. } => {
            note_fp_read_expr(v, def_mask, &mut use_mask);
            note_raw_bits(v, &mut raw_bits);
        }
        BlockTerm::TailCall { args, .. } => {
            for a in args {
                note_fp_read_expr(a, def_mask, &mut use_mask);
                note_raw_bits(a, &mut raw_bits);
            }
        }
        BlockTerm::IndirectJump { target, .. } => {
            note_fp_read_expr(target, def_mask, &mut use_mask);
            note_raw_bits(target, &mut raw_bits);
        }
        _ => {}
    }

    (use_mask, def_mask, def_tys, raw_bits)
}

/// Whether an `asm(...)` statement's text mentions an FP register
/// name (`s0`/`d12`/…): such an `asm` may write an FP register, so
/// `prop` must not carry an FP SSA slot across it.
fn asm_mentions_fp(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| parse_fp_reg_name(tok).is_some())
}

#[allow(clippy::too_many_arguments)]
fn process_block_ssa(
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

fn is_simple_ptr_offset(expr: &Expr) -> bool {
    match expr {
        Expr::Binary(BinOp::Add | BinOp::Sub, a, b) => {
            matches!(a.as_ref(), Expr::Arg { .. }) && matches!(b.as_ref(), Expr::Imm(_))
        }
        _ => false,
    }
}

/// Deepest expression depth among all expressions a statement reads or
/// writes (sources, call args, field/mem bases).
fn stmt_max_expr_depth(st: &Stmt) -> usize {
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
fn term_max_expr_depth(term: &BlockTerm) -> usize {
    match term {
        BlockTerm::CondBranch { cond, .. } => cond.depth(),
        BlockTerm::Switch { index, .. } => index.depth(),
        BlockTerm::Return { value: Some(v), .. } => v.depth(),
        BlockTerm::TailCall { args, .. } => args.iter().map(|a| a.depth()).max().unwrap_or(0),
        BlockTerm::IndirectJump { target, .. } => target.depth(),
        _ => 0,
    }
}

fn simplify_and_recover_idioms(expr: Expr, defs: &HashMap<u32, (usize, Expr, ValType)>) -> Expr {
    let rewritten = match expr {
        Expr::Field {
            base,
            off,
            width,
            signed,
        } => Expr::Field {
            base: Box::new(simplify_and_recover_idioms(*base, defs)),
            off,
            width,
            signed,
        },
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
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
    // A `mov`/`movk` chain such as `Or(And(v, 0xFFFF0000), 0x6667)`
    // folds to its constant once `v` resolves through `defs`, even though
    // `fold_constants` alone cannot fold it (one side is a `Var`).
    if let Some(v) = eval_const_expr(&folded, defs, 0) {
        return Expr::Imm(v);
    }
    // The same, for FP constants: `fmov s1, #2.0; fadd s2, s1,
    // s1` folds to `4.0` once `s1` resolves through `defs`.
    if let Some(fv) = eval_fp_const_expr(&folded, defs, 0) {
        return Expr::FImm(fv);
    }
    if let Some(div_or_mod) = try_recover_div_mod(&folded, defs) {
        return fold_constants(div_or_mod);
    }
    folded
}

fn fold_constants(expr: Expr) -> Expr {
    match expr {
        Expr::Field {
            base,
            off,
            width,
            signed,
        } => Expr::Field {
            base: Box::new(fold_constants(*base)),
            off,
            width,
            signed,
        },
        Expr::Load {
            addr,
            width,
            signed,
        } => Expr::Load {
            addr: Box::new(fold_constants(*addr)),
            width,
            signed,
        },
        Expr::Unary(op, inner) => {
            let e = fold_constants(*inner);
            match (op, &e) {
                (UnaryOp::Neg, Expr::Imm(c)) => Expr::SImm(-(*c as i64)),
                (UnaryOp::Neg, Expr::FImm(v)) => Expr::FImm(-*v),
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

            // FP constant folding (`fadd`/`fsub`/`fmul`/`fdiv`
            // on `FImm` constants). Integer constants are folded just
            // below; the two never mix (an `Imm` operand means the
            // operation is an integer one, even under a float-typed
            // `Assign`).
            if let (Expr::FImm(l), Expr::FImm(r)) = (&lhs, &rhs) {
                let res = match op {
                    BinOp::Add => Some(l + r),
                    BinOp::Sub => Some(l - r),
                    BinOp::Mul => Some(l * r),
                    BinOp::SDiv if *r != 0.0 => Some(l / r),
                    _ => None,
                };
                if let Some(v) = res.filter(|v| v.is_finite()) {
                    return Expr::FImm(v);
                }
            }

            if let (Some(lc), Some(rc)) = (as_const_u64(&lhs), as_const_u64(&rhs)) {
                let res = match op {
                    BinOp::Add => Some(lc.wrapping_add(rc)),
                    BinOp::Sub => Some(lc.wrapping_sub(rc)),
                    BinOp::Mul => Some(lc.wrapping_mul(rc)),
                    BinOp::MulHiU => Some((((lc as u128) * (rc as u128)) >> 64) as u64),
                    BinOp::MulHiS => {
                        Some((((lc as i64 as i128) * (rc as i64 as i128)) >> 64) as u64)
                    }
                    BinOp::And => Some(lc & rc),
                    BinOp::Or => Some(lc | rc),
                    BinOp::Xor => Some(lc ^ rc),
                    BinOp::Shl => Some(lc.wrapping_shl((rc & 63) as u32)),
                    BinOp::UShr32 => Some(((lc as u32).wrapping_shr((rc & 31) as u32)) as u64),
                    BinOp::UShr64 => Some(lc.wrapping_shr((rc & 63) as u32)),
                    BinOp::AShr32 => {
                        Some((((lc as i32).wrapping_shr((rc & 31) as u32)) as i64) as u64)
                    }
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
                match as_bin(&rhs) {
                    Some((BinOp::Shl, x2, Expr::Imm(k))) if *k < 8 && expr_same_var(&lhs, x2) => {
                        return Expr::Binary(
                            BinOp::Mul,
                            Box::new(lhs),
                            Box::new(Expr::Imm(1 + (1u64 << *k))),
                        );
                    }
                    _ => {}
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

/// FP analogue of `eval_const_expr` : evaluates an expression
/// to an `f64` constant by resolving FP-typed `Var`s through `defs`.
/// Only `FImm` leaves count — an integer `Imm` operand never folds
/// into a float (that would be a bit-pattern reinterpretation, not a
/// value), and anything involving memory, calls, args, or non-FP
/// definitions returns `None`. Depth-capped like its integer twin.
fn eval_fp_const_expr(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
    depth: usize,
) -> Option<f64> {
    if depth >= 8 {
        return None;
    }
    match expr {
        Expr::FImm(v) => Some(*v),
        Expr::Var { id, .. } => {
            let (_, rhs, ty) = defs.get(id)?;
            if !matches!(ty, ValType::F32 | ValType::F64 | ValType::F128) {
                return None;
            }
            eval_fp_const_expr(rhs, defs, depth + 1)
        }
        Expr::Unary(op, inner) => {
            let v = eval_fp_const_expr(inner, defs, depth + 1)?;
            match op {
                UnaryOp::Neg => Some(-v),
                _ => None,
            }
        }
        Expr::Binary(op, a, b) => {
            let l = eval_fp_const_expr(a, defs, depth + 1)?;
            let r = eval_fp_const_expr(b, defs, depth + 1)?;
            let v = match op {
                BinOp::Add => l + r,
                BinOp::Sub => l - r,
                BinOp::Mul => l * r,
                BinOp::SDiv if r != 0.0 => l / r,
                _ => return None,
            };
            if v.is_finite() {
                Some(v)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Evaluates an expression to a constant by resolving `Var`s through `defs`
/// and folding pure integer operations. This evaluates `mov`/`movz`/`movk`
/// chains that `fold_constants` cannot fold because one side is a `Var`:
/// e.g. `Or(And(Imm(0x66660000), 0xFFFF0000), 0x6667)` evaluates to
/// `0x66666667` once the `Var` resolves to its `mov` definition.
/// Returns `None` for anything involving memory, calls, args, or values
/// that are not compile-time constants. Depth-capped, so it always
/// terminates on SSA def chains.
fn eval_const_expr(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
    depth: usize,
) -> Option<u64> {
    if depth >= 8 {
        return None;
    }
    match expr {
        Expr::Imm(v) => Some(*v),
        Expr::SImm(v) => Some(*v as u64),
        Expr::Var { id, .. } => {
            let (_, rhs, _) = defs.get(id)?;
            eval_const_expr(rhs, defs, depth + 1)
        }
        Expr::Unary(op, inner) => {
            let v = eval_const_expr(inner, defs, depth + 1)?;
            match op {
                UnaryOp::Neg => Some(0u64.wrapping_sub(v)),
                UnaryOp::BitNot => Some(!v),
                UnaryOp::Zxt8 => Some(v & 0xFF),
                UnaryOp::Zxt16 => Some(v & 0xFFFF),
                UnaryOp::Zxt32 => Some(v & 0xFFFF_FFFF),
                UnaryOp::Sxt32 => Some(((v as u32 as i32) as i64) as u64),
                UnaryOp::Clz => Some(v.leading_zeros() as u64),
                UnaryOp::Clz32 => Some((v as u32).leading_zeros() as u64),
                _ => None,
            }
        }
        Expr::Binary(op, a, b) => {
            let l = eval_const_expr(a, defs, depth + 1)?;
            let r = eval_const_expr(b, defs, depth + 1)?;
            match op {
                BinOp::Add => Some(l.wrapping_add(r)),
                BinOp::Sub => Some(l.wrapping_sub(r)),
                BinOp::Mul => Some(l.wrapping_mul(r)),
                BinOp::MulHiU => Some((((l as u128) * (r as u128)) >> 64) as u64),
                BinOp::MulHiS => Some((((l as i64 as i128) * (r as i64 as i128)) >> 64) as u64),
                BinOp::And => Some(l & r),
                BinOp::Or => Some(l | r),
                BinOp::Xor => Some(l ^ r),
                BinOp::Shl => Some(l.wrapping_shl((r & 63) as u32)),
                BinOp::UShr32 => Some(((l as u32).wrapping_shr((r & 31) as u32)) as u64),
                BinOp::UShr64 => Some(l.wrapping_shr((r & 63) as u32)),
                BinOp::AShr32 => Some((((l as i32).wrapping_shr((r & 31) as u32)) as i64) as u64),
                BinOp::AShr64 => Some(((l as i64).wrapping_shr((r & 63) as u32)) as u64),
                _ => None,
            }
        }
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

fn unwrap_width_cast(mut e: &Expr) -> &Expr {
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

/// Verifies `ceil(2^s / N) == M` where `N = round(2^s / M)`. Returns `Some(N)`
/// if exact, with `N` signed: a magic whose low 32 bits are negative as
/// `i32` (e.g. `0x99999999` for division by `-5`) yields a negative `N`.
/// The unsigned interpretation is tried first, so existing positive pairs
/// such as `(0xCCCCCCCD, 35) -> 10` keep working unchanged.
fn verify_magic_divisor(m: u64, shift: u64, signed: bool) -> Option<i64> {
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
    if n >= 2 && n <= i64::MAX as u128 {
        let check_m = pow2s.div_ceil(n);
        if check_m == m128 {
            return Some(n as i64);
        }
    }
    // Negative magic. `m` as a signed 32-bit value is negative, so
    // the divisor is negative: `N = -round(2^s / |M|)`, verified against
    // `-ceil(2^s / |N|) == M`.
    if signed {
        let m_signed = (m as u32) as i32 as i128;
        if m_signed < 0 {
            let mag = (-m_signed) as u128;
            let n_mag = (pow2s + (mag / 2)) / mag;
            if (2..=(1u128 << 63)).contains(&n_mag) {
                let check = -((pow2s.div_ceil(n_mag)) as i128);
                if check == m_signed {
                    return Some((-(n_mag as i128)) as i64);
                }
            }
        }
    }
    None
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
    // The magic constant is usually built by a `mov`/`movk` chain,
    // so it is not an `Imm` literal — evaluate it through `defs` instead
    // of only accepting a literal operand.
    if let Some(m_val) = eval_const_expr(b, defs, 0) {
        return Some((a.clone(), m_val));
    }
    eval_const_expr(a, defs, 0).map(|n| (b.clone(), n))
}

/// Checks if `expr` represents `(MulWideS/U(x, M) >> shift)` or the sign-adjusted pair.
fn match_magic_div_expr(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, i64, bool)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (op, a, b) = as_bin(e)?;
    match op {
        // Signed pattern: (smull(x, M) >> s) + (smull(x, M) >> 63)
        BinOp::Add => {
            let ra = resolve_through_defs(unwrap_width_cast(a), defs, 0);
            let rb = resolve_through_defs(unwrap_width_cast(b), defs, 0);
            let try_pair = |sh_part: &Expr, sign_part: &Expr| -> Option<(Expr, i64, bool)> {
                let (BinOp::AShr64 | BinOp::UShr64 | BinOp::AShr32 | BinOp::UShr32, mul_a, s_expr) =
                    as_bin(unwrap_width_cast(sh_part))?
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
        // Signed division can emit the sign correction as a
        // SUBTRACTION instead of the `Add` pair above:
        //   q = (smull(x, M) >> s) - (x >> 31)
        // (e.g. `x / 10`: `smull; asr #35; asr w1, w0, #31; sub w0, w0, w1`).
        // Verified numerically: for `x = -10`, the `Add` form gives -3
        // (wrong) and this `Sub` form gives -1 (correct).
        BinOp::Sub => {
            let ra = resolve_through_defs(unwrap_width_cast(a), defs, 0);
            let rb = resolve_through_defs(unwrap_width_cast(b), defs, 0);
            let (BinOp::AShr64 | BinOp::UShr64 | BinOp::AShr32 | BinOp::UShr32, mul_a, s_expr) =
                as_bin(ra)?
            else {
                return None;
            };
            let Expr::Imm(s) = *s_expr else {
                return None;
            };
            let (BinOp::UShr64 | BinOp::AShr64 | BinOp::UShr32 | BinOp::AShr32, x2, p_expr) =
                as_bin(rb)?
            else {
                return None;
            };
            if !matches!(*p_expr, Expr::Imm(31) | Expr::Imm(63)) {
                return None;
            }
            let mul_def = resolve_through_defs(mul_a, defs, 0);
            let (x_expr, m_val) = extract_mul_wide_x_and_m(mul_def, defs, true)?;
            if !expr_equiv(&x_expr, x2, defs, 0) {
                return None;
            }
            let n = verify_magic_divisor(m_val, s, true)?;
            Some((x_expr, n, true))
        }
        _ => None,
    }
}

/// Verifies the LLVM add-shift signed-division shape by brute force
/// over probe values (the divisor is only *approximately* determined
/// by the magic, so a closed-form check like `verify_magic_divisor`
/// cannot confirm it): the formula
///   q = ((x + (prod >> 32)) >> k) + (x >> 31)   [32-bit, wrapping]
/// with `prod = (i32 magic) * x` must equal truncating `x / n` for
/// every probe, including negatives, `i32::MIN`, and large values.
fn verify_add_shift_div(m: i32, k: u64, n: i64) -> bool {
    if n < 2 || n > i32::MAX as i64 || k == 0 || k > 8 {
        return false;
    }
    const PROBES: [i32; 25] = [
        0,
        1,
        -1,
        2,
        -2,
        3,
        -3,
        6,
        -6,
        7,
        -7,
        8,
        -8,
        13,
        -13,
        100,
        -100,
        1000,
        -1000,
        12345,
        -12345,
        1 << 30,
        -(1 << 30),
        i32::MAX,
        i32::MIN,
    ];
    for &x in &PROBES {
        let prod = (m as i128).wrapping_mul(x as i128);
        let high = (prod >> 32) as i32;
        let inner = x.wrapping_add(high);
        let shifted = inner >> (k as u32);
        let sign = ((x as u32) >> 31) as i32;
        let q = shifted.wrapping_add(sign);
        if q != x / (n as i32) {
            return false;
        }
    }
    true
}

/// Matches the signed-division shape:
///   `smull x8, w0, w9; lsr x8, x8, #32; add w8, w0, w8; asr w8, w8, #k;
///    add w8, w8, w0, lsr #31`
/// i.e. `q = ((x + (prod >> 32)) >> k) + (x >> 31)`, where `prod` is
/// `MulWideS(x, M)` with `M` a *signed* 32-bit magic (for `/7`,
/// `M = 0x92492493`, `k = 2`: `(1 + M/2^32)/4 = 1/7`). The divisor is
/// derived from `n ~= 2^(32+k) / (2^32 + M)` and then confirmed by
/// `verify_add_shift_div` over probe values, so a wrong `n` can never
/// be returned.
fn match_llvm_add_shift_div(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, i64, bool)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (BinOp::Add, a, b) = as_bin(e)? else {
        return None;
    };
    for (shift_side, sign_side) in [(a, b), (b, a)] {
        let shift_side = resolve_through_defs(unwrap_width_cast(shift_side), defs, 0);
        let Some((op, inner, k_expr)) = as_bin(shift_side) else {
            continue;
        };
        if !matches!(op, BinOp::AShr32 | BinOp::AShr64) {
            continue;
        }
        let Expr::Imm(k) = *k_expr else {
            continue;
        };
        if k == 0 || k > 8 {
            continue;
        }
        let inner = resolve_through_defs(unwrap_width_cast(inner), defs, 0);
        let (BinOp::Add, x_side, prod_side) = as_bin(inner)? else {
            continue;
        };
        // One side of the inner add is `UShr(prod, 32)`; the other is `x`.
        let mut found: Option<(Expr, u64)> = None;
        for (p, x) in [(prod_side, x_side), (x_side, prod_side)] {
            let p_res = resolve_through_defs(unwrap_width_cast(p), defs, 0);
            let Some((pop, p_inner, p_amt)) = as_bin(p_res) else {
                continue;
            };
            if !matches!(pop, BinOp::UShr32 | BinOp::UShr64) {
                continue;
            }
            if !matches!(*p_amt, Expr::Imm(32)) {
                continue;
            }
            let mul_def = resolve_through_defs(p_inner, defs, 0);
            if let Some((x2, m_val)) = extract_mul_wide_x_and_m(mul_def, defs, true) {
                if expr_equiv(&x2, x, defs, 0) {
                    found = Some((x.clone(), m_val));
                    break;
                }
            }
        }
        let Some((x_expr, m_val)) = found else {
            continue;
        };
        let sign = resolve_through_defs(unwrap_width_cast(sign_side), defs, 0);
        let Some((sop, s_inner, s_amt)) = as_bin(sign) else {
            continue;
        };
        if !matches!(sop, BinOp::UShr32 | BinOp::UShr64) {
            continue;
        }
        if !matches!(*s_amt, Expr::Imm(31) | Expr::Imm(63)) {
            continue;
        }
        if !expr_equiv(&x_expr, s_inner, defs, 0) {
            continue;
        }
        let m_signed = (m_val as u32) as i32 as i128;
        let denom = (1i128 << 32) + m_signed;
        if denom <= 0 {
            continue;
        }
        let n128 = ((1i128 << (32 + k)) + denom / 2) / denom;
        if n128 < 2 || n128 > i32::MAX as i128 {
            continue;
        }
        let n = n128 as i64;
        if verify_add_shift_div(m_signed as i32, k, n) {
            return Some((x_expr, n, true));
        }
    }
    None
}

fn match_mul_const(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, u64)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (op, a, b) = as_bin(e)?;
    match op {
        BinOp::Mul => eval_const_expr(b, defs, 0)
            .map(|n| (a.clone(), n))
            .or_else(|| eval_const_expr(a, defs, 0).map(|n| (b.clone(), n))),
        BinOp::Add => {
            match as_bin(b) {
                Some((BinOp::Shl, inner, Expr::Imm(k)))
                    if expr_equiv(a, inner, defs, 0) && *k < 8 =>
                {
                    return Some((a.clone(), 1 + (1u64 << *k)));
                }
                _ => {}
            }
            if expr_equiv(a, b, defs, 0) {
                return Some((a.clone(), 2));
            }
            None
        }
        BinOp::Sub => {
            match as_bin(a) {
                Some((BinOp::Shl, inner, Expr::Imm(k)))
                    if expr_equiv(b, inner, defs, 0) && (1..8).contains(k) =>
                {
                    return Some((b.clone(), (1u64 << *k) - 1));
                }
                _ => {}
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

/// Matches the signed power-of-two division idiom
/// `(x + ((x >> 31) >> (32 - k))) >> k` (32-bit) or its 64-bit form
/// `(x + ((x >> 63) >> (64 - k))) >> k`, returning `(x, 2^k)`.
/// The inner arithmetic shift yields `0` for `x >= 0` and `-1` for `x < 0`,
/// so the logical shift adds `2^k - 1` exactly when `x` is negative —
/// rounding the final arithmetic shift toward zero (C semantics).
fn match_pow2_signed_div(
    expr: &Expr,
    defs: &HashMap<u32, (usize, Expr, ValType)>,
) -> Option<(Expr, u64)> {
    let e = resolve_through_defs(unwrap_width_cast(expr), defs, 0);
    let (op, a, b) = as_bin(e)?;
    let bits = match op {
        BinOp::AShr32 => 32u64,
        BinOp::AShr64 => 64u64,
        _ => return None,
    };
    let Expr::Imm(k) = *b else {
        return None;
    };
    if k == 0 || k >= bits {
        return None;
    }
    let add = resolve_through_defs(unwrap_width_cast(a), defs, 0);
    let (BinOp::Add, a1, a2) = as_bin(add)? else {
        return None;
    };
    let ushr_op = if bits == 32 {
        BinOp::UShr32
    } else {
        BinOp::UShr64
    };
    let ashr_op = if bits == 32 {
        BinOp::AShr32
    } else {
        BinOp::AShr64
    };
    for (x_side, round_side) in [(a1, a2), (a2, a1)] {
        let round = resolve_through_defs(unwrap_width_cast(round_side), defs, 0);
        let (rop, r_inner, r_amt) = as_bin(round)?;
        if rop != ushr_op {
            continue;
        }
        let Expr::Imm(rk) = *r_amt else {
            continue;
        };
        if rk != bits - k {
            continue;
        }
        let inner = resolve_through_defs(unwrap_width_cast(r_inner), defs, 0);
        let (iop, x2, s_amt) = as_bin(inner)?;
        if iop != ashr_op {
            continue;
        }
        let Expr::Imm(sa) = *s_amt else {
            continue;
        };
        if sa != bits - 1 {
            continue;
        }
        if !expr_equiv(x_side, x2, defs, 0) {
            continue;
        }
        return Some((x_side.clone(), 1u64 << k));
    }
    None
}

/// Extracts a signed divisor constant from an already-recovered division
/// expression (`SDiv`/`UDiv` with an `Imm`/`SImm` divisor).
fn div_const(e: &Expr) -> Option<i64> {
    match e {
        Expr::Imm(v) if *v <= i64::MAX as u64 => Some(*v as i64),
        Expr::SImm(v) => Some(*v),
        _ => None,
    }
}

fn try_recover_div_mod(expr: &Expr, defs: &HashMap<u32, (usize, Expr, ValType)>) -> Option<Expr> {
    if let Some((x_expr, n, signed)) = match_magic_div_expr(expr, defs) {
        let op = if signed { BinOp::SDiv } else { BinOp::UDiv };
        let divisor = if n >= 0 {
            Expr::Imm(n as u64)
        } else {
            Expr::SImm(n)
        };
        return Some(Expr::Binary(op, Box::new(x_expr), Box::new(divisor)));
    }

    if let Some((x_expr, n, signed)) = match_llvm_add_shift_div(expr, defs) {
        let op = if signed { BinOp::SDiv } else { BinOp::UDiv };
        let divisor = if n >= 0 {
            Expr::Imm(n as u64)
        } else {
            Expr::SImm(n)
        };
        return Some(Expr::Binary(op, Box::new(x_expr), Box::new(divisor)));
    }

    if let Some((x_expr, pow2)) = match_pow2_signed_div(expr, defs) {
        return Some(Expr::Binary(
            BinOp::SDiv,
            Box::new(x_expr),
            Box::new(Expr::Imm(pow2)),
        ));
    }

    if let Some((BinOp::Sub, lhs_x, rhs_mul)) = as_bin(expr) {
        if let Some((q_expr, mult_n)) = match_mul_const(rhs_mul, defs) {
            let q_resolved = resolve_through_defs(&q_expr, defs, 0);
            if let Some((div_x, div_n, signed)) = match_magic_div_expr(q_resolved, defs) {
                if div_n >= 0 && div_n as u64 == mult_n && expr_equiv(lhs_x, &div_x, defs, 0) {
                    let mod_op = if signed { BinOp::SMod } else { BinOp::UMod };
                    return Some(Expr::Binary(
                        mod_op,
                        Box::new(lhs_x.clone()),
                        Box::new(Expr::Imm(div_n as u64)),
                    ));
                }
            } else if let Some((op @ (BinOp::SDiv | BinOp::UDiv), div_x, div_n_expr)) =
                as_bin(q_resolved)
            {
                if let Some(div_n) = div_const(div_n_expr) {
                    if div_n >= 0 && div_n as u64 == mult_n && expr_equiv(lhs_x, div_x, defs, 0) {
                        let mod_op = if op == BinOp::SDiv {
                            BinOp::SMod
                        } else {
                            BinOp::UMod
                        };
                        return Some(Expr::Binary(
                            mod_op,
                            Box::new(lhs_x.clone()),
                            Box::new(Expr::Imm(div_n as u64)),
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
        // Stack slots are function-wide named locals (`stack_0x<off>`):
        // never renumber them, or a spill in one block and its reload
        // in another would name different locals.
        if is_stack_var_id(old) {
            let final_ty =
                ty.unwrap_or_else(|| old_types.get(&old).copied().unwrap_or(ValType::I64));
            new_types.entry(old).or_insert(final_ty);
            return old;
        }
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
    entry_live: u32,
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

    // Bare `Raw("sN"/"dN")` FP reads (an argument register never
    // defined in the function, e.g. after an `asm` cleared the FP
    // slot) still mark the FP argument usage for that slot.
    let note_fp_raw_usage = |e: &Expr, u: &mut [ArgUsage; 8]| {
        let mut raws = Vec::new();
        e.collect_fp_raws(&mut raws);
        for (r, bits) in raws {
            if (r as usize) < 8 {
                if bits == 32 {
                    u[r as usize].read_f32 = true;
                } else {
                    u[r as usize].read_f64 = true;
                }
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
                    note_fp_raw_usage(src, &mut usage);
                }
                Stmt::Call { args, .. } => {
                    for a in args {
                        a.collect_arg_usage(&mut usage);
                        note_fp_raw_usage(a, &mut usage);
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    v.collect_arg_usage(&mut usage);
                    note_fp_raw_usage(v, &mut usage);
                }
                _ => {}
            }
        }
        match &blk.term {
            BlockTerm::CondBranch { cond, .. } => {
                cond.collect_arg_usage(&mut usage);
                note_fp_raw_usage(cond, &mut usage);
            }
            BlockTerm::Switch { index, .. } => {
                index.collect_arg_usage(&mut usage);
                note_fp_raw_usage(index, &mut usage);
            }
            BlockTerm::Return { value: Some(v), .. } => {
                v.collect_arg_usage(&mut usage);
                note_fp_raw_usage(v, &mut usage);
            }
            BlockTerm::TailCall { args, .. } => {
                for a in args {
                    a.collect_arg_usage(&mut usage);
                    note_fp_raw_usage(a, &mut usage);
                }
            }
            BlockTerm::IndirectJump { target, .. } => {
                target.collect_arg_usage(&mut usage);
                note_fp_raw_usage(target, &mut usage);
            }
            _ => {}
        }
    }

    let _ = var_types;
    for (r, u) in usage.iter_mut().enumerate() {
        if ((entry_live >> r) & 1) != 0 && !u.used_as_ptr && !u.read_32 && !u.read_64 {
            u.read_64 = true;
        }
    }
    let mut highest_used = 0usize;
    let mut kinds = [ParamKind::Int64; 8];
    for (i, u) in usage.iter().enumerate() {
        let used = u.used_as_ptr || u.read_64 || u.read_32 || u.read_f32 || u.read_f64;
        if used {
            highest_used = i + 1;
        }
        // FP argument registers (`sN`/`dN`) type the parameter
        // `float`/`double`. A slot read both as an integer and as a
        // float is ambiguous (one slot per register number, while
        // the ABI keeps separate GPR/FP arg sequences); the FP
        // reading wins, since an integer reading of the same number
        // usually comes from the `wN` half of an FP value.
        kinds[i] = if u.used_as_ptr {
            ParamKind::Ptr
        } else if u.read_f32 && !u.read_f64 {
            ParamKind::F32
        } else if u.read_f64 {
            ParamKind::F64
        } else if u.read_32 && !u.read_64 {
            ParamKind::Int32
        } else {
            ParamKind::Int64
        };
    }
    (highest_used, kinds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::cfg::{build_function_cfg, FunctionCfg};
    use crate::analysis::dataflow::analyze_function_dataflow;
    use crate::analysis::functions::{FunctionEntry, FunctionSource, SYNTHETIC_SYM};
    use crate::binary::elf::{Arch, ElfBinary, RelocTable, SectionInfo};
    use crate::decomp::lift::LiftCtx;

    /// Runs raw AArch64 words at 0x1000 through decode -> CFG -> dataflow
    /// -> lift -> propagate and returns the final lifted blocks.
    fn run_through_prop(words: &[u32]) -> Vec<LiftedBlock> {
        run_through_prop_full(words).0
    }

    /// Like `run_through_prop`, but also returns the `PropResult`
    /// (parameter kinds / return status / variable types).
    fn run_through_prop_full(words: &[u32]) -> (Vec<LiftedBlock>, PropResult) {
        let mut bytes = vec![0u8; 512];
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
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
                size: (words.len() * 4) as u64,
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
            size: (words.len() * 4) as u64,
            sym_idx: SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        let ctx = LiftCtx::new(&bytes, &elf, &funcs, &cfg, &df, |_| None, |_| None);
        let mut lifted: Vec<LiftedBlock> =
            cfg.blocks.iter().map(|b| ctx.lift_block(b, None).0).collect();
        let prop = propagate_function(&cfg, &mut lifted, Arch::AArch64);
        (lifted, prop)
    }

    fn stmt_has_fimm(blocks: &[LiftedBlock], want: f64) -> bool {
        fn expr_has(e: &Expr, want: f64) -> bool {
            match e {
                Expr::FImm(v) => *v == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            })
        })
    }

    fn stmt_has_int_imm(blocks: &[LiftedBlock], want: u64) -> bool {
        fn expr_has(e: &Expr, want: u64) -> bool {
            match e {
                Expr::Imm(v) => *v == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            })
        })
    }

    fn stmt_has_raw(blocks: &[LiftedBlock], want: &str) -> bool {
        fn expr_has(e: &Expr, want: &str) -> bool {
            match e {
                Expr::Raw(s) => s == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            }) || match &b.term {
                BlockTerm::Return { value: Some(v), .. } => expr_has(v, want),
                BlockTerm::CondBranch { cond, .. } => expr_has(cond, want),
                _ => false,
            }
        })
    }

    fn expr_has_div_or_mod_by(e: &Expr, n: i64, want_mod: bool) -> bool {
        match e {
            Expr::Binary(op, a, b) => {
                let hit = match op {
                    BinOp::SDiv | BinOp::UDiv if !want_mod => match b.as_ref() {
                        Expr::Imm(v) => *v as i64 == n,
                        Expr::SImm(v) => *v == n,
                        _ => false,
                    },
                    BinOp::SMod | BinOp::UMod if want_mod => match b.as_ref() {
                        Expr::Imm(v) => *v as i64 == n,
                        Expr::SImm(v) => *v == n,
                        _ => false,
                    },
                    _ => false,
                };
                hit || expr_has_div_or_mod_by(a, n, want_mod)
                    || expr_has_div_or_mod_by(b, n, want_mod)
            }
            Expr::Unary(_, inner)
            | Expr::Field { base: inner, .. }
            | Expr::Load { addr: inner, .. } => expr_has_div_or_mod_by(inner, n, want_mod),
            Expr::Ternary { cond, t, f } => {
                expr_has_div_or_mod_by(cond, n, want_mod)
                    || expr_has_div_or_mod_by(t, n, want_mod)
                    || expr_has_div_or_mod_by(f, n, want_mod)
            }
            Expr::Call { args, .. } => args.iter().any(|a| expr_has_div_or_mod_by(a, n, want_mod)),
            _ => false,
        }
    }

    fn block_has_div_or_mod_by(blocks: &[LiftedBlock], n: i64, want_mod: bool) -> bool {
        let stmt_hit = |st: &Stmt| match st {
            Stmt::Assign { src, .. } => expr_has_div_or_mod_by(src, n, want_mod),
            Stmt::Call { args, .. } => args.iter().any(|a| expr_has_div_or_mod_by(a, n, want_mod)),
            Stmt::Return { value: Some(v), .. } => expr_has_div_or_mod_by(v, n, want_mod),
            _ => false,
        };
        blocks.iter().any(|b| {
            b.stmts.iter().any(&stmt_hit)
                || match &b.term {
                    BlockTerm::Return { value: Some(v), .. } => {
                        expr_has_div_or_mod_by(v, n, want_mod)
                    }
                    BlockTerm::CondBranch { cond, .. } => expr_has_div_or_mod_by(cond, n, want_mod),
                    _ => false,
                }
        })
    }

    fn minimal_cfg() -> FunctionCfg {
        FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1010,
            truncated: false,
            switch_tables: 0,
            switch_defaults: Vec::new(),
            blocks: vec![],
            edges: vec![],
        }
    }

    #[test]
    fn fp_folding_fadd_fmul_fsub_fdiv() {
        // `fmov s1, #2.0; fadd s2, s1, s1` folds to `4.0`,
        // then `fmul`/`fsub`/`fdiv` on the folded constants fold too.
        // The stores keep every value alive (a bare FP result would
        // be dead-store-eliminated before it could be observed).
        let words: [u32; 10] = [
            0x1e20_1001, // fmov s1, #2.0
            0x1e21_2822, // fadd s2, s1, s1        -> 4.0
            0x1e22_0843, // fmul s3, s2, s2        -> 16.0
            0x1e21_3864, // fsub s4, s3, s1        -> 14.0
            0x1e21_1865, // fdiv s5, s3, s1        -> 8.0
            0xbd00_03e2, // str s2, [sp, #0]
            0xbd00_0be3, // str s3, [sp, #8]
            0xbd00_13e4, // str s4, [sp, #16]
            0xbd00_1be5, // str s5, [sp, #24]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        for want in [4.0f64, 16.0, 14.0, 8.0] {
            assert!(
                stmt_has_fimm(&blocks, want),
                "expected folded float {want} after propagation: {blocks:?}"
            );
        }
    }

    #[test]
    fn fp_literal_pool_decodes_float_not_int_bits() {
        // A literal-pool entry holding `2.0f` (`0x40000000`)
        // must decode to the float `2.0`, never `Imm(1073741824)`.
        // `ldr s0, =0x1014; fadd s1, s0, s0; str s1, [sp, #8]; ret`.
        let words: [u32; 6] = [
            0x1c00_00a0, // ldr s0, [pc, #20] -> 0x1014
            0x1e20_2801, // fadd s1, s0, s0
            0xbd00_0be1, // str s1, [sp, #8]
            0xd65f_03c0, // ret
            0x0000_0000, // (padding)
            0x4000_0000, // 2.0f at 0x1014
        ];
        let blocks = run_through_prop(&words);
        assert!(
            stmt_has_fimm(&blocks, 4.0),
            "literal-pool 2.0f must fold fadd to 4.0: {blocks:?}"
        );
        assert!(
            !stmt_has_int_imm(&blocks, 1073741824),
            "literal-pool float bits must never appear as Imm(1073741824): {blocks:?}"
        );
    }

    #[test]
    fn fp_mov_bit_transfer_decodes_float() {
        // `mov w0, #0x3f800000; fmov s0, w0` is the float
        // `1.0f`, so `fadd s1, s0, s0` folds to `2.0`.
        let words: [u32; 5] = [
            0x52a7_f000, // movz w0, #0x3f80, lsl #16  (0x3f800000)
            0x1e27_0000, // fmov s0, w0
            0x1e20_2801, // fadd s1, s0, s0
            0xbd00_0be1, // str s1, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            stmt_has_fimm(&blocks, 2.0),
            "mov+fmov bit transfer must fold fadd to 2.0: {blocks:?}"
        );
        assert!(
            !stmt_has_int_imm(&blocks, 0x3f80_0000),
            "float bit pattern must not leak as an integer: {blocks:?}"
        );
    }

    #[test]
    fn cset_produces_bool_type() {
        // A `cset` result is a condition — typed `bool`, not `int`.
        // The value is stored twice so its assignment survives
        // single-use inlining and can be observed.
        let words: [u32; 5] = [
            0x7100_001f, // cmp w0, #0
            0x1a9f_07e1, // cset w1, eq (csinc w1, wzr, wzr, eq)
            0xb900_0be1, // str w1, [sp, #8]
            0xb900_13e1, // str w1, [sp, #16]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    ty: ValType::Bool,
                    ..
                }
            ))),
            "cset must produce a Bool-typed assignment: {blocks:?}"
        );
    }

    #[test]
    fn fp_arg_param_is_float_and_double() {
        // An `s0` parameter prints as `float`, a `d0` one as `double`.
        let (blocks, prop) = run_through_prop_full(&[
            0x1e21_2800, // fadd s0, s0, s1
            0xbd00_0be0, // str s0, [sp, #8]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(prop.param_kinds[0], ParamKind::F32, "s0 param must be F32");
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, a, _),
                    ..
                } if matches!(a.as_ref(), Expr::FArg { index: 0, bits: 32 })
            ))),
            "s0 argument must read as an FArg, not raw s0: {blocks:?}"
        );
        let (_, prop_d) = run_through_prop_full(&[
            0x1e61_2800, // fadd d0, d0, d1
            0xfd00_0be0, // str d0, [sp, #8]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            prop_d.param_kinds[0],
            ParamKind::F64,
            "d0 param must be F64"
        );
    }

    #[test]
    fn cross_block_fp_value_uses_ssa_slot() {
        // Item 4: an FP value defined in block A (`fmov s1, #2.0`)
        // and used in block B (`fadd s0, s1, s1`) must name the same
        // SSA slot in B — never print as raw `s1` there.
        let words: [u32; 5] = [
            0x1e20_1001, // fmov s1, #2.0
            0x1400_0001, // b 0x1008
            0x1e21_2820, // fadd s0, s1, s1
            0xbd00_0be0, // str s0, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert_eq!(blocks.len(), 2, "two blocks expected: {blocks:?}");
        assert!(
            !stmt_has_raw(&blocks, "s1"),
            "cross-block FP value must not print as raw s1: {blocks:?}"
        );
        let has_var_add = blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                // `fadd s0, s1, s1` reads the cross-block FP Var for
                // both operands — or, after the `x + x -> 2 * x`
                // simplification, `Var * 2`.
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, a, c),
                    ..
                } => {
                    matches!(a.as_ref(), Expr::Var { .. }) && matches!(c.as_ref(), Expr::Var { .. })
                }
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Mul, a, c),
                    ..
                } => matches!(a.as_ref(), Expr::Var { .. }) && matches!(c.as_ref(), Expr::Imm(2)),
                _ => false,
            })
        });
        assert!(
            has_var_add,
            "fadd in block B must read the cross-block FP Var: {blocks:?}"
        );
    }

    fn propagate_hand_built(blocks: &mut [LiftedBlock], edges: Vec<(usize, usize)>) -> PropResult {
        use crate::analysis::cfg::{CfgEdge, CfgEdgeKind};
        let cfg = FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1020,
            truncated: false,
            switch_tables: 0,
            switch_defaults: Vec::new(),
            blocks: vec![],
            edges: edges
                .iter()
                .map(|(f, t)| CfgEdge {
                    from_block: *f,
                    to_block: Some(*t),
                    to_va: 0x1000 + (*t as u64) * 0x10,
                    kind: CfgEdgeKind::Fallthrough,
                    switch_case: None,
                })
                .collect(),
        };
        propagate_function(&cfg, blocks, Arch::AArch64)
    }

    #[test]
    fn returns_value_is_reaching_def_kind_not_ever_written() {
        // x0 is written, then a call clobbers it, but nothing
        // carries a value to `ret` — the function returns void.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 0, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1004,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "ProcessEvent".to_string(),
                    args: vec![Expr::Arg { index: 0, bits: 64 }],
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1008,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert!(
            !prop.returns_value,
            "AddMoney shape (x0 written, then a call) must be void"
        );
        assert!(
            matches!(blocks[0].term, BlockTerm::Return { value: None, .. }),
            "return x0 must be stripped for a void function: {:?}",
            blocks[0].term
        );

        // Same block, but the return value is computed by an
        // assignment (`x0 = a1 + 1; ret`): it IS a return value.
        let mut blocks2 = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![Stmt::Assign {
                va: 0x1000,
                dst: LVal::Reg { reg: 0, bits: 64 },
                src: Expr::Binary(
                    BinOp::Add,
                    Box::new(Expr::Arg { index: 0, bits: 64 }),
                    Box::new(Expr::Imm(1)),
                ),
                ty: ValType::I64,
            }],
            term: BlockTerm::Return {
                va: 0x1004,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop2 = propagate_hand_built(&mut blocks2, vec![]);
        assert!(
            prop2.returns_value,
            "`x0 = a1 + 1; ret` must return a value"
        );

        // Cross-block: the value is computed in block 0 and carried
        // to the `ret` in block 1 — live-in at the return block.
        let mut blocks3 = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 0, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x100c,
                stmts: vec![],
                term: BlockTerm::Return {
                    va: 0x1008,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let prop3 = propagate_hand_built(&mut blocks3, vec![(0, 1)]);
        assert!(
            prop3.returns_value,
            "value carried across blocks to `ret` must return a value"
        );

        // Cross-block shape: block 0 ends with a call that defines
        // x0; block 1 is just the epilogue + `ret`. The call's
        // result must not count as a return value, even though x0
        // is "live" at the `ret` (the synthetic `Return` use makes
        // it look live — that reading is exactly the bug this rule
        // fixes).
        let mut blocks4 = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Call {
                    va: 0x1000,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "ProcessEvent".to_string(),
                    args: vec![Expr::Arg { index: 0, bits: 64 }],
                    is_tail: false,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x100c,
                stmts: vec![],
                term: BlockTerm::Return {
                    va: 0x1008,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let prop4 = propagate_hand_built(&mut blocks4, vec![(0, 1)]);
        assert!(
            !prop4.returns_value,
            "call result carried across blocks to `ret` must be void"
        );
    }

    #[test]
    fn passthrough_entry_arg_is_not_a_return_value() {
        // x0 is read (copied to x1) but never defined anywhere: the
        // value reaching `ret` is the untouched entry argument, so
        // the function returns void and `return x0` is stripped.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![Stmt::Assign {
                va: 0x1000,
                dst: LVal::Reg { reg: 1, bits: 64 },
                src: Expr::Arg { index: 0, bits: 64 },
                ty: ValType::I64,
            }],
            term: BlockTerm::Return {
                va: 0x1004,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert!(
            !prop.returns_value,
            "untouched entry x0 reaching `ret` must be void"
        );
        assert!(
            matches!(blocks[0].term, BlockTerm::Return { value: None, .. }),
            "return x0 must be stripped for a void function: {:?}",
            blocks[0].term
        );
    }

    #[test]
    fn call_args_trim_to_defined_or_parameter_registers() {
        // Only x0 and x1 are read outside calls, so a call that was
        // lifted with six argument registers keeps just two, and the
        // function has two parameters.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1020,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 1, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Reg { reg: 2, bits: 64 },
                    src: Expr::Arg { index: 1, bits: 32 },
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1008,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "Callee".to_string(),
                    args: (0..6).map(|i| Expr::Arg { index: i, bits: 64 }).collect(),
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1010,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert_eq!(prop.param_count, 2, "only x0/x1 are parameters");
        let call = blocks[0]
            .stmts
            .iter()
            .find_map(|st| match st {
                Stmt::Call { args, .. } => Some(args),
                _ => None,
            })
            .expect("call must survive propagation");
        assert_eq!(
            call.len(),
            2,
            "call must keep only the justified arguments: {call:?}"
        );
        assert!(
            matches!(call[0], Expr::Arg { index: 0, .. })
                && matches!(call[1], Expr::Arg { index: 1, .. }),
            "kept arguments must be x0 and x1: {call:?}"
        );
    }

    #[test]
    fn call_args_keep_defined_registers_and_tail_calls() {
        // A bare register placeholder stands for a value defined
        // earlier in the function, so it stays an argument; an
        // unjustified trailing argument after it is still dropped.
        // A tail call forwards everything untouched.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 1, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Reg { reg: 2, bits: 64 },
                    src: Expr::Imm(7),
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1008,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "Callee".to_string(),
                    args: vec![
                        Expr::Arg { index: 0, bits: 64 },
                        Expr::Reg { reg: 2, bits: 64 },
                        Expr::Arg { index: 3, bits: 64 },
                    ],
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x100c,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        let call = blocks[0]
            .stmts
            .iter()
            .find_map(|st| match st {
                Stmt::Call { args, .. } => Some(args),
                _ => None,
            })
            .expect("call must survive propagation");
        assert_eq!(
            call.len(),
            2,
            "defined x2 stays, trailing x3 goes: {call:?}"
        );
        assert!(
            matches!(call[0], Expr::Arg { index: 0, .. }),
            "first kept argument must be x0: {call:?}"
        );
        let _ = prop;

        // Wrapper shape: the tail call forwards all three arguments.
        let mut wrap = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1008,
            stmts: vec![],
            term: BlockTerm::TailCall {
                va: 0x1000,
                target: "Callee".to_string(),
                target_va: None,
                args: (0..3).map(|i| Expr::Arg { index: i, bits: 64 }).collect(),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop_w = propagate_hand_built(&mut wrap, vec![]);
        assert_eq!(prop_w.param_count, 3, "wrapper forwards 3 params");
        match &wrap[0].term {
            BlockTerm::TailCall { args, .. } => {
                assert_eq!(args.len(), 3, "tail call keeps all arguments: {args:?}")
            }
            t => panic!("expected a tail call term, got {t:?}"),
        }
    }

    #[test]
    fn asm_writes_invalidate_stale_register() {
        // An `asm(...)` that writes x9 must invalidate the SSA slot
        // for x9 — a later read must not reuse the value from before
        // the `asm`, and x9 must not be live-in to the block on the
        // strength of that read.
        let mut blocks = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 9, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x1010,
                stmts: vec![
                    Stmt::Asm {
                        va: 0x1008,
                        text: "cinc x9, x9, lt".to_string(),
                        writes: 1 << 9,
                    },
                    Stmt::Assign {
                        va: 0x100c,
                        dst: LVal::Reg { reg: 0, bits: 64 },
                        src: Expr::Reg { reg: 9, bits: 64 },
                        ty: ValType::I64,
                    },
                ],
                term: BlockTerm::Return {
                    va: 0x1010,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let _ = propagate_hand_built(&mut blocks, vec![(0, 1)]);
        // The `x0 = x9` assignment is inlined into the `ret` term,
        // so the read of x9 is observed there: it must be the raw
        // `x9` (the value after the `asm` overwrote it), not the
        // pre-`asm` SSA Var for the argument value.
        assert!(
            matches!(
                blocks[1].term,
                BlockTerm::Return {
                    value: Some(Expr::Reg { reg: 9, .. }),
                    ..
                }
            ),
            "read after asm must be the raw x9, not the pre-asm SSA Var: {:?}",
            blocks[1].term
        );
    }

    #[test]
    fn recovers_gcc_sub_div10() {
        // `x / 10` lowers to `Sub(AShr(prod, 35),
        // AShr(x, 31))` instead of the `Add` pair.
        //   mov w8, #0xCCCD; movk w8, #0xCCCC, lsl #16  (M = 0xCCCCCCCD)
        //   smull x8, w0, w8; asr x9, x8, #35
        //   asr w1, w0, #31; sub w0, w9, w1; ret
        let words: [u32; 7] = [
            0x5299_99a8,
            0x72b9_9988,
            0x9b28_7c08,
            0x9363_fd09,
            0x131f_7c01,
            0x4b01_0120,
            0xd65f_03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&words), 10, false),
            "expected GCC x / 10"
        );
    }

    #[test]
    fn recovers_llvm_add_shift_div7() {
        // `x / 7` lowers to
        //   `smull; lsr x8, x8, #32; add w8, w0, w8; asr w8, w8, #2;
        //    add w8, w8, w0, lsr #31`  (M = 0x92492493, signed magic).
        // The `mov w0, w8` returns the quotient so the division
        // survives dead-store elimination.
        let words: [u32; 9] = [
            0x5284_9269, // mov w9, #0x2493
            0x72b2_4929, // movk w9, #0x9249, lsl #16
            0x9b29_7c08, // smull x8, w0, w9
            0xd360_fd08, // lsr x8, x8, #32
            0x0b08_0008, // add w8, w0, w8
            0x1302_7d08, // asr w8, w8, #2
            0x0b40_7d08, // add w8, w8, w0, lsr #31
            0x2a08_03e0, // mov w0, w8
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 7, false),
            "expected LLVM x / 7: {blocks:?}"
        );
    }

    #[test]
    fn recovers_msub_mod10() {
        // Item 7: `msub` must lift as `Sub(ra, Mul)` so `% 10`
        // recovers: `x / 10` via the Clang magic into w9, then
        // `msub w0, w9, w10, w0` == `x - (x / 10) * 10`.
        let words: [u32; 8] = [
            0x5299_99a8, // mov w8, #0xCCCD
            0x72b9_9988, // movk w8, #0xCCCC, lsl #16
            0x9b28_7c08, // smull x8, w0, w8
            0x9363_fd09, // asr x9, x8, #35
            0x8b48_fd29, // add x9, x9, x8, lsr #63  (q = x / 10)
            0x5280_014a, // mov w10, #10
            0x1b0a_8120, // msub w0, w9, w10, w0     (x - q * 10)
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 10, true),
            "expected (x % 10) via msub: {blocks:?}"
        );
        assert!(
            !blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Asm { text, .. } if text.starts_with("msub")
            ))),
            "msub must be lifted, not asm: {blocks:?}"
        );
    }

    #[test]
    fn stack_slot_spill_reload_share_name() {
        // `str w1, [sp, #8]` / `ldr w0, [sp, #8]` name the same
        // stable stack local instead of `sp + 8`.
        let words: [u32; 3] = [
            0xb900_0be1, // str w1, [sp, #8]
            0xb940_0be0, // ldr w0, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        let slot_id = crate::decomp::ir::stack_var_id(8).expect("stack_0x8 id");
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    dst: LVal::Var { id, .. },
                    ..
                } if *id == slot_id
            ))),
            "spill must define stack_0x8: {blocks:?}"
        );
        // The reload's value is inlined into the `ret` term, so it
        // is observed there rather than in a statement source.
        let reads_slot = blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => matches!(
                    src,
                    Expr::Var { id, .. } if *id == slot_id
                ),
                _ => false,
            }) || matches!(
                b.term,
                BlockTerm::Return {
                    value: Some(Expr::Var { id, .. }),
                    ..
                } if id == slot_id
            )
        });
        assert!(reads_slot, "reload must read stack_0x8: {blocks:?}");
        assert!(
            !stmt_has_raw(&blocks, "sp"),
            "no bare sp may remain in the spill/reload: {blocks:?}"
        );
    }

    #[test]
    fn verify_magic_divisors_known_pairs() {
        // (checked against Python + real codegen):
        assert_eq!(verify_magic_divisor(0x6666_6667, 33, true), Some(5));
        assert_eq!(verify_magic_divisor(0x5555_5556, 32, true), Some(3));
        assert_eq!(verify_magic_divisor(0x2492_4925, 32, true), Some(7));
        assert_eq!(verify_magic_divisor(0xCCCC_CCCD, 35, true), Some(10));
        assert_eq!(verify_magic_divisor(0x51EB_851F, 37, true), Some(100));
        // LLVM's /10 uses the /5 magic with shift 34.
        assert_eq!(verify_magic_divisor(0x6666_6667, 34, true), Some(10));
        // Unsigned magic still works.
        assert_eq!(verify_magic_divisor(0x6666_6667, 33, false), Some(5));
        // Negative magic (LLVM `x / -5`: `mov w8, #0x99999999`).
        assert_eq!(verify_magic_divisor(0x9999_9999, 33, true), Some(-5));
        // Bogus pairs must not verify.
        assert_eq!(verify_magic_divisor(0x6666_6667, 32, true), None);
        assert_eq!(verify_magic_divisor(0, 33, true), None);
        assert_eq!(verify_magic_divisor(0x6666_6667, 31, true), None);
    }

    #[test]
    fn recovers_addammo_mod5_end_to_end() {
        // Exact bytes of AWeapon::AddAmmo (libUE4.so 0x331AA94), plus
        // `mov w0, w9; ret` so the recovered value is returned:
        //   ldrsw x8, [x0, #820]
        //   mov w9, #0x66660000; movk w9, #0x6667; M = 0x66666667
        //   add w10, w8, #0x1; x = field + 1
        //   smull x9, w10, w9
        //   lsr x11, x9, #63; asr x9, x9, #33
        //   add w9, w9, w11; add w9, w9, w9, lsl #2; q * 5
        //   sub w9, w10, w9; (x + 1) % 5
        let words: [u32; 12] = [
            0xb9833408, 0x52acccc9, 0x728ccce9, 0x1100050a, 0x9b297d49, 0xd37ffd2b, 0x9361fd29,
            0x0b0b0129, 0x0b090929, 0x4b090149, 0x2a0903e0, 0xd65f03c0,
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 5, true),
            "expected (x + 1) % 5 after propagation, got {blocks:?}"
        );
    }

    #[test]
    fn recovers_llvm_div10_div100_and_neg5() {
        // LLVM/rustc -O codegen (from aarch64 rustc):
        //   d10:  smull; asr #34; add (lsr #63)   M = 0x66666667
        let d10: [u32; 6] = [
            0x528ccce8, 0x72acccc8, 0x9b287c08, 0x9362fd09, 0x8b48fd20, 0xd65f03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&d10), 10, false),
            "expected x / 10"
        );
        //   d100: smull; asr #37; add (lsr #63)   M = 0x51EB851F
        let d100: [u32; 6] = [
            0x5290a3e8, 0x72aa3d68, 0x9b287c08, 0x9365fd09, 0x8b48fd20, 0xd65f03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&d100), 100, false),
            "expected x / 100"
        );
        //   dn5:  mov w8, #0x99999999 (negative magic); smull; asr #33;
        //         add (lsr #63)  ->  x / -5
        let dn5: [u32; 5] = [0x3201e7e8, 0x9b287c08, 0x9361fd09, 0x8b48fd20, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&dn5), -5, false),
            "expected x / -5"
        );
    }

    #[test]
    fn recovers_pow2_signed_div_rounding() {
        // (x + ((x >> 31) >> (32 - k))) >> k  ==  x / 2^k (signed, C).
        // 32-bit /8: asr w1, w0, #31; lsr w1, w1, #29; add w0, w0, w1;
        //            asr w0, w0, #3; ret
        let pow2_8: [u32; 5] = [0x131f7c01, 0x531d7c21, 0x0b010000, 0x13037c00, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&pow2_8), 8, false),
            "expected x / 8"
        );
        // 64-bit /16: asr x1, x0, #63; lsr x1, x1, #60; add x0, x0, x1;
        //             asr x0, x0, #4; ret
        let pow2_16: [u32; 5] = [0x937ffc01, 0xd37cfc21, 0x8b010000, 0x9344fc00, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&pow2_16), 16, false),
            "expected x / 16"
        );
    }

    #[test]
    fn asm_is_barrier_for_load_inlining() {
        // A single-use load must not be inlined across an `asm(...)`
        // that may write memory; its definition must survive.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Var {
                        id: 1,
                        ty: ValType::I64,
                    },
                    src: Expr::Load {
                        addr: Box::new(Expr::Binary(
                            BinOp::Add,
                            Box::new(Expr::Arg { index: 0, bits: 64 }),
                            Box::new(Expr::Imm(8)),
                        )),
                        width: 8,
                        signed: false,
                    },
                    ty: ValType::I64,
                },
                Stmt::Asm {
                    va: 0x1004,
                    text: "str x0, [x1]".to_string(),
                    writes: 1 << 0,
                },
                Stmt::Assign {
                    va: 0x1008,
                    dst: LVal::Var {
                        id: 2,
                        ty: ValType::I64,
                    },
                    src: Expr::Binary(
                        BinOp::Add,
                        Box::new(Expr::Var { id: 1, bits: 64 }),
                        Box::new(Expr::Imm(1)),
                    ),
                    ty: ValType::I64,
                },
            ],
            term: BlockTerm::Return {
                va: 0x100c,
                value: Some(Expr::Var { id: 2, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let cfg = minimal_cfg();
        let _ = propagate_function(&cfg, &mut blocks, Arch::AArch64);
        assert!(
            blocks[0].stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Load { .. },
                    ..
                }
            )),
            "load def was inlined across Stmt::Asm: {:?}",
            blocks[0].stmts
        );
    }

    #[test]
    fn deep_expr_does_not_dangle_after_inlining() {
        // v1 is used exactly once, inside an expression whose depth
        // is >= MAX_EXPR_DEPTH, where `map_vars` is a no-op. Inlining v1
        // would kill its definition while the use still names it.
        let mut deep: Expr = Expr::Var { id: 1, bits: 64 };
        for _ in 0..11 {
            deep = Expr::Binary(BinOp::Xor, Box::new(deep), Box::new(Expr::Imm(1)));
        }
        assert!(deep.depth() >= MAX_EXPR_DEPTH);
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1008,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Var {
                        id: 1,
                        ty: ValType::I64,
                    },
                    src: Expr::Binary(
                        BinOp::Add,
                        Box::new(Expr::Arg { index: 0, bits: 64 }),
                        Box::new(Expr::Imm(1)),
                    ),
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Var {
                        id: 2,
                        ty: ValType::I64,
                    },
                    src: deep,
                    ty: ValType::I64,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1008,
                value: Some(Expr::Var { id: 2, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let cfg = minimal_cfg();
        let _ = propagate_function(&cfg, &mut blocks, Arch::AArch64);
        let mut defined = HashSet::new();
        let mut referenced: Vec<u32> = Vec::new();
        for b in &blocks {
            for st in &b.stmts {
                match st {
                    Stmt::Assign {
                        dst: LVal::Var { id, .. },
                        src,
                        ..
                    } => {
                        defined.insert(*id);
                        src.collect_vars(&mut referenced);
                    }
                    Stmt::Assign { src, .. } => src.collect_vars(&mut referenced),
                    Stmt::Call { args, .. } => {
                        for a in args {
                            a.collect_vars(&mut referenced);
                        }
                    }
                    Stmt::Return { value: Some(v), .. } => v.collect_vars(&mut referenced),
                    _ => {}
                }
            }
            match &b.term {
                BlockTerm::Return { value: Some(v), .. } => v.collect_vars(&mut referenced),
                BlockTerm::CondBranch { cond, .. } => cond.collect_vars(&mut referenced),
                _ => {}
            }
        }
        // The (arg0 + 1) definition must survive: it is used inside the
        // deep expression, which cannot be substituted into.
        assert!(
            blocks[0].stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, _, _),
                    ..
                }
            )),
            "deep-use def was killed: {:?}",
            blocks[0].stmts
        );
        for vid in referenced {
            assert!(
                defined.contains(&vid),
                "dangling Var v{vid} referenced but never defined: {:?}",
                blocks[0].stmts
            );
        }
    }
}
