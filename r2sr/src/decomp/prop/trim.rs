use super::*;

// Drop trailing call arguments no register justifies. An argument
// register counts only when it was defined earlier in the function
// or belongs to the function's own parameter set (an entry-live
// register actually read outside call arguments). Only a trailing
// run is dropped, so the arguments that stay keep their positions.
// With no parameter set at all (a pure forwarder), the arguments
// are left alone. Tail calls are never trimmed: forwarding all
// arguments is what a wrapper does.
pub(super) fn trim_call_args(cfg: &FunctionCfg, blocks: &mut [LiftedBlock], arch: Arch) {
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
pub(super) fn is_ctor_or_dtor_name(name: &str) -> bool {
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
pub(super) fn arg_slot_of(arch: Arch, reg: u8) -> Option<u8> {
    match arch {
        Arch::AArch64 => (reg < 8).then_some(reg),
        Arch::Arm => (reg < 4).then_some(reg),
        Arch::Mips32 | Arch::Mips64 => (4..=7).contains(&reg).then_some(reg - 4),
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
