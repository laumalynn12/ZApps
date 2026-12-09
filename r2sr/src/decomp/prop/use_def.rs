use super::*;

pub(super) fn compute_block_use_def(blk: &LiftedBlock) -> (u32, u32) {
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
pub(super) fn note_fp_read_expr(e: &Expr, def: u32, use_mask: &mut u32) {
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
pub(super) fn compute_block_fp_use_def(blk: &LiftedBlock) -> (u32, u32, [ValType; 32], [u8; 32]) {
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
pub(super) fn asm_mentions_fp(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| parse_fp_reg_name(tok).is_some())
}
