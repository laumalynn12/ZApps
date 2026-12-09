use super::*;

pub(super) fn simplify_and_recover_idioms(expr: Expr, defs: &HashMap<u32, (usize, Expr, ValType)>) -> Expr {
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

pub(super) fn fold_constants(expr: Expr) -> Expr {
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

pub(super) fn as_const_u64(e: &Expr) -> Option<u64> {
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
pub(super) fn eval_fp_const_expr(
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
pub(super) fn eval_const_expr(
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

pub(super) fn as_bin(e: &Expr) -> Option<(BinOp, &Expr, &Expr)> {
    if let Expr::Binary(op, a, b) = e {
        Some((*op, a.as_ref(), b.as_ref()))
    } else {
        None
    }
}

pub(super) fn resolve_through_defs<'a>(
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

pub(super) fn expr_same_var(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Var { id: ia, .. }, Expr::Var { id: ib, .. }) => ia == ib,
        (Expr::Arg { index: ia, .. }, Expr::Arg { index: ib, .. }) => ia == ib,
        _ => false,
    }
}

pub(super) fn unwrap_width_cast(mut e: &Expr) -> &Expr {
    while let Expr::Unary(UnaryOp::Sxt32 | UnaryOp::Zxt32, inner) = e {
        e = inner.as_ref();
    }
    e
}

pub(super) fn expr_equiv(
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

