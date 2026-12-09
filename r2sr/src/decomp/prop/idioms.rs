use super::*;

/// if exact, with `N` signed: a magic whose low 32 bits are negative as
/// `i32` (e.g. `0x99999999` for division by `-5`) yields a negative `N`.
/// The unsigned interpretation is tried first, so existing positive pairs
/// such as `(0xCCCCCCCD, 35) -> 10` keep working unchanged.
pub(super) fn verify_magic_divisor(m: u64, shift: u64, signed: bool) -> Option<i64> {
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

pub(super) fn extract_mul_wide_x_and_m<'a>(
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
pub(super) fn match_magic_div_expr(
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
pub(super) fn verify_add_shift_div(m: i32, k: u64, n: i64) -> bool {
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
pub(super) fn match_llvm_add_shift_div(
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

pub(super) fn match_mul_const(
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
pub(super) fn match_pow2_signed_div(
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
pub(super) fn div_const(e: &Expr) -> Option<i64> {
    match e {
        Expr::Imm(v) if *v <= i64::MAX as u64 => Some(*v as i64),
        Expr::SImm(v) => Some(*v),
        _ => None,
    }
}

pub(super) fn try_recover_div_mod(expr: &Expr, defs: &HashMap<u32, (usize, Expr, ValType)>) -> Option<Expr> {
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
