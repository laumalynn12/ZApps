use super::*;

pub(super) fn is_bitwise(op: BinOp) -> bool {
    matches!(op, BinOp::And | BinOp::Or | BinOp::Xor)
}

/// Whether an expression is a condition: a comparison, a logical
/// negation of one, or an `&&`/`||` combination of conditions. Such
/// expressions are 0/1-valued.
pub(super) fn is_condition_expr(e: &Expr) -> bool {
    match e {
        Expr::Binary(op, a, b) if op.is_cmp() => true,
        Expr::Binary(BinOp::And | BinOp::Or, a, b) => is_condition_expr(a) && is_condition_expr(b),
        Expr::Unary(UnaryOp::LogNot, inner) => is_condition_expr(inner),
        _ => false,
    }
}

/// Whether an expression prints as logical `||`: an `Or` whose
/// operands are both conditions.
pub(super) fn is_logical_or_expr(e: &Expr) -> bool {
    match e {
        Expr::Binary(BinOp::Or, a, b) => is_condition_expr(a) && is_condition_expr(b),
        _ => false,
    }
}

pub(super) fn is_arith_or_shift(op: BinOp) -> bool {
    !op.is_cmp() && !is_bitwise(op)
}

pub(super) fn op_precedence(op: BinOp) -> u8 {
    match op {
        BinOp::Mul
        | BinOp::MulWideS
        | BinOp::MulWideU
        | BinOp::MulHiU
        | BinOp::MulHiS
        | BinOp::SDiv
        | BinOp::UDiv
        | BinOp::SMod
        | BinOp::UMod => 6,
        BinOp::Add | BinOp::Sub => 5,
        BinOp::Shl | BinOp::UShr32 | BinOp::UShr64 | BinOp::AShr32 | BinOp::AShr64 => 4,
        BinOp::Eq
        | BinOp::Ne
        | BinOp::SLt
        | BinOp::SLe
        | BinOp::SGt
        | BinOp::SGe
        | BinOp::ULt
        | BinOp::ULe
        | BinOp::UGt
        | BinOp::UGe => 3,
        BinOp::And => 2,
        BinOp::Xor => 1,
        BinOp::Or => 0,
    }
}

pub(super) fn needs_child_paren(child: &Expr, parent_op: BinOp, is_left: bool) -> bool {
    match child {
        Expr::Binary(cop, _, _) => {
            if (is_bitwise(parent_op) && is_arith_or_shift(*cop))
                || (is_arith_or_shift(parent_op) && is_bitwise(*cop))
            {
                return true;
            }
            if is_bitwise(parent_op) && is_bitwise(*cop) && parent_op != *cop {
                return true;
            }
            let p_prec = op_precedence(parent_op);
            let c_prec = op_precedence(*cop);
            if c_prec < p_prec {
                return true;
            }
            if c_prec == p_prec
                && !is_left
                && !matches!(
                    parent_op,
                    BinOp::Add | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor
                )
            {
                return true;
            }
            false
        }
        Expr::Ternary { .. } => true,
        _ => false,
    }
}

pub(super) fn width_ctype(width: u8, signed: bool) -> &'static str {
    match (width, signed) {
        (1, true) => "int8_t",
        (1, false) => "uint8_t",
        (2, true) => "int16_t",
        (2, false) => "uint16_t",
        (4, true) => "int32_t",
        (4, false) => "uint32_t",
        (_, true) => "int64_t",
        (_, false) => "uint64_t",
    }
}

pub(super) fn write_reg(out: &mut String, r: u8, bits: u8) {
    match r {
        REG_FP => out.push_str("fp"),
        REG_LR => out.push_str("lr"),
        REG_SP => out.push_str(match (print_arch(), bits) {
            (2, 32) | (3, _) => "esp",
            (2, 16) => "sp",
            (2, 8) => "spl",
            (2, _) => "rsp",
            _ => "sp",
        }),
        REG_ZERO => out.push('0'),
        _ => match print_arch() {
            1 => {
                if r == 15 {
                    out.push_str("pc");
                } else {
                    let _ = write!(out, "r{r}");
                }
            }
            2 | 3 => out.push_str(&x86_reg_name(r, bits)),
            4 => {
                const MIPS_NAMES: [&str; 29] = [
                    "", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4",
                    "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9",
                    "k0", "k1", "gp",
                ];
                match MIPS_NAMES.get(r as usize) {
                    Some(name) if !name.is_empty() => out.push_str(name),
                    _ => {
                        let _ = write!(out, "r{r}");
                    }
                }
            }
            _ => {
                let _ = write!(out, "x{r}");
            }
        },
    }
}

