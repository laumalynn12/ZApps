use super::*;

pub(super) fn write_lval(out: &mut String, lval: &LVal) {
    match lval {
        LVal::Var { id, .. } => {
            out.push_str(&var_name(*id));
        }
        LVal::Reg { reg, bits } => write_reg(out, *reg, *bits),
        LVal::Field { base, off, width } => write_field_access(out, base, *off, *width, false, 0),
        LVal::Mem { addr, width } => {
            let ctype = width_ctype(*width, false);
            let _ = write!(out, "*({ctype} *)(");
            write_expr(out, addr, 0, NumStyle::Auto, true);
            out.push(')');
        }
    }
}

pub(super) fn write_field_access(
    out: &mut String,
    base: &Expr,
    off: i64,
    width: u8,
    signed: bool,
    depth: usize,
) {
    if off >= 0 {
        // `(int)a1->field_0x10` only works because `->` binds
        // tighter than the cast; parenthesize the whole access so the
        // cast cannot be misread: `(int)(a1->field_0x10)`.
        let cast = if signed {
            match width {
                1 => Some("(int8_t)"),
                2 => Some("(int16_t)"),
                4 => Some("(int)"),
                _ => None,
            }
        } else {
            None
        };
        if let Some(c) = cast {
            out.push_str(c);
            out.push('(');
        }
        let simple_base = matches!(
            base,
            Expr::Arg { .. } | Expr::Var { .. } | Expr::Reg { .. } | Expr::Sym { .. }
        );
        if simple_base {
            write_expr(out, base, depth + 1, NumStyle::Auto, false);
        } else {
            out.push('(');
            write_expr(out, base, depth + 1, NumStyle::Auto, false);
            out.push(')');
        }
        let _ = write!(out, "->field_0x{off:x}");
        if cast.is_some() {
            out.push(')');
        }
    } else {
        let ctype = width_ctype(width, signed);
        let _ = write!(out, "*({ctype} *)((char *)");
        write_expr(out, base, depth + 1, NumStyle::Auto, false);
        let _ = write!(out, " - 0x{:x})", (-off) as u64);
    }
}
