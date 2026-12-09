use super::*;

pub(super) fn write_expr(out: &mut String, expr: &Expr, depth: usize, style: NumStyle, ptr_arith: bool) {
    if depth >= MAX_PRINT_DEPTH {
        // A bare `...` is not a valid C expression; print a
        // parenthesized placeholder instead.
        out.push_str("(/* truncated */ 0)");
        return;
    }
    match expr {
        Expr::Imm(v) => match style {
            NumStyle::Decimal => {
                let _ = write!(out, "{v}");
            }
            NumStyle::HexMaskOrAddr => {
                if *v <= 9 {
                    let _ = write!(out, "{v}");
                } else {
                    let _ = write!(out, "0x{v:x}");
                }
            }
            NumStyle::Auto => {
                if *v <= 99 {
                    let _ = write!(out, "{v}");
                } else {
                    let _ = write!(out, "0x{v:x}");
                }
            }
        },
        Expr::SImm(v) => {
            if *v >= -99 && *v <= 99 {
                let _ = write!(out, "{v}");
            } else if *v < 0 {
                let _ = write!(out, "-0x{:x}", v.unsigned_abs());
            } else {
                let _ = write!(out, "0x{v:x}");
            }
        }
        Expr::Arg { index, .. } => {
            if ptr_arith {
                let _ = write!(out, "(char *)a{}", index + 1);
            } else {
                let _ = write!(out, "a{}", index + 1);
            }
        }
        Expr::FArg { index, .. } => {
            let _ = write!(out, "a{}", index + 1);
        }
        Expr::FImm(v) => {
            // `f64` Debug always prints a decimal point or an
            // exponent (`2.0`, `1e30`), so the result is a valid C
            // floating-point literal.
            let _ = write!(out, "{v:?}");
        }
        Expr::Var { id, .. } => {
            out.push_str(&var_name(*id));
        }
        Expr::Reg { reg, bits } => write_reg(out, *reg, *bits),
        Expr::StrLit(s) => {
            out.push('"');
            write_escaped(out, s);
            out.push('"');
        }
        Expr::Sym { name, .. } => out.push_str(name),
        Expr::Raw(s) => {
            // A `Raw` string is only printed verbatim when it is
            // a value, not an identifier: a numeric literal (`2.0`,
            // `0.0`) or an FP/SIMD register name (`s0`, `d3`) — the
            // latter follows the same convention as the bare GPR names
            // (`x0`, `sp`) this printer already emits. Everything else
            // (`cond_b.hi`, `switch_idx`, `indirect_target`,
            // `stxr_status`, dataflow labels) is an undefined
            // identifier or not valid C at all, so it prints as a
            // comment-marked `0`: valid C, with the original text kept
            // visible to the reader.
            if raw_prints_verbatim(s) {
                out.push_str(s);
            } else {
                let _ = write!(out, "/* raw: {} */ 0", sanitize_raw_comment(s));
            }
        }
        Expr::Field {
            base,
            off,
            width,
            signed,
        } => write_field_access(out, base, *off, *width, *signed, depth),
        Expr::Load {
            addr,
            width,
            signed,
        } => {
            let ctype = width_ctype(*width, *signed);
            let _ = write!(out, "*({ctype} *)(");
            write_expr(out, addr, depth + 1, NumStyle::Auto, true);
            out.push(')');
        }
        Expr::Unary(op, inner) => {
            match op {
                UnaryOp::Neg => out.push('-'),
                UnaryOp::BitNot => out.push('~'),
                UnaryOp::LogNot => out.push('!'),
                UnaryOp::Sxt8 => out.push_str("(int8_t)"),
                UnaryOp::Sxt16 => out.push_str("(int16_t)"),
                // `sxtw` sign-extends from bit 31. A bare
                // `(int64_t)` would zero-extend a `uint32_t` inner
                // value; `(int64_t)(int32_t)` reinterprets the low 32
                // bits as signed first, then extends.
                UnaryOp::Sxt32 => out.push_str("(int64_t)(int32_t)"),
                UnaryOp::Zxt8 => out.push_str("(uint8_t)"),
                UnaryOp::Zxt16 => out.push_str("(uint16_t)"),
                UnaryOp::Zxt32 => out.push_str("(uint32_t)"),
                UnaryOp::Clz => out.push_str("__builtin_clzll"),
                UnaryOp::Clz32 => out.push_str("__builtin_clz"),
                UnaryOp::Fsqrt => out.push_str("sqrtf"),
                UnaryOp::Fcvtzs32 => out.push_str("(int32_t)"),
                UnaryOp::Fcvtzs64 => out.push_str("(int64_t)"),
                UnaryOp::Fcvtzu32 => out.push_str("(uint32_t)"),
                UnaryOp::Fcvtzu64 => out.push_str("(uint64_t)"),
                UnaryOp::Scvtf32 => out.push_str("(float)"),
                UnaryOp::Scvtf64 => out.push_str("(double)"),
            }
            let need_paren = !inner.is_trivial_atom()
                || matches!(op, UnaryOp::Clz | UnaryOp::Clz32 | UnaryOp::Fsqrt);
            if need_paren {
                out.push('(');
            }
            write_expr(out, inner, depth + 1, NumStyle::Auto, false);
            if need_paren {
                out.push(')');
            }
        }
        Expr::Binary(op, a, b) if matches!(op, BinOp::MulHiU | BinOp::MulHiS) => {
            out.push_str(if *op == BinOp::MulHiU {
                "umulh("
            } else {
                "smulh("
            });
            write_expr(out, a, depth + 1, NumStyle::Auto, false);
            out.push_str(", ");
            write_expr(out, b, depth + 1, NumStyle::Auto, false);
            out.push(')');
        }
        Expr::Binary(op, a, b) => {
            let child_style_rhs = match op {
                BinOp::Shl
                | BinOp::UShr32
                | BinOp::UShr64
                | BinOp::AShr32
                | BinOp::AShr64
                | BinOp::SDiv
                | BinOp::UDiv
                | BinOp::SMod
                | BinOp::UMod
                | BinOp::Mul => NumStyle::Decimal,
                BinOp::MulWideS | BinOp::MulWideU | BinOp::And | BinOp::Or => {
                    NumStyle::HexMaskOrAddr
                }
                BinOp::Add | BinOp::Sub if ptr_arith => NumStyle::HexMaskOrAddr,
                _ => NumStyle::Auto,
            };
            let wid_cast = match op {
                BinOp::MulWideS => Some("(int64_t)"),
                BinOp::MulWideU => Some("(uint64_t)"),
                BinOp::UShr32 => Some("(uint32_t)"),
                BinOp::UShr64 => Some("(uint64_t)"),
                BinOp::AShr32 => Some("(int32_t)"),
                BinOp::AShr64 => Some("(int64_t)"),
                _ => None,
            };
            // An `Or` whose operands are both conditions (comparisons,
            // or `&&`/`||` combinations of them) prints as logical
            // `||`: the operands are 0/1-valued, so the value is the
            // same as `|`, and `||` short-circuits left-to-right —
            // exactly the evaluation order of the branch chain the
            // structurer merged. `||` binds looser than every
            // other operator, so a `||` child needs parentheses under
            // any parent that does not itself print as `||`.
            let parent_logical_or =
                matches!(op, BinOp::Or) && is_condition_expr(a) && is_condition_expr(b);
            let op_symbol = if parent_logical_or { "||" } else { op.symbol() };
            if let Some(cast_str) = wid_cast {
                if !matches!(a.as_ref(), Expr::Imm(_) | Expr::SImm(_)) {
                    out.push_str(cast_str);
                }
            }
            let lparen = needs_child_paren(a, *op, true)
                || (wid_cast.is_some() && !a.is_trivial_atom())
                || (is_logical_or_expr(a) && !parent_logical_or);
            if lparen {
                out.push('(');
            }
            let pass_ptr_l = ptr_arith && matches!(op, BinOp::Add | BinOp::Sub);
            write_expr(out, a, depth + 1, NumStyle::Auto, pass_ptr_l);
            if lparen {
                out.push(')');
            }
            let _ = write!(out, " {op_symbol} ");
            if matches!(op, BinOp::MulWideS | BinOp::MulWideU)
                && !matches!(b.as_ref(), Expr::Imm(_) | Expr::SImm(_))
            {
                out.push_str(if *op == BinOp::MulWideS {
                    "(int64_t)"
                } else {
                    "(uint64_t)"
                });
            }
            let rparen = needs_child_paren(b, *op, false)
                || (matches!(op, BinOp::MulWideS | BinOp::MulWideU) && !b.is_trivial_atom())
                || (is_logical_or_expr(b) && !parent_logical_or);
            if rparen {
                out.push('(');
            }
            write_expr(out, b, depth + 1, child_style_rhs, false);
            if rparen {
                out.push(')');
            }
        }
        Expr::Ternary { cond, t, f } => {
            out.push('(');
            write_expr(out, cond, depth + 1, NumStyle::Decimal, false);
            out.push_str(" ? ");
            write_expr(out, t, depth + 1, NumStyle::Auto, false);
            out.push_str(" : ");
            write_expr(out, f, depth + 1, NumStyle::Auto, false);
            out.push(')');
        }
        Expr::Call { target, args, .. } => {
            out.push_str(target);
            out.push('(');
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_expr(out, a, depth + 1, NumStyle::Auto, false);
            }
            out.push(')');
        }
    }
}
