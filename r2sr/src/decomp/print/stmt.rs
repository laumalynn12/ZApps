use super::*;

/// Prints one statement inline, without indentation or a trailing
/// semicolon/newline — for `for (init; cond; step)` headers.
pub(super) fn write_stmt_inline(out: &mut String, st: &Stmt) {
    match st {
        Stmt::Assign { dst, src, .. } => {
            write_lval(out, dst);
            out.push_str(" = ");
            write_expr(out, src, 0, NumStyle::Auto, false);
        }
        Stmt::Call {
            ret_var,
            target,
            args,
            ..
        } => {
            if let Some((vid, _)) = ret_var {
                let _ = write!(out, "v{vid} = ");
            }
            out.push_str(target);
            out.push('(');
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_expr(out, a, 0, NumStyle::Auto, false);
            }
            out.push(')');
        }
        Stmt::Return { value, .. } => {
            out.push_str("return");
            if let Some(v) = value {
                out.push(' ');
                write_expr(out, v, 0, NumStyle::Auto, false);
            }
        }
        Stmt::Asm { text, .. } => {
            out.push_str("asm(\"");
            write_escaped(out, text);
            out.push_str("\")");
        }
    }
}

pub(super) fn write_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

pub(super) fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

pub(super) fn push_addr_comment(out: &mut String, va: u64, enabled: bool) {
    if enabled && va != 0 {
        let _ = write!(out, "  // 0x{va:X}");
    }
}
