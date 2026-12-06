//! Structured AST-to-C pseudocode printer.

use crate::decomp::ir::{format_func_ident, BinOp, Expr, LVal, Stmt, UnaryOp, REG_FP, REG_LR, REG_SP, REG_ZERO};
use crate::decomp::structure::{StructuredFunc, StructuredItem};
use std::collections::BTreeSet;
use std::fmt::Write;

const MAX_PRINT_DEPTH: usize = 16;

pub fn render_function(
    va: u64,
    raw_name: &str,
    param_count: usize,
    returns_value: bool,
    structured: &StructuredFunc,
    addr_comments: bool,
    truncated: bool,
) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(&mut out, "// 0x{va:X}  {raw_name}");
    if truncated {
        let _ = writeln!(&mut out, "// warning: CFG truncated at engine cap; output may be partial");
    }

    let fn_ident = format_func_ident(raw_name, va);
    let ret_ty = if returns_value { "int64_t" } else { "void" };
    let mut params = String::new();
    if param_count == 0 {
        params.push_str("void");
    } else {
        for i in 0..param_count.min(8) {
            if i > 0 {
                params.push_str(", ");
            }
            let _ = write!(&mut params, "int64_t a{}", i + 1);
        }
    }
    let _ = writeln!(&mut out, "{ret_ty} {fn_ident}({params}) {{");

    // Collect local variable IDs actually emitted so we can declare them cleanly once at top.
    let mut locals = BTreeSet::new();
    collect_locals_items(&structured.body, &mut locals);
    if !locals.is_empty() {
        let mut line = String::from("  int64_t ");
        let mut count_on_line = 0usize;
        for (idx, vid) in locals.iter().enumerate() {
            if count_on_line >= 10 {
                line.push(';');
                out.push_str(&line);
                out.push('\n');
                line.clear();
                line.push_str("  int64_t ");
                count_on_line = 0;
            } else if count_on_line > 0 {
                line.push_str(", ");
            }
            let _ = write!(&mut line, "v{vid}");
            count_on_line += 1;
            if idx + 1 == locals.len() {
                line.push(';');
                out.push_str(&line);
                out.push('\n');
            }
        }
        out.push('\n');
    }

    print_items(
        &structured.body,
        &structured.referenced_labels,
        1,
        addr_comments,
        &mut out,
    );

    out.push_str("}\n");
    out
}

fn print_items(
    items: &[StructuredItem],
    referenced_labels: &BTreeSet<usize>,
    indent: usize,
    addr_comments: bool,
    out: &mut String,
) {
    for item in items {
        match item {
            StructuredItem::Label { block_id, va } => {
                if referenced_labels.contains(block_id) {
                    let _ = writeln!(out, "label_{va:x}:");
                }
            }
            StructuredItem::BlockStmts { stmts } => {
                for st in stmts {
                    print_stmt(st, indent, addr_comments, out);
                }
            }
            StructuredItem::Return { va, value } => {
                push_indent(out, indent);
                match value {
                    Some(v) => {
                        out.push_str("return ");
                        write_expr(out, v, 0);
                        out.push(';');
                    }
                    None => out.push_str("return;"),
                }
                push_addr_comment(out, *va, addr_comments);
                out.push('\n');
            }
            StructuredItem::TailCall {
                va,
                target,
                args,
                ..
            } => {
                push_indent(out, indent);
                out.push_str("return ");
                out.push_str(target);
                out.push('(');
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write_expr(out, a, 0);
                }
                out.push_str(");");
                push_addr_comment(out, *va, addr_comments);
                out.push('\n');
            }
            StructuredItem::IndirectJump { va, target } => {
                push_indent(out, indent);
                out.push_str("goto *(");
                write_expr(out, target, 0);
                out.push_str(");");
                push_addr_comment(out, *va, addr_comments);
                out.push('\n');
            }
            StructuredItem::Comment { text } => {
                push_indent(out, indent);
                let _ = writeln!(out, "// {text}");
            }
            StructuredItem::Goto { target_va, .. } => {
                push_indent(out, indent);
                let _ = writeln!(out, "goto label_{target_va:x};");
            }
            StructuredItem::Break => {
                push_indent(out, indent);
                out.push_str("break;\n");
            }
            StructuredItem::Continue => {
                push_indent(out, indent);
                out.push_str("continue;\n");
            }
            StructuredItem::If {
                cond,
                then_body,
                else_body,
            } => {
                let effective_cond = if then_body.is_empty() && !else_body.is_empty() {
                    Some(cond.clone().invert_condition())
                } else {
                    None
                };
                if let Some(inv_cond) = effective_cond {
                    push_indent(out, indent);
                    out.push_str("if (");
                    write_expr(out, &inv_cond, 0);
                    out.push_str(") {\n");
                    print_items(else_body, referenced_labels, indent + 1, addr_comments, out);
                    push_indent(out, indent);
                    out.push_str("}\n");
                } else {
                    push_indent(out, indent);
                    out.push_str("if (");
                    write_expr(out, cond, 0);
                    out.push_str(") {\n");
                    print_items(then_body, referenced_labels, indent + 1, addr_comments, out);
                    if else_body.is_empty() {
                        push_indent(out, indent);
                        out.push_str("}\n");
                    } else {
                        push_indent(out, indent);
                        out.push_str("} else {\n");
                        print_items(else_body, referenced_labels, indent + 1, addr_comments, out);
                        push_indent(out, indent);
                        out.push_str("}\n");
                    }
                }
            }
            StructuredItem::While { body } => {
                push_indent(out, indent);
                out.push_str("while (1) {\n");
                print_items(body, referenced_labels, indent + 1, addr_comments, out);
                push_indent(out, indent);
                out.push_str("}\n");
            }
            StructuredItem::Switch {
                expr,
                cases,
                default_body,
            } => {
                push_indent(out, indent);
                out.push_str("switch (");
                write_expr(out, expr, 0);
                out.push_str(") {\n");
                for (nums, body) in cases {
                    for &c in nums {
                        push_indent(out, indent + 1);
                        let _ = writeln!(out, "case {c}:");
                    }
                    print_items(body, referenced_labels, indent + 2, addr_comments, out);
                }
                if !default_body.is_empty() {
                    push_indent(out, indent + 1);
                    out.push_str("default:\n");
                    print_items(default_body, referenced_labels, indent + 2, addr_comments, out);
                }
                push_indent(out, indent);
                out.push_str("}\n");
            }
        }
    }
}

fn print_stmt(st: &Stmt, indent: usize, addr_comments: bool, out: &mut String) {
    push_indent(out, indent);
    match st {
        Stmt::Assign { va, dst, src } => {
            write_lval(out, dst);
            out.push_str(" = ");
            write_expr(out, src, 0);
            out.push(';');
            push_addr_comment(out, *va, addr_comments);
        }
        Stmt::Call {
            va,
            ret_var,
            target,
            args,
            ..
        } => {
            if let Some(vid) = ret_var {
                let _ = write!(out, "v{vid} = ");
            }
            out.push_str(target);
            out.push('(');
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_expr(out, a, 0);
            }
            out.push_str(");");
            push_addr_comment(out, *va, addr_comments);
        }
        Stmt::Return { va, value } => {
            match value {
                Some(v) => {
                    out.push_str("return ");
                    write_expr(out, v, 0);
                    out.push(';');
                }
                None => out.push_str("return;"),
            }
            push_addr_comment(out, *va, addr_comments);
        }
        Stmt::Asm { va, text } => {
            out.push_str("asm(\"");
            write_escaped(out, text);
            out.push_str("\");");
            push_addr_comment(out, *va, addr_comments);
        }
    }
    out.push('\n');
}

fn write_lval(out: &mut String, lval: &LVal) {
    match lval {
        LVal::Var(v) => {
            let _ = write!(out, "v{v}");
        }
        LVal::Reg(r) => write_reg(out, *r),
        LVal::Field { base, off, width } => write_field_access(out, base, *off, *width, 0),
        LVal::Mem { addr, width } => {
            let ctype = width_ctype(*width, false);
            let _ = write!(out, "*({ctype}*)(");
            write_expr(out, addr, 0);
            out.push(')');
        }
    }
}

fn write_field_access(out: &mut String, base: &Expr, off: i64, width: u8, depth: usize) {
    if off >= 0 {
        let simple_base = matches!(
            base,
            Expr::Arg(_) | Expr::Var(_) | Expr::Reg(_) | Expr::Sym { .. }
        );
        if simple_base {
            write_expr(out, base, depth + 1);
        } else {
            out.push('(');
            write_expr(out, base, depth + 1);
            out.push(')');
        }
        let _ = write!(out, "->field_0x{off:x}");
    } else {
        let ctype = width_ctype(width, false);
        let _ = write!(out, "*({ctype}*)((char*)");
        write_expr(out, base, depth + 1);
        let _ = write!(out, " - 0x{:x})", (-off) as u64);
    }
}

fn write_expr(out: &mut String, expr: &Expr, depth: usize) {
    if depth >= MAX_PRINT_DEPTH {
        out.push_str("...");
        return;
    }
    match expr {
        Expr::Imm(v) => {
            if *v <= 9 {
                let _ = write!(out, "{v}");
            } else {
                let _ = write!(out, "0x{v:x}");
            }
        }
        Expr::SImm(v) => {
            if *v >= -9 && *v <= 9 {
                let _ = write!(out, "{v}");
            } else if *v < 0 {
                let _ = write!(out, "-0x{:x}", v.unsigned_abs());
            } else {
                let _ = write!(out, "0x{v:x}");
            }
        }
        Expr::Arg(i) => {
            let _ = write!(out, "a{}", i + 1);
        }
        Expr::Var(v) => {
            let _ = write!(out, "v{v}");
        }
        Expr::Reg(r) => write_reg(out, *r),
        Expr::StrLit(s) => {
            out.push('"');
            write_escaped(out, s);
            out.push('"');
        }
        Expr::Sym { name, .. } => out.push_str(name),
        Expr::Raw(s) => out.push_str(s),
        Expr::Field { base, off, width } => write_field_access(out, base, *off, *width, depth),
        Expr::Load { addr, width, signed } => {
            let ctype = width_ctype(*width, *signed);
            let _ = write!(out, "*({ctype}*)(");
            write_expr(out, addr, depth + 1);
            out.push(')');
        }
        Expr::Unary(op, inner) => {
            match op {
                UnaryOp::Neg => out.push('-'),
                UnaryOp::BitNot => out.push('~'),
                UnaryOp::LogNot => out.push('!'),
                UnaryOp::Sxt8 => out.push_str("(int8_t)"),
                UnaryOp::Sxt16 => out.push_str("(int16_t)"),
                UnaryOp::Sxt32 => out.push_str("(int32_t)"),
                UnaryOp::Zxt8 => out.push_str("(uint8_t)"),
                UnaryOp::Zxt16 => out.push_str("(uint16_t)"),
                UnaryOp::Zxt32 => out.push_str("(uint32_t)"),
            }
            let need_paren = !inner.is_trivial_atom();
            if need_paren {
                out.push('(');
            }
            write_expr(out, inner, depth + 1);
            if need_paren {
                out.push(')');
            }
        }
        Expr::Binary(op, a, b) => {
            let lparen = needs_child_paren(a, *op);
            if lparen {
                out.push('(');
            }
            write_expr(out, a, depth + 1);
            if lparen {
                out.push(')');
            }
            let _ = write!(out, " {} ", op.symbol());
            let rparen = needs_child_paren(b, *op);
            if rparen {
                out.push('(');
            }
            write_expr(out, b, depth + 1);
            if rparen {
                out.push(')');
            }
        }
        Expr::Ternary { cond, t, f } => {
            out.push('(');
            write_expr(out, cond, depth + 1);
            out.push_str(" ? ");
            write_expr(out, t, depth + 1);
            out.push_str(" : ");
            write_expr(out, f, depth + 1);
            out.push(')');
        }
        Expr::Call { target, args, .. } => {
            out.push_str(target);
            out.push('(');
            for (i, a) in args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_expr(out, a, depth + 1);
            }
            out.push(')');
        }
    }
}

fn needs_child_paren(child: &Expr, parent_op: BinOp) -> bool {
    match child {
        Expr::Binary(cop, _, _) => !(*cop == parent_op && matches!(cop, BinOp::Add | BinOp::Mul | BinOp::And | BinOp::Or))
            && !parent_op.is_cmp(),
        Expr::Ternary { .. } => true,
        _ => false,
    }
}

fn width_ctype(width: u8, signed: bool) -> &'static str {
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

fn write_reg(out: &mut String, r: u8) {
    match r {
        REG_FP => out.push_str("fp"),
        REG_LR => out.push_str("lr"),
        REG_SP => out.push_str("sp"),
        REG_ZERO => out.push('0'),
        _ => {
            let _ = write!(out, "x{r}");
        }
    }
}

fn write_escaped(out: &mut String, s: &str) {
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

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn push_addr_comment(out: &mut String, va: u64, enabled: bool) {
    if enabled && va != 0 {
        let _ = write!(out, "  // 0x{va:X}");
    }
}

fn collect_locals_items(items: &[StructuredItem], set: &mut BTreeSet<u32>) {
    for item in items {
        match item {
            StructuredItem::BlockStmts { stmts } => {
                for st in stmts {
                    match st {
                        Stmt::Assign { dst, src, .. } => {
                            if let LVal::Var(v) = dst {
                                set.insert(*v);
                            } else if let LVal::Field { base, .. } = dst {
                                collect_locals_expr(base, set);
                            } else if let LVal::Mem { addr, .. } = dst {
                                collect_locals_expr(addr, set);
                            }
                            collect_locals_expr(src, set);
                        }
                        Stmt::Call { ret_var, args, .. } => {
                            if let Some(v) = ret_var {
                                set.insert(*v);
                            }
                            for a in args {
                                collect_locals_expr(a, set);
                            }
                        }
                        Stmt::Return { value: Some(v), .. } => collect_locals_expr(v, set),
                        _ => {}
                    }
                }
            }
            StructuredItem::Return { value: Some(v), .. } => collect_locals_expr(v, set),
            StructuredItem::TailCall { args, .. } => {
                for a in args {
                    collect_locals_expr(a, set);
                }
            }
            StructuredItem::IndirectJump { target, .. } => collect_locals_expr(target, set),
            StructuredItem::If {
                cond,
                then_body,
                else_body,
            } => {
                collect_locals_expr(cond, set);
                collect_locals_items(then_body, set);
                collect_locals_items(else_body, set);
            }
            StructuredItem::While { body } => collect_locals_items(body, set),
            StructuredItem::Switch {
                expr,
                cases,
                default_body,
            } => {
                collect_locals_expr(expr, set);
                for (_, cbody) in cases {
                    collect_locals_items(cbody, set);
                }
                collect_locals_items(default_body, set);
            }
            _ => {}
        }
    }
}

fn collect_locals_expr(expr: &Expr, set: &mut BTreeSet<u32>) {
    match expr {
        Expr::Var(v) => {
            set.insert(*v);
        }
        Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
            collect_locals_expr(base, set);
        }
        Expr::Binary(_, a, b) => {
            collect_locals_expr(a, set);
            collect_locals_expr(b, set);
        }
        Expr::Ternary { cond, t, f } => {
            collect_locals_expr(cond, set);
            collect_locals_expr(t, set);
            collect_locals_expr(f, set);
        }
        Expr::Call { args, .. } => {
            for a in args {
                collect_locals_expr(a, set);
            }
        }
        _ => {}
    }
}
