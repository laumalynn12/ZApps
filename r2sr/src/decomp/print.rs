//! Structured AST-to-C pseudocode printer with width/pointer types and readable precedence.

use crate::decomp::ir::{
    extract_class_prefix, format_func_ident, var_name, BinOp, Expr, LVal, Stmt, UnaryOp, ValType,
    REG_FP, REG_LR, REG_SP, REG_ZERO,
};
use crate::decomp::prop::{ParamKind, PropResult};
use crate::decomp::structure::{StructuredFunc, StructuredItem};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;

thread_local! {
    /// Architecture register naming for the printer, set per decompile
    /// call: 0 = AArch64 (`x0`...), 1 = ARM32 (`r0`/`pc`), 2 = x86-64
    /// (`rax`...), 3 = x86-32. Thread-local because the printer's many
    /// recursive helpers take no context parameter.
    static PRINT_ARCH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Select register naming for the next `render_function` on this thread.
pub fn set_print_arch(code: u8) {
    PRINT_ARCH.with(|c| c.set(code));
}

fn print_arch() -> u8 {
    PRINT_ARCH.with(|c| c.get())
}

fn x86_reg_name(r: u8, bits: u8) -> String {
    match bits {
        32 => match r {
            0 => "eax".to_string(),
            1 => "ecx".to_string(),
            2 => "edx".to_string(),
            3 => "ebx".to_string(),
            5 => "ebp".to_string(),
            6 => "esi".to_string(),
            7 => "edi".to_string(),
            _ => format!("r{r}d"),
        },
        16 => match r {
            0 => "ax".to_string(),
            1 => "cx".to_string(),
            2 => "dx".to_string(),
            3 => "bx".to_string(),
            5 => "bp".to_string(),
            6 => "si".to_string(),
            7 => "di".to_string(),
            _ => format!("r{r}w"),
        },
        8 => match r {
            0 => "al".to_string(),
            1 => "cl".to_string(),
            2 => "dl".to_string(),
            3 => "bl".to_string(),
            5 => "bpl".to_string(),
            6 => "sil".to_string(),
            7 => "dil".to_string(),
            _ => format!("r{r}b"),
        },
        _ => match r {
            0 => "rax".to_string(),
            1 => "rcx".to_string(),
            2 => "rdx".to_string(),
            3 => "rbx".to_string(),
            5 => "rbp".to_string(),
            6 => "rsi".to_string(),
            7 => "rdi".to_string(),
            _ => format!("r{r}"),
        },
    }
}

const MAX_PRINT_DEPTH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumStyle {
    Auto,
    Decimal,
    HexMaskOrAddr,
}

pub fn render_function(
    va: u64,
    raw_name: &str,
    prop: &PropResult,
    structured: &StructuredFunc,
    addr_comments: bool,
    truncated: bool,
) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(&mut out, "// 0x{va:X}  {raw_name}");
    if truncated {
        let _ = writeln!(
            &mut out,
            "// warning: CFG truncated at engine cap; output may be partial"
        );
    }

    let fn_ident = format_func_ident(raw_name, va);
    let ret_ty = if prop.returns_value {
        "int64_t"
    } else {
        "void"
    };
    let class_prefix = extract_class_prefix(raw_name);

    let mut params = String::new();
    if prop.param_count == 0 {
        params.push_str("void");
    } else {
        for (i, kind) in prop
            .param_kinds
            .iter()
            .take(prop.param_count.min(8))
            .enumerate()
        {
            if i > 0 {
                params.push_str(", ");
            }
            match kind {
                ParamKind::Ptr => {
                    if i == 0 {
                        if let Some(cls) = &class_prefix {
                            let _ = write!(&mut params, "{cls} *a{}", i + 1);
                            continue;
                        }
                    }
                    let _ = write!(&mut params, "void *a{}", i + 1);
                }
                ParamKind::Int32 => {
                    let _ = write!(&mut params, "int a{}", i + 1);
                }
                ParamKind::UInt32 => {
                    let _ = write!(&mut params, "uint32_t a{}", i + 1);
                }
                ParamKind::Int64 => {
                    let _ = write!(&mut params, "int64_t a{}", i + 1);
                }
                ParamKind::F32 => {
                    let _ = write!(&mut params, "float a{}", i + 1);
                }
                ParamKind::F64 => {
                    let _ = write!(&mut params, "double a{}", i + 1);
                }
            }
        }
    }
    let _ = writeln!(&mut out, "{ret_ty} {fn_ident}({params}) {{");

    let mut all_locals = BTreeSet::new();
    collect_locals_items(&structured.body, &mut all_locals);

    // Top-level single-definition SSA locals can be initialized inline: `<type> v1 =...;`.
    // Locals defined inside branches/loops or assigned multiple times are pre-declared at top.
    let mut inline_decls = HashSet::new();
    for item in &structured.body {
        if let StructuredItem::BlockStmts { stmts, .. } = item {
            for st in stmts {
                match st {
                    Stmt::Assign {
                        dst: LVal::Var { id, .. },
                        ..
                    }
                    | Stmt::Call {
                        ret_var: Some((id, _)),
                        ..
                    } if prop.single_def_vars.contains(id) => {
                        inline_decls.insert(*id);
                    }
                    _ => {}
                }
            }
        }
    }

    let mut predeclare = Vec::new();
    for vid in &all_locals {
        if !inline_decls.contains(vid) {
            predeclare.push(*vid);
        }
    }
    if !predeclare.is_empty() {
        for vid in &predeclare {
            let ty = prop.var_types.get(vid).copied().unwrap_or(ValType::I64);
            let _ = writeln!(&mut out, "  {} {};", ty.ctype(), var_name(*vid));
        }
        out.push('\n');
    }

    let mut already_declared = HashSet::new();
    for vid in predeclare {
        already_declared.insert(vid);
    }

    let mut pctx = PrintCtx {
        var_types: &prop.var_types,
        inline_decls: &inline_decls,
        declared: already_declared,
        referenced_labels: &structured.referenced_labels,
        addr_comments,
    };
    // Trim redundant final empty `return;` on void functions
    let trimmed_len = if !prop.returns_value {
        match structured.body.last() {
            Some(StructuredItem::Return { value: None, .. }) => structured.body.len() - 1,
            _ => structured.body.len(),
        }
    } else {
        structured.body.len()
    };
    pctx.print_items(&structured.body[..trimmed_len], 1, &mut out);

    out.push_str("}\n");
    out
}

struct PrintCtx<'a> {
    var_types: &'a HashMap<u32, ValType>,
    inline_decls: &'a HashSet<u32>,
    declared: HashSet<u32>,
    referenced_labels: &'a BTreeSet<usize>,
    addr_comments: bool,
}

impl<'a> PrintCtx<'a> {
    fn print_items(&mut self, items: &[StructuredItem], indent: usize, out: &mut String) {
        for item in items {
            match item {
                StructuredItem::Label { block_id, va } => {
                    if self.referenced_labels.contains(block_id) {
                        let _ = writeln!(out, "label_{va:x}:");
                    }
                }
                StructuredItem::BlockStmts { stmts, .. } => {
                    for st in stmts {
                        self.print_stmt(st, indent, out);
                    }
                }
                StructuredItem::Return { va, value } => {
                    push_indent(out, indent);
                    match value {
                        Some(v) => {
                            out.push_str("return ");
                            write_expr(out, v, 0, NumStyle::Auto, false);
                            out.push(';');
                        }
                        None => out.push_str("return;"),
                    }
                    push_addr_comment(out, *va, self.addr_comments);
                    out.push('\n');
                }
                StructuredItem::TailCall {
                    va, target, args, ..
                } => {
                    push_indent(out, indent);
                    out.push_str("return ");
                    out.push_str(target);
                    out.push('(');
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        write_expr(out, a, 0, NumStyle::Auto, false);
                    }
                    out.push_str(");");
                    push_addr_comment(out, *va, self.addr_comments);
                    out.push('\n');
                }
                StructuredItem::IndirectJump { va, target } => {
                    push_indent(out, indent);
                    out.push_str("goto *(");
                    write_expr(out, target, 0, NumStyle::Auto, false);
                    out.push_str(");");
                    push_addr_comment(out, *va, self.addr_comments);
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
                    if then_body.is_empty() && !else_body.is_empty() {
                        let inv_cond = cond.clone().invert_condition();
                        push_indent(out, indent);
                        out.push_str("if (");
                        write_expr(out, &inv_cond, 0, NumStyle::Decimal, false);
                        out.push_str(") {\n");
                        self.print_items(else_body, indent + 1, out);
                        push_indent(out, indent);
                        out.push_str("}\n");
                    } else {
                        push_indent(out, indent);
                        out.push_str("if (");
                        write_expr(out, cond, 0, NumStyle::Decimal, false);
                        out.push_str(") {\n");
                        self.print_items(then_body, indent + 1, out);
                        if else_body.is_empty() {
                            push_indent(out, indent);
                            out.push_str("}\n");
                        } else {
                            push_indent(out, indent);
                            out.push_str("} else {\n");
                            self.print_items(else_body, indent + 1, out);
                            push_indent(out, indent);
                            out.push_str("}\n");
                        }
                    }
                }
                StructuredItem::While { cond, body } => {
                    push_indent(out, indent);
                    match cond {
                        Some(c) => {
                            out.push_str("while (");
                            write_expr(out, c, 0, NumStyle::Decimal, false);
                            out.push_str(") {\n");
                        }
                        None => out.push_str("while (1) {\n"),
                    }
                    self.print_items(body, indent + 1, out);
                    push_indent(out, indent);
                    out.push_str("}\n");
                }
                StructuredItem::DoWhile { cond, body } => {
                    push_indent(out, indent);
                    out.push_str("do {\n");
                    self.print_items(body, indent + 1, out);
                    push_indent(out, indent);
                    out.push_str("} while (");
                    write_expr(out, cond, 0, NumStyle::Decimal, false);
                    out.push_str(");\n");
                }
                StructuredItem::For {
                    init,
                    cond,
                    step,
                    body,
                } => {
                    push_indent(out, indent);
                    out.push_str("for (");
                    write_stmt_inline(out, init);
                    out.push_str("; ");
                    write_expr(out, cond, 0, NumStyle::Decimal, false);
                    out.push_str("; ");
                    write_stmt_inline(out, step);
                    out.push_str(") {\n");
                    self.print_items(body, indent + 1, out);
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
                    write_expr(out, expr, 0, NumStyle::Decimal, false);
                    out.push_str(") {\n");
                    for (nums, body) in cases {
                        for &c in nums {
                            push_indent(out, indent + 1);
                            let _ = writeln!(out, "case {c}:");
                        }
                        self.print_items(body, indent + 2, out);
                    }
                    if !default_body.is_empty() {
                        push_indent(out, indent + 1);
                        out.push_str("default:\n");
                        self.print_items(default_body, indent + 2, out);
                    }
                    push_indent(out, indent);
                    out.push_str("}\n");
                }
            }
        }
    }

    fn print_stmt(&mut self, st: &Stmt, indent: usize, out: &mut String) {
        push_indent(out, indent);
        match st {
            Stmt::Assign { va, dst, src, .. } => {
                if let LVal::Var { id, ty } = dst {
                    if indent == 1 && self.inline_decls.contains(id) && self.declared.insert(*id) {
                        let resolved_ty = self.var_types.get(id).copied().unwrap_or(*ty);
                        let _ = write!(out, "{} ", resolved_ty.ctype());
                    }
                }
                write_lval(out, dst);
                out.push_str(" = ");
                write_expr(out, src, 0, NumStyle::Auto, false);
                out.push(';');
                push_addr_comment(out, *va, self.addr_comments);
            }
            Stmt::Call {
                va,
                ret_var,
                target,
                args,
                ..
            } => {
                if let Some((vid, ty)) = ret_var {
                    if indent == 1 && self.inline_decls.contains(vid) && self.declared.insert(*vid)
                    {
                        let resolved_ty = self.var_types.get(vid).copied().unwrap_or(*ty);
                        let _ = write!(out, "{} ", resolved_ty.ctype());
                    }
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
                out.push_str(");");
                push_addr_comment(out, *va, self.addr_comments);
            }
            Stmt::Return { va, value } => {
                match value {
                    Some(v) => {
                        out.push_str("return ");
                        write_expr(out, v, 0, NumStyle::Auto, false);
                        out.push(';');
                    }
                    None => out.push_str("return;"),
                }
                push_addr_comment(out, *va, self.addr_comments);
            }
            Stmt::Asm { va, text, .. } => {
                out.push_str("asm(\"");
                write_escaped(out, text);
                out.push_str("\");");
                push_addr_comment(out, *va, self.addr_comments);
            }
        }
        out.push('\n');
    }
}

fn write_lval(out: &mut String, lval: &LVal) {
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

fn write_field_access(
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

fn write_expr(out: &mut String, expr: &Expr, depth: usize, style: NumStyle, ptr_arith: bool) {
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

fn is_bitwise(op: BinOp) -> bool {
    matches!(op, BinOp::And | BinOp::Or | BinOp::Xor)
}

/// Whether an expression is a condition: a comparison, a logical
/// negation of one, or an `&&`/`||` combination of conditions. Such
/// expressions are 0/1-valued.
fn is_condition_expr(e: &Expr) -> bool {
    match e {
        Expr::Binary(op, a, b) if op.is_cmp() => true,
        Expr::Binary(BinOp::And | BinOp::Or, a, b) => is_condition_expr(a) && is_condition_expr(b),
        Expr::Unary(UnaryOp::LogNot, inner) => is_condition_expr(inner),
        _ => false,
    }
}

/// Whether an expression prints as logical `||`: an `Or` whose
/// operands are both conditions.
fn is_logical_or_expr(e: &Expr) -> bool {
    match e {
        Expr::Binary(BinOp::Or, a, b) => is_condition_expr(a) && is_condition_expr(b),
        _ => false,
    }
}

fn is_arith_or_shift(op: BinOp) -> bool {
    !op.is_cmp() && !is_bitwise(op)
}

fn op_precedence(op: BinOp) -> u8 {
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

fn needs_child_paren(child: &Expr, parent_op: BinOp, is_left: bool) -> bool {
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

fn write_reg(out: &mut String, r: u8, bits: u8) {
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
            _ => {
                let _ = write!(out, "x{r}");
            }
        },
    }
}

/// Whether an `Expr::Raw` string may be printed verbatim: a numeric
/// literal or an FP/SIMD register name. Anything else is an undefined
/// identifier or not valid C.
fn raw_prints_verbatim(s: &str) -> bool {
    is_numeric_literal(s) || is_fp_reg_name(s) || is_stack_addr_name(s) || is_valid_ident(s)
}

/// A bare C identifier (`stxr_status`, `tpidr_el0`, `cond_lt`):
/// printing it verbatim keeps conditions like `stxr_status != 0`
/// readable instead of masking the value with a comment and 0.
fn is_valid_ident(s: &str) -> bool {
    // Bare or `::`-qualified identifiers (`stxr_status`,
    // `FCoreDelegates::OnPreExit`) print verbatim.
    s.split("::").all(|seg| {
        let mut chars = seg.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            }
            _ => false,
        }
    })
}

fn is_numeric_literal(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    // Decimal integer / float: [+-]? digits [. digits]? [(e|E) [+-]? digits]?
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    let mut digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            i += 1;
        }
        let mut edigits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            edigits += 1;
        }
        if edigits == 0 {
            return false;
        }
    }
    i == b.len()
}

/// Whether an `Expr::Raw` string is the address of a stack slot
/// (`&stack_0x<hex>`): a genuine address-of expression, printed verbatim.
fn is_stack_addr_name(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("&stack_0x") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_fp_reg_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b.len() > 3 {
        return false;
    }
    if !matches!(b[0], b's' | b'd' | b'q' | b'h' | b'b') {
        return false;
    }
    if !b[1..].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    s[1..].parse::<u8>().map(|n| n <= 31).unwrap_or(false)
}

/// Makes a `Raw` string safe to embed in a `/*... */` comment:
/// breaks the comment terminator and replaces control characters,
/// caps length.
fn sanitize_raw_comment(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(128));
    for ch in s.chars().take(128) {
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out.replace("*/", "* /")
}

/// Prints one statement inline, without indentation or a trailing
/// semicolon/newline — for `for (init; cond; step)` headers.
fn write_stmt_inline(out: &mut String, st: &Stmt) {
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
            StructuredItem::BlockStmts { stmts, .. } => {
                for st in stmts {
                    collect_locals_stmt(st, set);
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
            StructuredItem::While { cond, body } => {
                if let Some(c) = cond {
                    collect_locals_expr(c, set);
                }
                collect_locals_items(body, set);
            }
            StructuredItem::DoWhile { cond, body } => {
                collect_locals_expr(cond, set);
                collect_locals_items(body, set);
            }
            StructuredItem::For {
                init,
                cond,
                step,
                body,
            } => {
                collect_locals_stmt(init, set);
                collect_locals_expr(cond, set);
                collect_locals_stmt(step, set);
                collect_locals_items(body, set);
            }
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

fn collect_locals_stmt(st: &Stmt, set: &mut BTreeSet<u32>) {
    match st {
        Stmt::Assign { dst, src, .. } => {
            if let LVal::Var { id, .. } = dst {
                set.insert(*id);
            } else if let LVal::Field { base, .. } = dst {
                collect_locals_expr(base, set);
            } else if let LVal::Mem { addr, .. } = dst {
                collect_locals_expr(addr, set);
            }
            collect_locals_expr(src, set);
        }
        Stmt::Call { ret_var, args, .. } => {
            if let Some((id, _)) = ret_var {
                set.insert(*id);
            }
            for a in args {
                collect_locals_expr(a, set);
            }
        }
        Stmt::Return { value: Some(v), .. } => collect_locals_expr(v, set),
        _ => {}
    }
}

fn collect_locals_expr(expr: &Expr, set: &mut BTreeSet<u32>) {
    match expr {
        Expr::Var { id, .. } => {
            set.insert(*id);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn render_expr(e: &Expr) -> String {
        let mut out = String::new();
        write_expr(&mut out, e, 0, NumStyle::Auto, false);
        out
    }

    #[test]
    fn sxt32_sign_extends_from_bit_31() {
        // `(int64_t)` alone would zero-extend a `uint32_t`
        // inner value; the print must reinterpret the low 32 bits as
        // signed first.
        let e = Expr::Unary(UnaryOp::Sxt32, Box::new(Expr::Var { id: 5, bits: 32 }));
        assert_eq!(render_expr(&e), "(int64_t)(int32_t)v5");
        // Non-atom inner value keeps its parentheses.
        let e2 = Expr::Unary(
            UnaryOp::Sxt32,
            Box::new(Expr::Binary(
                BinOp::Add,
                Box::new(Expr::Arg { index: 1, bits: 32 }),
                Box::new(Expr::Imm(1)),
            )),
        );
        assert_eq!(render_expr(&e2), "(int64_t)(int32_t)(a2 + 1)");
        // The other sign/zero-extension casts are unchanged.
        assert_eq!(
            render_expr(&Expr::Unary(
                UnaryOp::Zxt32,
                Box::new(Expr::Var { id: 5, bits: 32 })
            )),
            "(uint32_t)v5"
        );
    }

    #[test]
    fn raw_prints_comment_placeholder_not_identifier() {
        // `cond_b.hi` is not valid C at all and keeps the
        // comment-marked `0` form. Bare identifiers (`switch_idx`,
        // `indirect_target`, `stxr_status`) print verbatim: they are
        // undefined names, but conditions like `stxr_status != 0`
        // stay readable instead of collapsing to `0 != 0`.
        assert_eq!(
            render_expr(&Expr::Raw("cond_b.hi".to_string())),
            "/* raw: cond_b.hi */ 0"
        );
        assert_eq!(
            render_expr(&Expr::Raw("switch_idx".to_string())),
            "switch_idx"
        );
        assert_eq!(
            render_expr(&Expr::Raw("indirect_target".to_string())),
            "indirect_target"
        );
        assert_eq!(
            render_expr(&Expr::Raw("stxr_status".to_string())),
            "stxr_status"
        );
        // A comment terminator inside the text must not break out.
        assert_eq!(
            render_expr(&Expr::Raw("a*/b".to_string())),
            "/* raw: a* /b */ 0"
        );
        // Genuine values still print verbatim: float literals and
        // FP/SIMD register names.
        assert_eq!(render_expr(&Expr::Raw("2.0".to_string())), "2.0");
        assert_eq!(render_expr(&Expr::Raw("0.0".to_string())), "0.0");
        assert_eq!(render_expr(&Expr::Raw("s0".to_string())), "s0");
        assert_eq!(render_expr(&Expr::Raw("d12".to_string())), "d12");
    }

    #[test]
    fn or_of_conditions_prints_logical_or() {
        // An `Or` of two comparisons is 0/1-valued, so it prints as
        // logical `||` (with short-circuit semantics) rather than `|`.
        let cmp = |id: u32| {
            Expr::Binary(
                BinOp::Eq,
                Box::new(Expr::Var { id, bits: 64 }),
                Box::new(Expr::Imm(0)),
            )
        };
        let e = Expr::Binary(BinOp::Or, Box::new(cmp(1)), Box::new(cmp(2)));
        assert_eq!(render_expr(&e), "v1 == 0 || v2 == 0");
        // A plain `Or` of non-conditions still prints `|`.
        let e2 = Expr::Binary(
            BinOp::Or,
            Box::new(Expr::Var { id: 1, bits: 64 }),
            Box::new(Expr::Var { id: 2, bits: 64 }),
        );
        assert_eq!(render_expr(&e2), "v1 | v2");
        // A `||` under a bitwise parent needs parentheses (`||`
        // binds looser than `|`).
        let e3 = Expr::Binary(
            BinOp::Or,
            Box::new(e),
            Box::new(Expr::Var { id: 3, bits: 64 }),
        );
        assert_eq!(render_expr(&e3), "(v1 == 0 || v2 == 0) | v3");
    }

    #[test]
    fn depth_overflow_prints_parenthesized_placeholder() {
        // A literal `...` is not a valid C expression.
        let mut e = Expr::Imm(1);
        for _ in 0..24 {
            e = Expr::Binary(BinOp::Add, Box::new(e), Box::new(Expr::Imm(1)));
        }
        let out = render_expr(&e);
        assert!(
            out.contains("(/* truncated */ 0)"),
            "depth overflow must print a parenthesized placeholder: {out}"
        );
        assert!(
            !out.contains("..."),
            "no bare `...` may remain in the output: {out}"
        );
    }

    #[test]
    fn field_access_cast_wraps_whole_access() {
        // `(int)a1->field_0x10` only works because `->` binds
        // tighter than the cast; the cast must wrap the whole access.
        let e = Expr::Field {
            base: Box::new(Expr::Arg { index: 0, bits: 64 }),
            off: 0x10,
            width: 4,
            signed: true,
        };
        assert_eq!(render_expr(&e), "(int)(a1->field_0x10)");
        let e2 = Expr::Field {
            base: Box::new(Expr::Arg { index: 0, bits: 64 }),
            off: 0x10,
            width: 4,
            signed: false,
        };
        assert_eq!(render_expr(&e2), "a1->field_0x10");
    }
}
