use super::*;

pub(super) struct PrintCtx<'a> {
    pub(super) var_types: &'a HashMap<u32, ValType>,
    pub(super) inline_decls: &'a HashSet<u32>,
    pub(super) declared: HashSet<u32>,
    pub(super) referenced_labels: &'a BTreeSet<usize>,
    pub(super) addr_comments: bool,
}

impl<'a> PrintCtx<'a> {
    pub(super) fn print_items(&mut self, items: &[StructuredItem], indent: usize, out: &mut String) {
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

    pub(super) fn print_stmt(&mut self, st: &Stmt, indent: usize, out: &mut String) {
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
