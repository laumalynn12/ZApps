use super::*;

pub(super) fn collect_locals_items(items: &[StructuredItem], set: &mut BTreeSet<u32>) {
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

pub(super) fn collect_locals_stmt(st: &Stmt, set: &mut BTreeSet<u32>) {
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

pub(super) fn collect_locals_expr(expr: &Expr, set: &mut BTreeSet<u32>) {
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
