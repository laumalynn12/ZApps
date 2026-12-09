use super::*;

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
