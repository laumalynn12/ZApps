use super::*;

pub(super) fn compact_var_ids(
    blocks: &mut [LiftedBlock],
    old_types: &HashMap<u32, ValType>,
) -> (HashMap<u32, ValType>, HashSet<u32>) {
    let mut mapping: HashMap<u32, u32> = HashMap::new();
    let mut new_types: HashMap<u32, ValType> = HashMap::new();
    let mut def_counts: HashMap<u32, usize> = HashMap::new();
    let mut next_id = 1u32;

    let mut remap_id = |old: u32, ty: Option<ValType>| -> u32 {
        // Stack slots are function-wide named locals (`stack_0x<off>`):
        // never renumber them, or a spill in one block and its reload
        // in another would name different locals.
        if is_stack_var_id(old) {
            let final_ty =
                ty.unwrap_or_else(|| old_types.get(&old).copied().unwrap_or(ValType::I64));
            new_types.entry(old).or_insert(final_ty);
            return old;
        }
        let nid = *mapping.entry(old).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            id
        });
        let final_ty = ty.unwrap_or_else(|| old_types.get(&old).copied().unwrap_or(ValType::I64));
        new_types.entry(nid).or_insert(final_ty);
        nid
    };

    for blk in blocks.iter_mut() {
        for st in blk.stmts.iter_mut() {
            match st {
                Stmt::Assign { dst, src, ty, .. } => {
                    *src = src.clone().map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    });
                    match dst {
                        LVal::Var { id, ty: vty } => {
                            let nid = remap_id(*id, Some(*ty));
                            *id = nid;
                            *vty = *ty;
                            *def_counts.entry(nid).or_insert(0) += 1;
                        }
                        LVal::Field { base, .. } => {
                            *base = base.clone().map_vars(&mut |id, bits| Expr::Var {
                                id: remap_id(id, None),
                                bits,
                            });
                        }
                        LVal::Mem { addr, .. } => {
                            *addr = addr.clone().map_vars(&mut |id, bits| Expr::Var {
                                id: remap_id(id, None),
                                bits,
                            });
                        }
                        _ => {}
                    }
                }
                Stmt::Call { ret_var, args, .. } => {
                    for a in args.iter_mut() {
                        *a = a.clone().map_vars(&mut |id, bits| Expr::Var {
                            id: remap_id(id, None),
                            bits,
                        });
                    }
                    if let Some((id, vty)) = ret_var {
                        let nid = remap_id(*id, Some(*vty));
                        *id = nid;
                        *def_counts.entry(nid).or_insert(0) += 1;
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    *v = v.clone().map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    });
                }
                _ => {}
            }
        }
        match &mut blk.term {
            BlockTerm::CondBranch { cond, .. } => {
                *cond = cond.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::Switch { index, .. } => {
                *index = index.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::Return { value: Some(v), .. } => {
                *v = v.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            BlockTerm::TailCall { args, .. } => {
                let mut next = Vec::with_capacity(args.len());
                for a in args.drain(..) {
                    next.push(a.map_vars(&mut |id, bits| Expr::Var {
                        id: remap_id(id, None),
                        bits,
                    }));
                }
                *args = next;
            }
            BlockTerm::IndirectJump { target, .. } => {
                *target = target.clone().map_vars(&mut |id, bits| Expr::Var {
                    id: remap_id(id, None),
                    bits,
                });
            }
            _ => {}
        }
    }

    let single_defs = def_counts
        .into_iter()
        .filter(|(_, c)| *c == 1)
        .map(|(id, _)| id)
        .collect();
    (new_types, single_defs)
}

pub(super) fn infer_params(
    blocks: &[LiftedBlock],
    entry_live: u32,
    var_types: &HashMap<u32, ValType>,
) -> (usize, [ParamKind; 8]) {
    let mut usage = [ArgUsage::default(); 8];
    // Collect actual register widths and pointer dereferences before applying live-in fallback.
    let mut def_sources: HashMap<u32, Expr> = HashMap::new();
    for blk in blocks {
        for st in &blk.stmts {
            if let Stmt::Assign {
                dst: LVal::Var { id, .. },
                src,
                ..
            } = st
            {
                def_sources.insert(*id, src.clone());
            }
        }
    }

    let mark_addr_or_field = |base_expr: &Expr, u: &mut [ArgUsage; 8]| {
        mark_ptr_base_arg(base_expr, u);
        if let Expr::Var { id, .. } = base_expr {
            if let Some(src) = def_sources.get(id) {
                mark_ptr_base_arg(src, u);
            }
        }
    };

    // Bare `Raw("sN"/"dN")` FP reads (an argument register never
    // defined in the function, e.g. after an `asm` cleared the FP
    // slot) still mark the FP argument usage for that slot.
    let note_fp_raw_usage = |e: &Expr, u: &mut [ArgUsage; 8]| {
        let mut raws = Vec::new();
        e.collect_fp_raws(&mut raws);
        for (r, bits) in raws {
            if (r as usize) < 8 {
                if bits == 32 {
                    u[r as usize].read_f32 = true;
                } else {
                    u[r as usize].read_f64 = true;
                }
            }
        }
    };

    for blk in blocks {
        for st in &blk.stmts {
            match st {
                Stmt::Assign { dst, src, .. } => {
                    match dst {
                        LVal::Field { base, .. } => mark_addr_or_field(base, &mut usage),
                        LVal::Mem { addr, .. } => mark_addr_or_field(addr, &mut usage),
                        _ => {}
                    }
                    src.collect_arg_usage(&mut usage);
                    note_fp_raw_usage(src, &mut usage);
                }
                Stmt::Call { args, .. } => {
                    for a in args {
                        a.collect_arg_usage(&mut usage);
                        note_fp_raw_usage(a, &mut usage);
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    v.collect_arg_usage(&mut usage);
                    note_fp_raw_usage(v, &mut usage);
                }
                _ => {}
            }
        }
        match &blk.term {
            BlockTerm::CondBranch { cond, .. } => {
                cond.collect_arg_usage(&mut usage);
                note_fp_raw_usage(cond, &mut usage);
            }
            BlockTerm::Switch { index, .. } => {
                index.collect_arg_usage(&mut usage);
                note_fp_raw_usage(index, &mut usage);
            }
            BlockTerm::Return { value: Some(v), .. } => {
                v.collect_arg_usage(&mut usage);
                note_fp_raw_usage(v, &mut usage);
            }
            BlockTerm::TailCall { args, .. } => {
                for a in args {
                    a.collect_arg_usage(&mut usage);
                    note_fp_raw_usage(a, &mut usage);
                }
            }
            BlockTerm::IndirectJump { target, .. } => {
                target.collect_arg_usage(&mut usage);
                note_fp_raw_usage(target, &mut usage);
            }
            _ => {}
        }
    }

    let _ = var_types;
    for (r, u) in usage.iter_mut().enumerate() {
        if ((entry_live >> r) & 1) != 0 && !u.used_as_ptr && !u.read_32 && !u.read_64 {
            u.read_64 = true;
        }
    }
    let mut highest_used = 0usize;
    let mut kinds = [ParamKind::Int64; 8];
    for (i, u) in usage.iter().enumerate() {
        let used = u.used_as_ptr || u.read_64 || u.read_32 || u.read_f32 || u.read_f64;
        if used {
            highest_used = i + 1;
        }
        // FP argument registers (`sN`/`dN`) type the parameter
        // `float`/`double`. A slot read both as an integer and as a
        // float is ambiguous (one slot per register number, while
        // the ABI keeps separate GPR/FP arg sequences); the FP
        // reading wins, since an integer reading of the same number
        // usually comes from the `wN` half of an FP value.
        kinds[i] = if u.used_as_ptr {
            ParamKind::Ptr
        } else if u.read_f32 && !u.read_f64 {
            ParamKind::F32
        } else if u.read_f64 {
            ParamKind::F64
        } else if u.read_32 && !u.read_64 {
            ParamKind::Int32
        } else {
            ParamKind::Int64
        };
    }
    (highest_used, kinds)
}
