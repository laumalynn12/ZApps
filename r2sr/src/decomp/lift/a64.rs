use super::*;

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub(super) fn lift_a64_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        adrp_pages: &mut [Option<u64>; 33],
        last_cmp: &mut Option<CmpFlags>,
        fp_versions: &mut [Option<u32>; 32],
        gpr_imm: &mut [Option<u64>; 32],
    ) {
        let mn = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);
        // The value this instruction writes is unknown from here on
        // (except for the `mov*` arms below, which re-fill it from the
        // pre-instruction snapshot). `movk` reads the previous value,
        // so it must use `prev_imm`, not the cleared table.
        let prev_imm = *gpr_imm;
        clear_imm_mask(gpr_imm, insn.a64_regs_written);

        // Call instruction (bl / blr)
        if insn.is_call {
            let (tva, tname, args) = self.resolve_call_info(insn);
            stmts.push(Stmt::Call {
                va: insn.va,
                ret_reg: Some(0),
                ret_var: None,
                target_va: tva,
                target: tname,
                args,
                is_tail: false,
            });
            *last_cmp = None;
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            return;
        }

        // ADRP page tracking
        if let Some((rd, page)) = insn.adrp_reg {
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            if (rd as usize) < adrp_pages.len() {
                adrp_pages[rd as usize] = Some(page);
            }
            stmts.push(Stmt::Assign {
                va: insn.va,
                dst: LVal::Reg { reg: rd, bits: 64 },
                src: self.resolve_va_expr(page),
                ty: ValType::Ptr,
            });
            return;
        }

        // ADD immediate pair (preserving exact w/x width + folding ADRP+ADD)
        if let Some((rd, rn, imm)) = insn.add_imm_pair {
            let rd_bits = ops
                .first()
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(64);
            let rn_bits = ops
                .get(1)
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(rd_bits);

            let resolved_va = if (rn as usize) < adrp_pages.len() {
                adrp_pages[rn as usize].map(|page| (page as i64).wrapping_add(imm) as u64)
            } else {
                None
            };
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            if rd == REG_SP || rd == REG_ZERO {
                return;
            }
            // `[sp, #off]` is a stable stack variable under the
            // fixed-SP model, so `add x2, sp, #8` is the address
            // of that slot — not `sp + 8`.
            if rn == REG_SP && imm >= 0 {
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg {
                        reg: rd,
                        bits: rd_bits,
                    },
                    src: Expr::Raw(format!("&stack_0x{imm:x}")),
                    ty: ValType::Ptr,
                });
                return;
            }
            if let Some(va) = resolved_va {
                let expr = self.resolve_va_expr(va);
                let ty = if matches!(expr, Expr::StrLit(_) | Expr::Sym { .. }) {
                    ValType::Ptr
                } else {
                    ValType::U64
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg {
                        reg: rd,
                        bits: rd_bits,
                    },
                    src: expr,
                    ty,
                });
                return;
            }
            let src_reg = Expr::Reg {
                reg: rn,
                bits: rn_bits,
            };
            let src = if imm == 0 {
                src_reg
            } else if imm < 0 {
                Expr::Binary(
                    BinOp::Sub,
                    Box::new(src_reg),
                    Box::new(Expr::Imm((-imm) as u64)),
                )
            } else {
                Expr::Binary(
                    BinOp::Add,
                    Box::new(src_reg),
                    Box::new(Expr::Imm(imm as u64)),
                )
            };
            let ty = ValType::from_bits(rd_bits, true);
            stmts.push(Stmt::Assign {
                va: insn.va,
                dst: LVal::Reg {
                    reg: rd,
                    bits: rd_bits,
                },
                src,
                ty,
            });
            if mn == "adds" {
                *last_cmp = Some(CmpFlags::plain(
                    Expr::Reg { reg: rd, bits: rd_bits },
                    Expr::Imm(0),
                    false,
                ));
            }
            return;
        }

        // SUB immediate pair
        if let Some((rd, rn, imm)) = insn.sub_imm_pair {
            let rd_bits = ops
                .first()
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(64);
            let rn_bits = ops
                .get(1)
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(rd_bits);
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            if rd == REG_SP || rd == REG_ZERO {
                return;
            }
            let src_reg = Expr::Reg {
                reg: rn,
                bits: rn_bits,
            };
            let src = if imm == 0 {
                src_reg
            } else {
                Expr::Binary(
                    BinOp::Sub,
                    Box::new(src_reg),
                    Box::new(Expr::Imm(imm as u64)),
                )
            };
            stmts.push(Stmt::Assign {
                va: insn.va,
                dst: LVal::Reg {
                    reg: rd,
                    bits: rd_bits,
                },
                src,
                ty: ValType::from_bits(rd_bits, true),
            });
            if mn == "subs" {
                *last_cmp = Some(CmpFlags::plain(
                    Expr::Reg { reg: rd, bits: rd_bits },
                    Expr::Imm(0),
                    false,
                ));
            }
            return;
        }

        // Explicit CMP immediate
        if let Some((rn, imm)) = insn.cmp_imm {
            let rn_bits = ops
                .first()
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(64);
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            *last_cmp = Some(CmpFlags::plain(
                Expr::Reg {
                    reg: rn,
                    bits: rn_bits,
                },
                Expr::Imm(imm),
                false,
            ));
            return;
        }

        // Move register pair
        if let Some((rd, rn)) = insn.mov_pair {
            let rd_bits = ops
                .first()
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(64);
            let rn_bits = ops
                .get(1)
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(rd_bits);
            if rd < 31 && rn < 31 {
                if let Some(p) = adrp_pages[rn as usize] {
                    clear_adrp_mask(adrp_pages, insn.a64_regs_written);
                    adrp_pages[rd as usize] = Some(p);
                } else {
                    clear_adrp_mask(adrp_pages, insn.a64_regs_written);
                }
                if let Some(v) = prev_imm[rn as usize] {
                    gpr_imm[rd as usize] = Some(v);
                }
            } else {
                clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            }
            if rd != REG_SP && rd != REG_ZERO {
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg {
                        reg: rd,
                        bits: rd_bits,
                    },
                    src: Expr::Reg {
                        reg: rn,
                        bits: rn_bits,
                    },
                    ty: ValType::from_bits(rd_bits, false),
                });
            }
            return;
        }

        // Move immediate / ADR literal
        if let Some((rd, val)) = insn.mov_imm {
            let rd_bits = ops
                .first()
                .and_then(|t| parse_a64_reg_bits(t))
                .map(|(_, b)| b)
                .unwrap_or(64);
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            if rd != REG_SP && rd != REG_ZERO {
                if (rd as usize) < gpr_imm.len() {
                    gpr_imm[rd as usize] = Some(val);
                }
                let src = if insn.literal_va.is_some() {
                    self.resolve_va_expr(val)
                } else {
                    Expr::Imm(val)
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg {
                        reg: rd,
                        bits: rd_bits,
                    },
                    src,
                    ty: ValType::from_bits(rd_bits, false),
                });
            }
            return;
        }

        // Memory loads & stores (parsing full bracket scale/extend `[base, idx, sxtw/lsl #n]`)
        if let Some(mem) = insn.mem_op {
            let mut parsed_mem = parse_a64_mem_brackets(&insn.operands).unwrap_or(ParsedMem {
                base_reg: mem.base,
                index: mem.index.map(|i| (i, 64)),
                disp: mem.disp,
                scale: 1,
                extend: None,
            });
            let adrp_resolved_va = if parsed_mem.index.is_none()
                && (parsed_mem.base_reg as usize) < adrp_pages.len()
            {
                adrp_pages[parsed_mem.base_reg as usize]
                    .map(|page| (page as i64).wrapping_add(parsed_mem.disp) as u64)
            } else {
                None
            };
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);

            // writeback, self-overwriting base: when the access
            // overwrites its own base register (`ldr x0, [x0, #8]!`),
            // the base update must be emitted BEFORE the access — a
            // later `base = base + disp` would read the just-loaded
            // value. The access is then re-expressed against the
            // advanced base (pre-index: disp 0; post-index: -disp).
            // Measured 0 occurrences in a 256 KiB `.text` sample, but
            // the ordering is free to keep correct.
            let mut mem = mem;
            if mem.writeback && mem.base != REG_SP && mem_base_overwritten(&mn, &ops, &mem) {
                push_writeback(stmts, insn.va, &mem);
                mem.writeback = false;
                parsed_mem.disp = if mem.pre_index {
                    0
                } else {
                    0i64.wrapping_sub(mem.disp)
                };
            }

            // Exclusive stores (`stlxr`/`stxr`/`stxp`/…).
            // Operand 0 is the STATUS register; the stored value is
            // operand 1 (operands 1 and 2 for pairs). The old code stored
            // operand 0 — the status — into memory and never assigned it,
            // so `*[x9] = w11` was lifted and the retrying `cbnz w11`
            // read a stale `w11`.
            if is_exclusive_store(&mn) {
                let is_pair = matches!(mn.as_str(), "stxp" | "stlxp");
                let value_expr = |tok: Option<&&str>| -> Expr {
                    match tok.and_then(|t| parse_a64_reg_bits(t)) {
                        Some((REG_ZERO, _)) => Expr::Imm(0),
                        Some((r, b)) => Expr::Reg { reg: r, bits: b },
                        None => Expr::Imm(0),
                    }
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                    src: value_expr(ops.get(1)),
                    ty: ValType::from_load(mem.width_bytes, false),
                });
                if is_pair {
                    let mut p2 = parsed_mem;
                    p2.disp = p2.disp.wrapping_add(mem.width_bytes as i64);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: self.make_store_lval(insn.va, p2, mem.width_bytes),
                        src: value_expr(ops.get(2)),
                        ty: ValType::from_load(mem.width_bytes, false),
                    });
                }
                // Status result: 0 = store succeeded, 1 = failed. The
                // outcome is not statically known, so keep it opaque
                // (`stxr_status`) instead of inventing a value; the
                // following `cbnz w11, retry` then tests the real thing.
                if let Some((sr, sb)) = ops.first().and_then(|s| parse_a64_reg_bits(s)) {
                    if sr != REG_ZERO {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: sr, bits: sb },
                            src: Expr::Raw("stxr_status".to_string()),
                            ty: ValType::from_bits(sb, false),
                        });
                    }
                }
                push_writeback(stmts, insn.va, &mem);
                return;
            }

            // Handle ldp / stp pair instructions cleanly
            if mn == "ldp" && ops.len() >= 3 {
                if let (Some((r1, b1)), Some((r2, b2))) =
                    (parse_a64_reg_bits(ops[0]), parse_a64_reg_bits(ops[1]))
                {
                    if r1 < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: r1, bits: b1 },
                            src: self.make_load_expr(insn.va, parsed_mem, mem.width_bytes, false),
                            ty: ValType::from_load(mem.width_bytes, false),
                        });
                    }
                    if r2 < 31 {
                        let mut p2 = parsed_mem;
                        p2.disp = p2.disp.wrapping_add(mem.width_bytes as i64);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: r2, bits: b2 },
                            src: self.make_load_expr(insn.va, p2, mem.width_bytes, false),
                            ty: ValType::from_load(mem.width_bytes, false),
                        });
                    }
                    push_writeback(stmts, insn.va, &mem);
                    return;
                }
            }
            if mn == "stp" && ops.len() >= 3 {
                if let (Some((r1, b1)), Some((r2, b2))) =
                    (parse_a64_reg_bits(ops[0]), parse_a64_reg_bits(ops[1]))
                {
                    let v1 = if r1 == REG_ZERO {
                        Expr::Imm(0)
                    } else {
                        Expr::Reg { reg: r1, bits: b1 }
                    };
                    let v2 = if r2 == REG_ZERO {
                        Expr::Imm(0)
                    } else {
                        Expr::Reg { reg: r2, bits: b2 }
                    };
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                        src: v1,
                        ty: ValType::from_load(mem.width_bytes, false),
                    });
                    let mut p2 = parsed_mem;
                    p2.disp = p2.disp.wrapping_add(mem.width_bytes as i64);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: self.make_store_lval(insn.va, p2, mem.width_bytes),
                        src: v2,
                        ty: ValType::from_load(mem.width_bytes, false),
                    });
                    push_writeback(stmts, insn.va, &mem);
                    return;
                }
            }

            // FP/SIMD loads & stores (`ldr`/`str`/`ldp`/
            // `stp` on `s`/`d`/`q` regs). The old code dropped FP loads
            // (the `mem.reg` fallback is SP, so `dst == SP` returned
            // silently) and stored `sp` as the value of FP stores.
            // FP registers live in versioned lift-minted `Var`s; the
            // load/store width comes from `mem.width_bytes` (`s` = 4,
            // `d` = 8, `q` = 16).
            if mem.is_fp {
                let fp_ty = ValType::from_fp_width(mem.width_bytes);
                if mn == "ldp" && ops.len() >= 3 {
                    if let (Some((r1, _)), Some((r2, _))) =
                        (parse_a64_fp_reg(ops[0]), parse_a64_fp_reg(ops[1]))
                    {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, r1, fp_ty),
                            src: self.make_load_expr(insn.va, parsed_mem, mem.width_bytes, false),
                            ty: fp_ty,
                        });
                        let mut p2 = parsed_mem;
                        p2.disp = p2.disp.wrapping_add(mem.width_bytes as i64);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, r2, fp_ty),
                            src: self.make_load_expr(insn.va, p2, mem.width_bytes, false),
                            ty: fp_ty,
                        });
                        push_writeback(stmts, insn.va, &mem);
                        return;
                    }
                }
                if mn == "stp" && ops.len() >= 3 {
                    if let (Some((r1, b1)), Some((r2, b2))) =
                        (parse_a64_fp_reg(ops[0]), parse_a64_fp_reg(ops[1]))
                    {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                            src: fp_read_expr(fp_versions, r1, b1),
                            ty: fp_ty,
                        });
                        let mut p2 = parsed_mem;
                        p2.disp = p2.disp.wrapping_add(mem.width_bytes as i64);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, p2, mem.width_bytes),
                            src: fp_read_expr(fp_versions, r2, b2),
                            ty: fp_ty,
                        });
                        push_writeback(stmts, insn.va, &mem);
                        return;
                    }
                }
                if let Some((fr, fb)) = ops.first().and_then(|s| parse_a64_fp_reg(s)) {
                    if mem.is_write {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                            src: fp_read_expr(fp_versions, fr, fb),
                            ty: fp_ty,
                        });
                    } else {
                        // ADRP-resolved float constant in `.rodata`
                        // (the FP analogue of the pointer resolution in
                        // the generic load path below).
                        let src = self
                            .fp_load_const(adrp_resolved_va, mem.width_bytes)
                            .unwrap_or_else(|| {
                                self.make_load_expr(insn.va, parsed_mem, mem.width_bytes, false)
                            });
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fr, fp_ty),
                            src,
                            ty: fp_ty,
                        });
                    }
                    push_writeback(stmts, insn.va, &mem);
                    return;
                }
                // Unrecognised FP operand shape: the generic path below
                // would print `sp` as the value, which is worse than a
                // visible `asm(...)` fallback.
                let txt = format!("{mn} {}", insn.operands);
                stmts.push(Stmt::Asm {
                    va: insn.va,
                    text: txt,
                    writes: insn.a64_regs_written,
                });
                push_writeback(stmts, insn.va, &mem);
                return;
            }

            // `ldpsw` loads two sign-extended 32-bit words; the generic
            // path below only lifts the first register (`mem.reg2`).
            if mn == "ldpsw" && ops.len() >= 3 {
                if let (Some((r1, b1)), Some((r2, b2))) =
                    (parse_a64_reg_bits(ops[0]), parse_a64_reg_bits(ops[1]))
                {
                    if r1 < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: r1, bits: b1 },
                            src: self.make_load_expr(insn.va, parsed_mem, 4, true),
                            ty: ValType::I64,
                        });
                    }
                    if r2 < 31 {
                        let mut p2 = parsed_mem;
                        p2.disp = p2.disp.wrapping_add(4);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: r2, bits: b2 },
                            src: self.make_load_expr(insn.va, p2, 4, true),
                            ty: ValType::I64,
                        });
                    }
                    push_writeback(stmts, insn.va, &mem);
                    return;
                }
            }

            if mem.is_write {
                let (src_reg, src_bits) = ops
                    .first()
                    .and_then(|s| parse_a64_reg_bits(s))
                    .unwrap_or((mem.reg, if mem.width_bytes <= 4 { 32 } else { 64 }));
                let val_expr = if src_reg == REG_ZERO {
                    Expr::Imm(0)
                } else {
                    Expr::Reg {
                        reg: src_reg,
                        bits: src_bits,
                    }
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                    src: val_expr,
                    ty: ValType::from_load(mem.width_bytes, false),
                });
                push_writeback(stmts, insn.va, &mem);
                return;
            } else {
                let (dst_reg, dst_bits) = ops
                    .first()
                    .and_then(|s| parse_a64_reg_bits(s))
                    .unwrap_or((mem.reg, if mem.width_bytes <= 4 { 32 } else { 64 }));
                if dst_reg == REG_SP || dst_reg == REG_ZERO {
                    // Value discarded (`ldr xzr, …`), but a writeback
                    // still moves the base register.
                    push_writeback(stmts, insn.va, &mem);
                    return;
                }
                if let Some(target_va) = adrp_resolved_va {
                    if let Some(got_sym) = self.elf.lookup_got_import(self.data, target_va) {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: dst_reg,
                                bits: dst_bits,
                            },
                            src: Expr::Sym {
                                va: target_va,
                                name: format_func_ident(&got_sym, target_va),
                            },
                            ty: ValType::Ptr,
                        });
                        push_writeback(stmts, insn.va, &mem);
                        return;
                    }
                    if let Some(off) = self.elf.va_to_offset(target_va) {
                        let ptr_val = if mem.width_bytes == 8 {
                            read_u64(self.data, off, self.elf.is_le).ok()
                        } else if mem.width_bytes == 4 {
                            read_u32(self.data, off, self.elf.is_le)
                                .ok()
                                .map(|v| v as u64)
                        } else {
                            None
                        };
                        if let Some(v) = ptr_val {
                            let resolved = self.resolve_va_expr(v);
                            if !matches!(resolved, Expr::Imm(_)) {
                                stmts.push(Stmt::Assign {
                                    va: insn.va,
                                    dst: LVal::Reg {
                                        reg: dst_reg,
                                        bits: dst_bits,
                                    },
                                    src: resolved,
                                    ty: ValType::Ptr,
                                });
                                push_writeback(stmts, insn.va, &mem);
                                return;
                            }
                        }
                    }
                }
                let signed = matches!(mn.as_str(), "ldrsb" | "ldrsh" | "ldrsw");
                let ty = if signed && dst_bits == 64 {
                    ValType::I64
                } else {
                    ValType::from_load(mem.width_bytes, signed)
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg {
                        reg: dst_reg,
                        bits: dst_bits,
                    },
                    src: self.make_load_expr(insn.va, parsed_mem, mem.width_bytes, signed),
                    ty,
                });
                push_writeback(stmts, insn.va, &mem);
                return;
            }
        }

        // Literal LDR (e.g. ldr x8, #0x...)
        if let Some(lit_va) = insn.literal_va {
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            if let Some((rd, rd_bits)) = ops.first().and_then(|s| parse_a64_reg_bits(s)) {
                if rd < 31 {
                    let expr = self.resolve_literal_load(lit_va);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: LVal::Reg {
                            reg: rd,
                            bits: rd_bits,
                        },
                        src: expr,
                        ty: ValType::from_bits(rd_bits, false),
                    });
                    return;
                }
            }
            // FP literal load (`ldr s0, =…`): the pool entry holds the
            // IEEE-754 bits. Only lift when they decode to a finite
            // constant; otherwise fall through to `asm(...)`.
            if let Some((fr, fb)) = ops.first().and_then(|s| parse_a64_fp_reg(s)) {
                let width = (fb / 8).min(16);
                if let Some(src) = self.fp_load_const(Some(lit_va), width) {
                    let fp_ty = ValType::from_fp_width(width);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fr, fp_ty),
                        src,
                        ty: fp_ty,
                    });
                    return;
                }
            }
        }

        clear_adrp_mask(adrp_pages, insn.a64_regs_written);

        // NEON vector arithmetic/logic/immediates on full 128-bit
        // registers (`sub v4.2s, v3.2s, v2.2s`, `movi v8.2s, #1`).
        // Lane semantics are not modelled; whole-register values flow
        // through the FP versioning machinery.
        if let Some(dst) = ops.first().and_then(|t| parse_a64_simd_reg(t)) {
            if mn == "movi" {
                if let Some(imm) = ops.get(1).and_then(|t| parse_imm_u64(t)) {
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, dst, ValType::from_fp_width(16)),
                        src: Expr::Raw(movi_pattern_hex(ops[0], imm)),
                        ty: ValType::from_fp_width(16),
                    });
                    return;
                }
            }
            if matches!(
                mn.as_str(),
                "add" | "sub" | "mul" | "fadd" | "fsub" | "fmul" | "fdiv" | "and" | "orr"
                    | "eor" | "bic"
            ) {
                if let (Some(a), Some(b)) = (
                    simd_operand_expr(fp_versions, ops[1]),
                    ops.get(2).and_then(|t| simd_operand_expr(fp_versions, t)),
                ) {
                    let expr = match mn.as_str() {
                        "add" | "fadd" => Expr::Binary(BinOp::Add, Box::new(a), Box::new(b)),
                        "sub" | "fsub" => Expr::Binary(BinOp::Sub, Box::new(a), Box::new(b)),
                        "mul" | "fmul" => Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b)),
                        "fdiv" => Expr::Binary(BinOp::SDiv, Box::new(a), Box::new(b)),
                        "and" => Expr::Binary(BinOp::And, Box::new(a), Box::new(b)),
                        "orr" => Expr::Binary(BinOp::Or, Box::new(a), Box::new(b)),
                        "bic" => Expr::Binary(
                            BinOp::And,
                            Box::new(a),
                            Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(b))),
                        ),
                        _ => Expr::Binary(BinOp::Xor, Box::new(a), Box::new(b)),
                    };
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, dst, ValType::from_fp_width(16)),
                        src: expr,
                        ty: ValType::from_fp_width(16),
                    });
                    return;
                }
            }
            if matches!(
                mn.as_str(),
                "cmeq" | "cmgt" | "cmlt" | "cmge" | "cmle" | "fmax" | "fmin" | "fmaxnm" | "fminnm"
            ) {
                if let (Some(a), Some(b)) = (
                    simd_operand_expr(fp_versions, ops[1]),
                    ops.get(2).and_then(|t| simd_operand_expr(fp_versions, t)),
                ) {
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, dst, ValType::from_fp_width(16)),
                        src: Expr::Call {
                            target_va: None,
                            target: mn.clone(),
                            args: vec![a, b],
                        },
                        ty: ValType::from_fp_width(16),
                    });
                    return;
                }
            }
        }

        match mn.as_str() {
            "nop" | "hint" | "bti" | "autiasp" | "paciasp" | "clrex" => return,
            "addv" | "fmaxv" | "fminv" | "fmaxnmv" | "fminnmv" if ops.len() >= 2 => {
                // Horizontal reduction: scalar dst (`s0`) over a vector src.
                if let (Some((fd, fb)), Some(src)) = (
                    parse_arm_fp_reg(ops[0]),
                    simd_operand_expr(fp_versions, ops[1]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Call {
                            target_va: None,
                            target: mn.clone(),
                            args: vec![src],
                        },
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "cmp" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, false));
                    return;
                }
            }
            "cmn" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    let rhs_neg = match rhs {
                        Expr::Imm(v) => Expr::SImm(-(v as i64)),
                        other => Expr::Unary(UnaryOp::Neg, Box::new(other)),
                    };
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs_neg, false));
                    return;
                }
            }
            "tst" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, true));
                    return;
                }
            }
            "movk" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(imm)) =
                    (parse_a64_reg_bits(ops[0]), parse_imm_u64(ops[1]))
                {
                    if rd < 31 {
                        let shift = ops
                            .get(2)
                            .and_then(|s| parse_lsl_shift(s))
                            .unwrap_or(0)
                            .min(48);
                        let part = imm.wrapping_shl(shift as u32);
                        let width_mask = if rd_bits == 32 {
                            0xFFFF_FFFFu64
                        } else {
                            u64::MAX
                        };
                        let mask = (!(0xFFFFu64.wrapping_shl(shift as u32))) & width_mask;
                        if let Some(prev) = prev_imm[rd as usize] {
                            gpr_imm[rd as usize] = Some((prev & mask) | (part & width_mask));
                        }
                        let updated = Expr::Binary(
                            BinOp::Or,
                            Box::new(Expr::Binary(
                                BinOp::And,
                                Box::new(Expr::Reg {
                                    reg: rd,
                                    bits: rd_bits,
                                }),
                                Box::new(Expr::Imm(mask)),
                            )),
                            Box::new(Expr::Imm(part)),
                        );
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: updated,
                            ty: ValType::from_bits(rd_bits, false),
                        });
                        return;
                    }
                }
            }
            "movn" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(imm)) =
                    (parse_a64_reg_bits(ops[0]), parse_imm_u64(ops[1]))
                {
                    if rd < 31 {
                        let shift = ops
                            .get(2)
                            .and_then(|s| parse_lsl_shift(s))
                            .unwrap_or(0)
                            .min(48);
                        let raw_val = !imm.wrapping_shl(shift as u32);
                        let expr = if rd_bits == 32 {
                            Expr::SImm((raw_val as i32) as i64)
                        } else {
                            Expr::SImm(raw_val as i64)
                        };
                        if (rd as usize) < gpr_imm.len() {
                            gpr_imm[rd as usize] = Some(raw_val);
                        }
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: expr,
                            ty: ValType::from_bits(rd_bits, true),
                        });
                        return;
                    }
                }
            }
            "cset" | "csetm" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(cc)) =
                    (parse_a64_reg_bits(ops[0]), CondCode::parse(ops[1]))
                {
                    if rd < 31 {
                        let cond = last_cmp
                            .as_ref()
                            .map(|c| c.to_cond_expr(cc))
                            .unwrap_or_else(|| Expr::Raw(format!("cond_{}", ops[1].trim())));
                        let val = if mn == "csetm" {
                            Expr::Ternary {
                                cond: Box::new(cond),
                                t: Box::new(Expr::SImm(-1)),
                                f: Box::new(Expr::Imm(0)),
                            }
                        } else {
                            cond
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: val,
                            // A `cset`/`csetm` result is a
                            // condition — `bool`, not `int`.
                            ty: ValType::Bool,
                        });
                        return;
                    }
                }
            }
            "csel" | "csinc" | "csinv" | "csneg" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(rm), Some(cc)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    operand_to_expr(ops[2]),
                    CondCode::parse(ops[3]),
                ) {
                    if rd < 31 {
                        let cond = last_cmp
                            .as_ref()
                            .map(|c| c.to_cond_expr(cc))
                            .unwrap_or_else(|| Expr::Raw(format!("cond_{}", ops[3].trim())));
                        let f_expr = match mn.as_str() {
                            "csinc" => {
                                Expr::Binary(BinOp::Add, Box::new(rm), Box::new(Expr::Imm(1)))
                            }
                            "csinv" => Expr::Unary(UnaryOp::BitNot, Box::new(rm)),
                            "csneg" => Expr::Unary(UnaryOp::Neg, Box::new(rm)),
                            _ => rm,
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Ternary {
                                cond: Box::new(cond),
                                t: Box::new(rn),
                                f: Box::new(f_expr),
                            },
                            ty: ValType::from_bits(rd_bits, true),
                        });
                        return;
                    }
                }
            }
            // `cinc`/`cinv`/`cneg` are `csinc`/`csinv`/`csneg`
            // with `rm == rn`: `rd = cond ? rn : rn±1 / ~rn / -rn`.
            "cinc" | "cinv" | "cneg" if ops.len() >= 3 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(cc)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    CondCode::parse(ops[2]),
                ) {
                    if rd < 31 {
                        let cond = last_cmp
                            .as_ref()
                            .map(|c| c.to_cond_expr(cc))
                            .unwrap_or_else(|| Expr::Raw(format!("cond_{}", ops[2].trim())));
                        let f_expr = match mn.as_str() {
                            "cinc" => Expr::Binary(
                                BinOp::Add,
                                Box::new(rn.clone()),
                                Box::new(Expr::Imm(1)),
                            ),
                            "cinv" => Expr::Unary(UnaryOp::BitNot, Box::new(rn.clone())),
                            _ => Expr::Unary(UnaryOp::Neg, Box::new(rn.clone())),
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Ternary {
                                cond: Box::new(cond),
                                t: Box::new(rn),
                                f: Box::new(f_expr),
                            },
                            ty: ValType::from_bits(rd_bits, true),
                        });
                        return;
                    }
                }
            }
            // `ccmp`/`ccmn` update NZCV conditionally: when the
            // gate condition (evaluated on the previous flags) holds,
            // the flags become `cmp(rn, op2)`; otherwise they become
            // the `#nzcv` immediate. Modelled exactly with a gated
            // `CmpFlags`, so a later `b.<cc>` never silently reuses the
            // pre-`ccmp` flags. With no previous flags in this block
            // the gate cannot be evaluated, so `last_cmp` is dropped
            // (the branch then prints an untrusted `cond_…`).
            "ccmp" | "ccmn" if ops.len() >= 4 => {
                if let (Some(lhs), Some(rhs), Some(nzcv), Some(cc)) = (
                    operand_to_expr(ops[0]),
                    operand_to_expr(ops[1]),
                    parse_imm_u64(ops[2]).map(|v| (v & 0xF) as u8),
                    CondCode::parse(ops[3]),
                ) {
                    let rhs = if mn == "ccmn" {
                        match rhs {
                            Expr::Imm(v) => Expr::SImm(-(v as i64)),
                            other => Expr::Unary(UnaryOp::Neg, Box::new(other)),
                        }
                    } else {
                        rhs
                    };
                    match last_cmp.clone() {
                        Some(prev) => {
                            if cc == CondCode::Al {
                                *last_cmp = Some(CmpFlags::plain(lhs, rhs, false));
                            } else {
                                *last_cmp = Some(CmpFlags {
                                    lhs,
                                    rhs,
                                    is_tst: false,
                                    gate: Some((cc, Box::new(prev), nzcv)),
                                });
                            }
                        }
                        None => {
                            *last_cmp = None;
                        }
                    }
                    return;
                }
            }
            "mrs" if ops.len() >= 2 => {
                // System-register read (`mrs x8, tpidr_el0`): the value
                // flows on, so lift it as a raw named source instead of
                // an opaque asm statement with no register write.
                if let Some((rd, rd_bits)) = parse_a64_reg_bits(ops[0]) {
                    if rd < 31 {
                        let sysreg = ops[1].trim().trim_start_matches('#').to_string();
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Raw(sysreg),
                            ty: ValType::from_bits(rd_bits, false),
                        });
                        return;
                    }
                }
            }
            "mov" if ops.len() >= 2 => {
                // SIMD register copy (`mov v0.16b, v8.16b`). Lane forms
                // (`mov v0.d[1], x21`) stay asm: they only partially
                // write the destination register.
                if !ops[0].contains('[') {
                    if let (Some(fd), Some(rn)) = (
                        parse_a64_simd_reg(ops[0]),
                        parse_a64_simd_reg(ops[1]),
                    ) {
                        let fp_ty = ValType::from_fp_width(16);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: fp_read_expr(fp_versions, rn, 128),
                            ty: fp_ty,
                        });
                        return;
                    }
                }
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    if rd < 31 {
                        if let Expr::Imm(v) = src {
                            gpr_imm[rd as usize] = Some(v);
                        }
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src,
                            ty: ValType::from_bits(rd_bits, false),
                        });
                        return;
                    }
                }
            }
            "clz" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    if rd < 31 {
                        let uop = if rd_bits == 32 {
                            UnaryOp::Clz32
                        } else {
                            UnaryOp::Clz
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Unary(uop, Box::new(src)),
                            ty: ValType::from_bits(rd_bits, false),
                        });
                    }
                    return;
                }
            }
            "mvn" | "neg" | "negs" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    let uop = if mn == "mvn" {
                        UnaryOp::BitNot
                    } else {
                        UnaryOp::Neg
                    };
                    let expr = Expr::Unary(uop, Box::new(src));
                    if rd < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: expr.clone(),
                            ty: ValType::from_bits(rd_bits, true),
                        });
                    }
                    if mn == "negs" {
                        *last_cmp = Some(CmpFlags::plain(expr, Expr::Imm(0), false));
                    }
                    return;
                }
            }
            "sxtw" | "sxth" | "sxtb" | "uxtw" | "uxth" | "uxtb" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    if rd < 31 {
                        let (uop, signed) = match mn.as_str() {
                            "sxtb" => (UnaryOp::Sxt8, true),
                            "sxth" => (UnaryOp::Sxt16, true),
                            "sxtw" => (UnaryOp::Sxt32, true),
                            "uxtb" => (UnaryOp::Zxt8, false),
                            "uxth" => (UnaryOp::Zxt16, false),
                            _ => (UnaryOp::Zxt32, false),
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Unary(uop, Box::new(src)),
                            ty: ValType::from_bits(rd_bits, signed),
                        });
                        return;
                    }
                }
            }
            "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "lsl" | "lsr"
            | "asr" | "mul" | "sdiv" | "udiv" | "smull" | "umull" | "smnegl" | "bic" | "bics"
            | "umulh" | "smulh"
            | "orn" | "eon"
                if ops.len() >= 3 =>
            {
                if let (Some((rd, rd_bits)), Some(lhs), Some(rhs)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    operand_to_expr(ops[2]),
                ) {
                    let (bin_op, signed, out_bits) = match mn.as_str() {
                        "add" | "adds" => (BinOp::Add, true, rd_bits),
                        "sub" | "subs" => (BinOp::Sub, true, rd_bits),
                        "and" | "ands" | "bic" | "bics" => (BinOp::And, false, rd_bits),
                        "orr" | "orn" => (BinOp::Or, false, rd_bits),
                        "eor" | "eon" => (BinOp::Xor, false, rd_bits),
                        "lsl" => (BinOp::Shl, false, rd_bits),
                        "lsr" => (
                            if rd_bits == 32 {
                                BinOp::UShr32
                            } else {
                                BinOp::UShr64
                            },
                            false,
                            rd_bits,
                        ),
                        "asr" => (
                            if rd_bits == 32 {
                                BinOp::AShr32
                            } else {
                                BinOp::AShr64
                            },
                            true,
                            rd_bits,
                        ),
                        "smull" | "smnegl" => (BinOp::MulWideS, true, 64),
                        "umull" => (BinOp::MulWideU, false, 64),
                        "mul" => (BinOp::Mul, true, rd_bits),
                        "umulh" => (BinOp::MulHiU, false, rd_bits),
                        "smulh" => (BinOp::MulHiS, true, rd_bits),
                        "sdiv" => (BinOp::SDiv, true, rd_bits),
                        _ => (BinOp::UDiv, false, rd_bits),
                    };
                    let rhs_with_shift = if ops.len() >= 4 {
                        apply_optional_shift(rhs, ops[3], rd_bits)
                    } else {
                        rhs
                    };
                    let expr = if mn == "orr" && matches!(lhs, Expr::Imm(0)) {
                        rhs_with_shift
                    } else if matches!(mn.as_str(), "bic" | "bics" | "orn" | "eon") {
                        Expr::Binary(
                            bin_op,
                            Box::new(lhs),
                            Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(rhs_with_shift))),
                        )
                    } else if mn == "smnegl" {
                        Expr::Unary(
                            UnaryOp::Neg,
                            Box::new(Expr::Binary(
                                bin_op,
                                Box::new(lhs),
                                Box::new(rhs_with_shift),
                            )),
                        )
                    } else {
                        Expr::Binary(bin_op, Box::new(lhs), Box::new(rhs_with_shift))
                    };
                    if rd < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: out_bits,
                            },
                            src: expr.clone(),
                            ty: ValType::from_bits(out_bits, signed),
                        });
                    }
                    if matches!(mn.as_str(), "adds" | "subs" | "ands" | "bics") {
                        let target_cmp = if rd < 31 {
                            Expr::Reg {
                                reg: rd,
                                bits: out_bits,
                            }
                        } else {
                            expr
                        };
                        *last_cmp = Some(CmpFlags::plain(target_cmp, Expr::Imm(0), false));
                    }
                    return;
                }
            }
            "madd" | "msub" | "smaddl" | "umaddl" | "smsubl" | "umsubl" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(rm), Some(ra)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    operand_to_expr(ops[2]),
                    operand_to_expr(ops[3]),
                ) {
                    if rd < 31 {
                        let (mul_op, signed, out_bits) = match mn.as_str() {
                            "smaddl" | "smsubl" => (BinOp::MulWideS, true, 64),
                            "umaddl" | "umsubl" => (BinOp::MulWideU, false, 64),
                            _ => (BinOp::Mul, true, rd_bits),
                        };
                        let prod = Expr::Binary(mul_op, Box::new(rn), Box::new(rm));
                        let is_add = matches!(mn.as_str(), "madd" | "smaddl" | "umaddl");
                        let expr = if matches!(ra, Expr::Imm(0)) {
                            if is_add {
                                prod
                            } else {
                                Expr::Unary(UnaryOp::Neg, Box::new(prod))
                            }
                        } else if is_add {
                            Expr::Binary(BinOp::Add, Box::new(ra), Box::new(prod))
                        } else {
                            Expr::Binary(BinOp::Sub, Box::new(ra), Box::new(prod))
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: out_bits,
                            },
                            src: expr,
                            ty: ValType::from_bits(out_bits, signed),
                        });
                        return;
                    }
                }
            }
            "ubfiz" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(lsb), Some(width)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    parse_imm_u64(ops[2]),
                    parse_imm_u64(ops[3]),
                ) {
                    if rd < 31 && width > 0 && width <= 64 {
                        let mask = if width >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << width) - 1
                        };
                        let masked = if mask == u64::MAX {
                            rn
                        } else {
                            Expr::Binary(BinOp::And, Box::new(rn), Box::new(Expr::Imm(mask)))
                        };
                        let shifted = if lsb > 0 {
                            Expr::Binary(BinOp::Shl, Box::new(masked), Box::new(Expr::Imm(lsb)))
                        } else {
                            masked
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: shifted,
                            ty: ValType::from_bits(rd_bits, false),
                        });
                        return;
                    }
                }
            }
            "bfi" | "bfxil" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(lsb), Some(width)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    parse_imm_u64(ops[2]),
                    parse_imm_u64(ops[3]),
                ) {
                    if rd < 31 && width > 0 && width <= 64 && lsb < 64 {
                        if let Some(old_rd) = operand_to_expr(ops[0]) {
                            let mask = if width >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << width) - 1
                            };
                            let field = mask.wrapping_shl(lsb as u32);
                            let kept = Expr::Binary(
                                BinOp::And,
                                Box::new(old_rd),
                                Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(Expr::Imm(field)))),
                            );
                            let masked = if mask == u64::MAX {
                                rn
                            } else {
                                Expr::Binary(BinOp::And, Box::new(rn), Box::new(Expr::Imm(mask)))
                            };
                            let inserted = if lsb > 0 {
                                Expr::Binary(BinOp::Shl, Box::new(masked), Box::new(Expr::Imm(lsb)))
                            } else {
                                masked
                            };
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: LVal::Reg {
                                    reg: rd,
                                    bits: rd_bits,
                                },
                                src: Expr::Binary(BinOp::Or, Box::new(kept), Box::new(inserted)),
                                ty: ValType::from_bits(rd_bits, false),
                            });
                            return;
                        }
                    }
                }
            }
            "sbfiz" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(lsb), Some(width)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    parse_imm_u64(ops[2]),
                    parse_imm_u64(ops[3]),
                ) {
                    if rd < 31 && width > 0 && width <= 64 && lsb < 64 {
                        let d = rd_bits as u64;
                        let sexted = match width {
                            8 => Expr::Unary(UnaryOp::Sxt8, Box::new(rn)),
                            16 => Expr::Unary(UnaryOp::Sxt16, Box::new(rn)),
                            32 => Expr::Unary(UnaryOp::Sxt32, Box::new(rn)),
                            w if w < d => {
                                let sh = d - w;
                                let shift_op = if rd_bits == 32 {
                                    BinOp::AShr32
                                } else {
                                    BinOp::AShr64
                                };
                                Expr::Binary(
                                    shift_op,
                                    Box::new(Expr::Binary(
                                        BinOp::Shl,
                                        Box::new(rn),
                                        Box::new(Expr::Imm(sh)),
                                    )),
                                    Box::new(Expr::Imm(sh)),
                                )
                            }
                            _ => rn,
                        };
                        let src = if lsb > 0 {
                            Expr::Binary(BinOp::Shl, Box::new(sexted), Box::new(Expr::Imm(lsb)))
                        } else {
                            sexted
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src,
                            ty: ValType::from_bits(rd_bits, true),
                        });
                        return;
                    }
                }
            }
            "ubfx" | "sbfx" | "ubfm" | "sbfm" if ops.len() >= 4 => {
                if let (Some((rd, rd_bits)), Some(rn), Some(lsb), Some(width)) = (
                    parse_a64_reg_bits(ops[0]),
                    operand_to_expr(ops[1]),
                    parse_imm_u64(ops[2]),
                    parse_imm_u64(ops[3]),
                ) {
                    if rd < 31 && width > 0 && width <= 64 {
                        let is_signed = mn.starts_with('s');
                        let shift_op = match (is_signed, rd_bits == 32) {
                            (true, true) => BinOp::AShr32,
                            (true, false) => BinOp::AShr64,
                            (false, true) => BinOp::UShr32,
                            (false, false) => BinOp::UShr64,
                        };
                        let shifted = if lsb > 0 {
                            Expr::Binary(shift_op, Box::new(rn), Box::new(Expr::Imm(lsb)))
                        } else {
                            rn
                        };
                        let result_expr = if is_signed {
                            match width {
                                8 => Expr::Unary(UnaryOp::Sxt8, Box::new(shifted)),
                                16 => Expr::Unary(UnaryOp::Sxt16, Box::new(shifted)),
                                32 => Expr::Unary(UnaryOp::Sxt32, Box::new(shifted)),
                                _ => shifted,
                            }
                        } else {
                            let mask = if width >= 64 {
                                u64::MAX
                            } else {
                                (1u64 << width) - 1
                            };
                            if mask == u64::MAX {
                                shifted
                            } else {
                                Expr::Binary(
                                    BinOp::And,
                                    Box::new(shifted),
                                    Box::new(Expr::Imm(mask)),
                                )
                            }
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: result_expr,
                            ty: ValType::from_bits(rd_bits, is_signed),
                        });
                        return;
                    }
                }
            }
            // Scalar FP arithmetic, typed `F32`/`F64` (`q` = F128).
            // FP values are lift-minted SSA `Var`s; a read of a register
            // with no definition in this block prints the raw name (`s0`),
            // like an uninitialised GPR read prints `xN`.
            "fmov" if ops.len() >= 2 => {
                // `fmov s0, s1` / `fmov s0, #1.0` / `fmov s0, w0`
                // (bit transfer) / `fmov w0, s0`.
                if let Some((fd, fb)) = parse_a64_fp_reg(ops[0]) {
                    // Bit transfer from a known-constant GPR: the
                    // integer bits are an IEEE-754 float literal
                    // (`mov w0, #0x40000000; fmov s0, w0` == 2.0f).
                    let bit_src = parse_a64_reg_bits(ops[1]).and_then(|(r, bits)| {
                        gpr_imm.get(r as usize).copied().flatten().map(|v| {
                            if bits == 32 {
                                Expr::FImm(f32::from_bits(v as u32) as f64)
                            } else {
                                Expr::FImm(f64::from_bits(v))
                            }
                        })
                    });
                    if let Some(src) = bit_src.or_else(|| fp_operand_expr(fp_versions, ops[1])) {
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src,
                            ty: fp_ty,
                        });
                        return;
                    }
                } else if let Some(fd) = parse_a64_simd_reg(ops[0]) {
                    // Vector immediate form (`fmov v0.4s, #1.0`).
                    if let Some(src) = fp_operand_expr(fp_versions, ops[1]) {
                        let fp_ty = ValType::from_fp_width(16);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src,
                            ty: fp_ty,
                        });
                        return;
                    }
                } else if let Some((rd, rd_bits)) = parse_a64_reg_bits(ops[0]) {
                    if rd < 31 {
                        if let Some(src) = fp_operand_expr(fp_versions, ops[1]) {
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: LVal::Reg {
                                    reg: rd,
                                    bits: rd_bits,
                                },
                                src,
                                ty: ValType::from_bits(rd_bits, false),
                            });
                            return;
                        }
                    }
                }
            }
            "fadd" | "fsub" | "fmul" | "fdiv" if ops.len() >= 3 => {
                if let (Some((fd, fb)), Some(lhs), Some(rhs)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                    fp_operand_expr(fp_versions, ops[2]),
                ) {
                    let bin_op = match mn.as_str() {
                        "fadd" => BinOp::Add,
                        "fsub" => BinOp::Sub,
                        "fmul" => BinOp::Mul,
                        _ => BinOp::SDiv,
                    };
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Binary(bin_op, Box::new(lhs), Box::new(rhs)),
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fmadd" | "fmsub" | "fnmadd" | "fnmsub" if ops.len() >= 4 => {
                if let (Some((fd, fb)), Some(a), Some(b), Some(c)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                    fp_operand_expr(fp_versions, ops[2]),
                    fp_operand_expr(fp_versions, ops[3]),
                ) {
                    let prod = Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b));
                    let expr = match mn.as_str() {
                        "fmadd" => Expr::Binary(BinOp::Add, Box::new(prod), Box::new(c)),
                        "fmsub" => Expr::Binary(BinOp::Sub, Box::new(c), Box::new(prod)),
                        "fnmadd" => Expr::Unary(
                            UnaryOp::Neg,
                            Box::new(Expr::Binary(BinOp::Add, Box::new(prod), Box::new(c))),
                        ),
                        _ => Expr::Binary(BinOp::Sub, Box::new(prod), Box::new(c)),
                    };
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: expr,
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fcmp" | "fcmpe" if !ops.is_empty() => {
                // `fcmp s0` (one operand) compares against `0.0`.
                let rhs = ops
                    .get(1)
                    .and_then(|t| fp_operand_expr(fp_versions, t))
                    .unwrap_or(Expr::FImm(0.0));
                if let Some(lhs) = fp_operand_expr(fp_versions, ops[0]) {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, false));
                    return;
                }
            }
            "fccmp" | "sfccmp" if ops.len() >= 4 => {
                // `fccmp s0, s1, #nzcv, cond`: conditional compare; the
                // new flags only take effect when `cond` holds under
                // the previous comparison, else the #nzcv immediate.
                let lhs = if mn == "fccmp" {
                    fp_operand_expr(fp_versions, ops[0])
                } else {
                    operand_to_expr(ops[0])
                };
                let rhs = if mn == "fccmp" {
                    fp_operand_expr(fp_versions, ops[1])
                        .or_else(|| parse_imm_u64(ops[1]).map(Expr::Imm))
                } else {
                    operand_to_expr(ops[1])
                };
                if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
                    let nzcv = parse_imm_u64(ops[2]).map(|v| v as u8).unwrap_or(0);
                    let gate = match (last_cmp.take(), CondCode::parse(ops[3])) {
                        (Some(prev), Some(cc)) => Some((cc, Box::new(prev), nzcv)),
                        (prev, _) => {
                            *last_cmp = prev;
                            None
                        }
                    };
                    *last_cmp = Some(CmpFlags {
                        lhs,
                        rhs,
                        is_tst: false,
                        gate,
                    });
                    return;
                }
            }
            "fcsel" if ops.len() >= 4 => {
                if let (Some((fd, fb)), Some(rn), Some(rm), Some(cc)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                    fp_operand_expr(fp_versions, ops[2]),
                    CondCode::parse(ops[3]),
                ) {
                    let cond = last_cmp
                        .as_ref()
                        .map(|c| c.to_cond_expr(cc))
                        .unwrap_or_else(|| Expr::Raw(format!("cond_{}", ops[3].trim())));
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Ternary {
                            cond: Box::new(cond),
                            t: Box::new(rn),
                            f: Box::new(rm),
                        },
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fcvt" if ops.len() >= 2 => {
                if let (Some((fd, fb)), Some(src)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src,
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "scvtf" | "ucvtf" if ops.len() >= 2 => {
                if let Some((fd, fb)) = parse_a64_fp_reg(ops[0]) {
                    // Capstone reports the GPR source of the fixed-point
                    // form in the FP register bank (`scvtf d1, d1` for
                    // `scvtf d1, x1`); the register number is the same.
                    let src = operand_to_expr(ops[1]).or_else(|| {
                        parse_a64_fp_reg(ops[1]).map(|(r, _)| Expr::Reg { reg: r, bits: 64 })
                    });
                    if let Some(src) = src {
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        let uop = if fb >= 64 {
                            UnaryOp::Scvtf64
                        } else {
                            UnaryOp::Scvtf32
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Unary(uop, Box::new(src)),
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            "fcvtzs" | "fcvtzu" | "fcvtms" | "fcvtmu" | "fcvtps" | "fcvtpu" | "fcvtns"
            | "fcvtnu" | "fcvtas" | "fcvtau"
                if ops.len() >= 2 =>
            {
                if let (Some((rd, rd_bits)), Some(src)) = (
                    parse_a64_reg_bits(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                ) {
                    if rd < 31 {
                        let signed = mn.ends_with('s');
                        // Keep the float->int truncation explicit so
                        // later substitution cannot widen it back into
                        // a float comparison.
                        let uop = match (signed, rd_bits) {
                            (true, 32) => UnaryOp::Fcvtzs32,
                            (true, _) => UnaryOp::Fcvtzs64,
                            (false, 32) => UnaryOp::Fcvtzu32,
                            (false, _) => UnaryOp::Fcvtzu64,
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg {
                                reg: rd,
                                bits: rd_bits,
                            },
                            src: Expr::Unary(uop, Box::new(src)),
                            ty: ValType::from_bits(rd_bits, signed),
                        });
                        return;
                    }
                }
            }
            "frintm" | "frintp" | "frintn" | "frintz" | "frinta" | "frinti" | "frintx"
                if ops.len() >= 2 =>
            {
                if let (Some((fd, fb)), Some(src)) =
                    (parse_a64_fp_reg(ops[0]), fp_operand_expr(fp_versions, ops[1]))
                {
                    let target = match mn.as_str() {
                        "frintm" => "floor",
                        "frintp" => "ceil",
                        "frintz" => "trunc",
                        "frinta" => "round",
                        _ => "rint",
                    };
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Call {
                            target_va: None,
                            target: target.to_string(),
                            args: vec![src],
                        },
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fnmul" if ops.len() >= 3 => {
                if let (Some((fd, fb)), Some(a), Some(b)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                    fp_operand_expr(fp_versions, ops[2]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Unary(
                            UnaryOp::Neg,
                            Box::new(Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b))),
                        ),
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fsqrt" if ops.len() >= 2 => {
                if let (Some((fd, fb)), Some(src)) =
                    (parse_a64_fp_reg(ops[0]), fp_operand_expr(fp_versions, ops[1]))
                {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Unary(UnaryOp::Fsqrt, Box::new(src)),
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fneg" if ops.len() >= 2 => {
                if let (Some((fd, fb)), Some(src)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Unary(UnaryOp::Neg, Box::new(src)),
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fabs" if ops.len() >= 2 => {
                if let (Some((fd, fb)), Some(src)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Call {
                            target_va: None,
                            target: "fabs".to_string(),
                            args: vec![src],
                        },
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "fmin" | "fmax" | "fminnm" | "fmaxnm" if ops.len() >= 3 => {
                if let (Some((fd, fb)), Some(a), Some(b)) = (
                    parse_a64_fp_reg(ops[0]),
                    fp_operand_expr(fp_versions, ops[1]),
                    fp_operand_expr(fp_versions, ops[2]),
                ) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src: Expr::Call {
                            target_va: None,
                            target: mn.clone(),
                            args: vec![a, b],
                        },
                        ty: fp_ty,
                    });
                    return;
                }
            }
            _ => {}
        }

        let txt = if insn.operands.is_empty() {
            mn
        } else {
            format!("{mn} {}", insn.operands)
        };
        stmts.push(Stmt::Asm {
            va: insn.va,
            text: txt,
            writes: insn.a64_regs_written,
        });
    }
}
