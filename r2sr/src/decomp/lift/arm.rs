use super::*;

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub(super) fn lift_arm_block(
        &self,
        blk: &BasicBlock,
        entry_cmp: Option<&CmpFlags>,
    ) -> (LiftedBlock, Option<CmpFlags>) {
        let mut stmts: Vec<Stmt> = Vec::with_capacity(blk.insns.len());
        let mut last_cmp: Option<CmpFlags> = entry_cmp.cloned();
        let mut regs_read: u32 = 0;
        let mut regs_written: u32 = 0;
        let mut fp_versions: [Option<u32>; 32] = [None; 32];
        let last_idx = blk.insns.len().saturating_sub(1);
        for (idx, insn) in blk.insns.iter().enumerate() {
            regs_written |= arm_written_mask(insn);
            let is_tail_insn = idx == last_idx
                && !matches!(
                    blk.tail,
                    BlockTailKind::Fallthrough | BlockTailKind::Truncated
                );
            if is_tail_insn {
                break;
            }
            self.lift_arm_insn(
                insn,
                &mut stmts,
                &mut last_cmp,
                &mut regs_read,
                &mut fp_versions,
            );
        }
        let term = self.build_term(
            blk,
            last_cmp.as_ref(),
            None,
            fp_versions[0].map(|id| (id, 32)),
        );
        (
            LiftedBlock {
                id: blk.id,
                start_va: blk.start_va,
                end_va: blk.end_va,
                stmts,
                term,
                regs_read,
                regs_written,
            },
            last_cmp,
        )
    }

    /// VFP scalar instructions. Returns `None` when the mnemonic is
    /// not VFP, `Some(true)` when lifted, `Some(false)` when it is
    /// VFP but not modelled (vector forms, vmrs, ...) so the caller
    /// keeps the honest asm fallback. Predicated forms (`vmovgt`)
    /// lift unconditionally like other predicated ARM insns (v1).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lift_arm_vfp_insn(
        &self,
        mn_full: &str,
        ops: &[&str],
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        last_cmp: &mut Option<CmpFlags>,
        regs_read: &mut u32,
        fp_versions: &mut [Option<u32>; 32],
    ) -> Option<bool> {
        let base = mn_full.split('.').next().unwrap_or(mn_full);
        let is_vfp = mn_full.starts_with('v')
            && matches!(
                base,
                "vldr" | "vstr" | "vmov" | "vadd" | "vsub" | "vmul" | "vdiv" | "vmla" | "vmls"
                    | "vcvt" | "vcmp" | "vcmpe" | "vmovgt" | "vmovge" | "vmovlt" | "vmovle"
                    | "vmoveq" | "vmovne" | "vmrs" | "vld1" | "vst1"
            );
        if !is_vfp {
            return None;
        }
        let fp_op = |tok: &str| -> Option<Expr> {
            parse_arm_fp_reg(tok).map(|(r, bits)| fp_read_expr(fp_versions, r, bits))
        };
        if base == "vmrs" {
            // `vmrs apsr_nzcv, fpscr` copies FPSCR flags into APSR;
            // the preceding vcmp already recorded them in last_cmp.
            if ops
                .first()
                .is_some_and(|t| t.to_ascii_lowercase().contains("apsr"))
            {
                return Some(true);
            }
            return Some(false);
        }
        if base == "vldr" || base == "vstr" {
            if ops.len() >= 2 {
                if let Some(mem) = insn.mem_op {
                    let ir = |d: u8| {
                        if d == 13 {
                            REG_SP
                        } else if d == 14 {
                            REG_LR
                        } else if d == 11 {
                            REG_FP
                        } else {
                            d
                        }
                    };
                    let pm = ParsedMem {
                        base_reg: ir(mem.base),
                        index: mem.index.map(|i| (ir(i), 32)),
                        disp: mem.disp,
                        scale: 1,
                        extend: None,
                    };
                    if base == "vldr" {
                        if let Some((fd, fb)) = parse_arm_fp_reg(ops[0]) {
                            let ty = ValType::from_fp_width(fb / 8);
                            let src = if mem.base == 15 {
                                match insn.literal_va {
                                    Some(lit) => self.resolve_literal_load(lit),
                                    None => self.make_load_expr(insn.va, pm, fb / 8, false),
                                }
                            } else {
                                self.make_load_expr(insn.va, pm, fb / 8, false)
                            };
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                                src,
                                ty,
                            });
                            return Some(true);
                        }
                    } else if let Some(src) = fp_op(ops[0]) {
                        let w = mem.width_bytes.max(4);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, w),
                            src,
                            ty: ValType::from_fp_width(w),
                        });
                        return Some(true);
                    }
                }
            }
            return Some(false);
        }
        if base == "vld1" || base == "vst1" {
            // NEON single-structure load/store: modelled as a load/store
            // of the first listed register; the writeback (`!`) and any
            // additional listed registers are not modelled.
            if ops.len() >= 2 {
                if let Some(mem) = insn.mem_op {
                    let ir = |d: u8| {
                        if d == 13 {
                            REG_SP
                        } else if d == 14 {
                            REG_LR
                        } else if d == 11 {
                            REG_FP
                        } else {
                            d
                        }
                    };
                    let pm = ParsedMem {
                        base_reg: ir(mem.base),
                        index: mem.index.map(|i| (ir(i), 32)),
                        disp: mem.disp,
                        scale: 1,
                        extend: None,
                    };
                    let first_tok = ops[0]
                        .trim()
                        .trim_start_matches('{')
                        .split(',')
                        .next()
                        .unwrap_or("");
                    if base == "vld1" {
                        if let Some((fd, _fb)) = parse_arm_fp_reg(first_tok) {
                            let w = mem.width_bytes.max(4);
                            let ty = ValType::from_fp_width(w);
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                                src: self.make_load_expr(insn.va, pm, w, false),
                                ty,
                            });
                            return Some(true);
                        }
                    } else if let Some(src) = fp_op(first_tok) {
                        let w = mem.width_bytes.max(4);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, w),
                            src,
                            ty: ValType::from_fp_width(w),
                        });
                        return Some(true);
                    }
                }
            }
            return Some(false);
        }
        if base.starts_with("vmov") {
            if ops.len() >= 2 {
                if let Some((fd, fb)) = parse_arm_fp_reg(ops[0]) {
                    let src = fp_op(ops[1])
                        .or_else(|| arm_operand_expr(ops[1], insn, regs_read))
                        .or_else(|| {
                            ops[1]
                                .trim()
                                .strip_prefix('#')
                                .and_then(|t| t.trim().parse::<f64>().ok())
                                .map(Expr::FImm)
                        });
                    if let Some(src) = src {
                        let ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                            src,
                            ty,
                        });
                        return Some(true);
                    }
                } else if let Some(dst) = parse_arm_reg(ops[0]) {
                    // Lane extract (`vmov.32 r2, d16[1]`): model the lane
                    // as a field of the whole register.
                    let lane_src = ops[1].split_once('[').and_then(|(reg_tok, lane_tok)| {
                        let (r, bits) = parse_arm_fp_reg(reg_tok)?;
                        let lane: i64 = lane_tok.trim_end_matches(']').parse().ok()?;
                        let lanew = mn_full
                            .split('.')
                            .nth(1)
                            .and_then(|s| s.parse::<u8>().ok())
                            .filter(|b| matches!(b, 8 | 16 | 32 | 64))
                            .unwrap_or(32);
                        Some(Expr::Field {
                            base: Box::new(fp_read_expr(fp_versions, r, bits)),
                            off: lane * (lanew as i64 / 8),
                            width: (lanew / 8).max(1),
                            signed: false,
                        })
                    });
                    if let Some(src) = fp_op(ops[1]).or(lane_src) {
                        push_assign32(stmts, insn.va, dst, src, ValType::U32);
                        return Some(true);
                    }
                }
            }
            return Some(false);
        }
        if matches!(base, "vadd" | "vsub" | "vmul" | "vdiv" | "vmla" | "vmls") && ops.len() >= 3 {
            if let Some((fd, fb)) = parse_arm_fp_reg(ops[0]) {
                if let (Some(a), Some(b)) = (fp_op(ops[1]), fp_op(ops[2])) {
                    let ty = ValType::from_fp_width(fb / 8);
                    let expr = match base {
                        "vadd" => Expr::Binary(BinOp::Add, Box::new(a), Box::new(b)),
                        "vsub" => Expr::Binary(BinOp::Sub, Box::new(a), Box::new(b)),
                        "vmul" => Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b)),
                        "vdiv" => Expr::Binary(BinOp::SDiv, Box::new(a), Box::new(b)),
                        "vmla" => Expr::Binary(
                            BinOp::Add,
                            Box::new(fp_read_expr(fp_versions, fd, fb)),
                            Box::new(Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b))),
                        ),
                        _ => Expr::Binary(
                            BinOp::Sub,
                            Box::new(fp_read_expr(fp_versions, fd, fb)),
                            Box::new(Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b))),
                        ),
                    };
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                        src: expr,
                        ty,
                    });
                    return Some(true);
                }
            }
            return Some(false);
        }
        if base == "vcvt" && ops.len() >= 2 {
            let parts: Vec<&str> = mn_full.split('.').collect();
            if parts.len() >= 3 {
                let (dk, sk) = (parts[1], parts[2]);
                if dk == "f32" || dk == "f64" {
                    if let Some((fd, fb)) = parse_arm_fp_reg(ops[0]) {
                        let ty = ValType::from_fp_width(fb / 8);
                        let src = if sk == "s32" || sk == "u32" {
                            // Capstone reports the GP source in the FP
                            // bank (`vcvt.f64.s32 d17, s0` for source r0).
                            let gpr = arm_operand_expr(ops[1], insn, regs_read).or_else(|| {
                                parse_arm_fp_reg(ops[1]).map(|(r, _)| Expr::Reg {
                                    reg: arm_ir_reg(r),
                                    bits: 32,
                                })
                            });
                            gpr.map(|e| {
                                Expr::Unary(
                                    if fb >= 64 {
                                        UnaryOp::Scvtf64
                                    } else {
                                        UnaryOp::Scvtf32
                                    },
                                    Box::new(e),
                                )
                            })
                        } else {
                            fp_op(ops[1])
                        };
                        if let Some(src) = src {
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                                src,
                                ty,
                            });
                            return Some(true);
                        }
                    }
                } else if (dk == "s32" || dk == "u32") && (sk == "f32" || sk == "f64") {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = fp_op(ops[1]) {
                            let uop = if dk == "s32" {
                                UnaryOp::Fcvtzs32
                            } else {
                                UnaryOp::Fcvtzu32
                            };
                            push_assign32(
                                stmts,
                                insn.va,
                                dst,
                                Expr::Unary(uop, Box::new(src)),
                                ValType::from_bits(32, dk == "s32"),
                            );
                            return Some(true);
                        }
                    }
                }
            }
            return Some(false);
        }
        if (base == "vcmp" || base == "vcmpe") && ops.len() >= 2 {
            if let Some(lhs) = fp_op(ops[0]) {
                let rhs = fp_op(ops[1]).or_else(|| {
                    ops[1]
                        .trim()
                        .strip_prefix('#')
                        .and_then(|t| t.trim().parse::<f64>().ok())
                        .map(Expr::FImm)
                });
                if let Some(rhs) = rhs {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, false));
                    return Some(true);
                }
            }
            return Some(false);
        }
        Some(false)
    }

    pub(super) fn lift_arm_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        last_cmp: &mut Option<CmpFlags>,
        regs_read: &mut u32,
        fp_versions: &mut [Option<u32>; 32],
    ) {
        let mn_full = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);
        let asm_fallback = |stmts: &mut Vec<Stmt>| {
            let txt = if insn.operands.is_empty() {
                insn.mnemonic.clone()
            } else {
                format!("{} {}", insn.mnemonic, insn.operands)
            };
            stmts.push(Stmt::Asm {
                va: insn.va,
                text: txt,
                writes: arm_written_mask(insn),
            });
        };
        if insn.decode_failed {
            asm_fallback(stmts);
            return;
        }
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
            *regs_read |= 0xF; // r0..r3 may carry arguments
            return;
        }
        // IT-block instructions carry no value themselves; the
        // predicated instructions after them are lifted unconditionally
        // in v1 (their `insn.cond` is not modelled yet).
        if mn_full.starts_with("it") && mn_full[2..].chars().all(|c| c == 't' || c == 'e') {
            return;
        }
        let (mn, sets_flags) = split_arm_mnemonic(&mn_full);

        // VFP scalar instructions (`vadd.f32`, `vldr`, `vcvt.f64.s32`).
        match self.lift_arm_vfp_insn(
            &mn_full,
            &ops,
            insn,
            stmts,
            last_cmp,
            regs_read,
            fp_versions,
        ) {
            Some(true) => return,
            Some(false) => {
                asm_fallback(stmts);
                return;
            }
            None => {}
        }

        // PC-relative literal load (`ldr rd, [pc, #imm]`): the decoder
        // resolved the pool address.
        if let Some((rd_dec, pool_va)) = insn.arm_ldr_pc {
            let src = self.resolve_literal_load(pool_va);
            push_assign32(stmts, insn.va, arm_ir_reg(rd_dec), src, ValType::U32);
            return;
        }

        // Loads & stores via the decoder's structured mem_op.
        if let Some(mem) = insn.mem_op {
            if matches!(
                mn.as_str(),
                "ldr" | "str" | "ldrb" | "strb" | "ldrh" | "strh" | "ldrsb" | "ldrsh" | "ldrd"
                    | "strd"
            ) {
                // Negative or register-scaled indexes are not in
                // mem_op; keep those visible as asm.
                let bracket = ops.iter().find(|t| t.contains('[')).copied().unwrap_or("");
                let neg_index = bracket.contains(", -");
                let reg_shift = bracket.contains("lsl r") || bracket.contains("asr r");
                if neg_index || reg_shift {
                    asm_fallback(stmts);
                    return;
                }
                let scale = arm_bracket_scale(bracket);
                // Post-index: mem.disp is the writeback amount, the
                // access itself is at disp 0. Pre-index: disp is the
                // access offset (and the writeback amount).
                let base_disp = if mem.writeback && !mem.pre_index {
                    0
                } else {
                    mem.disp
                };
                let pm = ParsedMem {
                    base_reg: arm_ir_reg(mem.base),
                    index: mem.index.map(|i| (arm_ir_reg(i), 32)),
                    disp: base_disp,
                    scale,
                    extend: None,
                };
                if mem.base != 15 {
                    *regs_read |= 1u32 << arm_ir_reg(mem.base);
                }
                if let Some(i) = mem.index {
                    if i != 15 {
                        *regs_read |= 1u32 << arm_ir_reg(i);
                    }
                }
                let signed = matches!(mn.as_str(), "ldrsh" | "ldrsb");
                let pair = mem.reg2.is_some();
                let width = if pair { 4 } else { mem.width_bytes };
                if mem.is_write {
                    let mut offsets = vec![(arm_ir_reg(mem.reg), base_disp)];
                    if let Some(r2) = mem.reg2 {
                        offsets.push((arm_ir_reg(r2), base_disp + 4));
                    }
                    for (reg, disp) in offsets {
                        let mut p = pm;
                        p.disp = disp;
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, p, width),
                            src: Expr::Reg { reg, bits: 32 },
                            ty: ValType::from_load(width, false),
                        });
                        *regs_read |= 1u32 << reg;
                    }
                } else {
                    let mut offsets = vec![(arm_ir_reg(mem.reg), base_disp)];
                    if let Some(r2) = mem.reg2 {
                        offsets.push((arm_ir_reg(r2), base_disp + 4));
                    }
                    for (reg, disp) in offsets {
                        let mut p = pm;
                        p.disp = disp;
                        push_assign32(
                            stmts,
                            insn.va,
                            reg,
                            self.make_load_expr(insn.va, p, width, signed),
                            ValType::from_load(width, signed),
                        );
                    }
                }
                if mem.writeback && mem.base != 13 && mem.disp != 0 {
                    let (op, mag) = if mem.disp < 0 {
                        (BinOp::Sub, mem.disp.unsigned_abs())
                    } else {
                        (BinOp::Add, mem.disp as u64)
                    };
                    let base = arm_ir_reg(mem.base);
                    push_assign32(
                        stmts,
                        insn.va,
                        base,
                        Expr::Binary(
                            op,
                            Box::new(Expr::Reg { reg: base, bits: 32 }),
                            Box::new(Expr::Imm(mag)),
                        ),
                        ValType::U32,
                    );
                }
                return;
            }
        }

        // Operand-2 with optional shift (ops[from..]).
        let op2 = |stmts_mark: &mut u32, from: usize| -> Option<Expr> {
            let base = arm_operand_expr(ops.get(from)?, insn, stmts_mark)?;
            arm_shifted_expr(base, &ops[from + 1..], insn, stmts_mark)
        };

        match mn.as_str() {
            "nop" | "yield" | "wfi" | "wfe" | "sev" | "dbg" | "clrex" => return,
            "mov" | "movw" => {
                if ops.len() >= 2 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = op2(regs_read, 1) {
                            let dst_e = Expr::Reg { reg: dst, bits: 32 };
                            push_assign32(stmts, insn.va, dst, src.clone(), ValType::U32);
                            if sets_flags {
                                *last_cmp = Some(CmpFlags::plain(dst_e, Expr::Imm(0), false));
                            }
                            return;
                        }
                    }
                }
            }
            "movt" => {
                if ops.len() >= 2 {
                    if let (Some(dst), Some(imm)) =
                        (parse_arm_reg(ops[0]), parse_imm_u64(ops[1]))
                    {
                        let old = arm_operand_expr(ops[0], insn, regs_read)
                            .unwrap_or(Expr::Imm(0));
                        let src = Expr::Binary(
                            BinOp::Or,
                            Box::new(Expr::Binary(
                                BinOp::And,
                                Box::new(old),
                                Box::new(Expr::Imm(0xFFFF)),
                            )),
                            Box::new(Expr::Binary(
                                BinOp::Shl,
                                Box::new(Expr::Imm(imm)),
                                Box::new(Expr::Imm(16)),
                            )),
                        );
                        push_assign32(stmts, insn.va, dst, src, ValType::U32);
                        return;
                    }
                }
            }
            "mvn" => {
                if ops.len() >= 2 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = op2(regs_read, 1) {
                            let flipped = Expr::Unary(UnaryOp::BitNot, Box::new(src));
                            push_assign32(stmts, insn.va, dst, flipped.clone(), ValType::U32);
                            if sets_flags {
                                *last_cmp =
                                    Some(CmpFlags::plain(flipped, Expr::Imm(0), false));
                            }
                            return;
                        }
                    }
                }
            }
            "add" | "adc" | "sub" | "sbc" | "rsb" | "and" | "orr" | "eor" | "bic" => {
                // Three-operand form rd, rn, op2; two-operand rd, op2
                // means rn == rd.
                if ops.len() >= 2 {
                let (rd_tok, rn_tok, op2_from) = if ops.len() >= 3 {
                    (ops[0], Some(ops[1]), 2)
                } else {
                    (ops[0], None, 1)
                };
                if let Some(dst) = parse_arm_reg(rd_tok) {
                    let rn = match rn_tok {
                        Some(t) => arm_operand_expr(t, insn, regs_read),
                        None => arm_operand_expr(rd_tok, insn, regs_read),
                    };
                    if let (Some(lhs), Some(rhs)) = (rn, op2(regs_read, op2_from)) {
                        let (expr, signed) = match mn.as_str() {
                            "add" | "adc" => (
                                Expr::Binary(BinOp::Add, Box::new(lhs), Box::new(rhs)),
                                true,
                            ),
                            "sub" | "sbc" => (
                                Expr::Binary(BinOp::Sub, Box::new(lhs), Box::new(rhs)),
                                true,
                            ),
                            "rsb" => (
                                Expr::Binary(BinOp::Sub, Box::new(rhs), Box::new(lhs)),
                                true,
                            ),
                            "and" => (
                                Expr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs)),
                                false,
                            ),
                            "bic" => (
                                Expr::Binary(
                                    BinOp::And,
                                    Box::new(lhs),
                                    Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(rhs))),
                                ),
                                false,
                            ),
                            "orr" => (
                                Expr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs)),
                                false,
                            ),
                            _ => (
                                Expr::Binary(BinOp::Xor, Box::new(lhs), Box::new(rhs)),
                                false,
                            ),
                        };
                        let ty = ValType::from_bits(32, signed);
                        push_assign32(stmts, insn.va, dst, expr.clone(), ty);
                        if sets_flags {
                            *last_cmp = Some(CmpFlags::plain(expr, Expr::Imm(0), false));
                        }
                        return;
                    }
                }
                }
            }
            "cmp" | "cmn" | "tst" | "teq" => {
                if ops.len() >= 2 {
                    if let (Some(lhs), Some(rhs)) = (
                        arm_operand_expr(ops[0], insn, regs_read),
                        op2(regs_read, 1),
                    ) {
                        let (lhs, rhs) = if mn == "cmn" {
                            let neg = match rhs {
                                Expr::Imm(v) => Expr::SImm(-(v as i64)),
                                other => Expr::Unary(UnaryOp::Neg, Box::new(other)),
                            };
                            (lhs, neg)
                        } else {
                            (lhs, rhs)
                        };
                        *last_cmp = Some(CmpFlags::plain(lhs, rhs, mn != "cmp" && mn != "cmn"));
                        return;
                    }
                }
            }
            "lsl" | "lsr" | "asr" | "ror" => {
                // Shifted-move aliases: `lsl rd, rm, #n` / `lsl rd, rn, rm`.
                if ops.len() >= 3 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = arm_operand_expr(ops[1], insn, regs_read) {
                            let shift_tok = format!("{} {}", mn, ops[2]);
                            if let Some(shifted) =
                                arm_shifted_expr(src, &[shift_tok.as_str()], insn, regs_read)
                            {
                                push_assign32(stmts, insn.va, dst, shifted.clone(), ValType::U32);
                                if sets_flags {
                                    *last_cmp =
                                        Some(CmpFlags::plain(shifted, Expr::Imm(0), false));
                                }
                                return;
                            }
                        }
                    }
                }
            }
            "mul" | "mla" | "mls" => {
                if ops.len() == 4 {
                    // rd, rn, rm, ra
                    if let (Some(dst), Some(rn), Some(rm), Some(ra)) = (
                        parse_arm_reg(ops[0]),
                        arm_operand_expr(ops[1], insn, regs_read),
                        arm_operand_expr(ops[2], insn, regs_read),
                        arm_operand_expr(ops[3], insn, regs_read),
                    ) {
                        let prod = Expr::Binary(BinOp::Mul, Box::new(rn), Box::new(rm));
                        let expr = if mn == "mls" {
                            Expr::Binary(BinOp::Sub, Box::new(ra), Box::new(prod))
                        } else {
                            Expr::Binary(BinOp::Add, Box::new(ra), Box::new(prod))
                        };
                        push_assign32(stmts, insn.va, dst, expr, ValType::from_bits(32, true));
                        return;
                    }
                } else if ops.len() == 3 {
                    if let (Some(dst), Some(rn), Some(rm)) = (
                        parse_arm_reg(ops[0]),
                        arm_operand_expr(ops[1], insn, regs_read),
                        arm_operand_expr(ops[2], insn, regs_read),
                    ) {
                        let expr = Expr::Binary(BinOp::Mul, Box::new(rn), Box::new(rm));
                        push_assign32(stmts, insn.va, dst, expr, ValType::from_bits(32, true));
                        return;
                    }
                }
            }
            "udiv" | "sdiv" => {
                if ops.len() >= 3 {
                    if let (Some(dst), Some(rn), Some(rm)) = (
                        parse_arm_reg(ops[0]),
                        arm_operand_expr(ops[1], insn, regs_read),
                        arm_operand_expr(ops[2], insn, regs_read),
                    ) {
                        let op = if mn == "udiv" { BinOp::UDiv } else { BinOp::SDiv };
                        let expr = Expr::Binary(op, Box::new(rn), Box::new(rm));
                        push_assign32(
                            stmts,
                            insn.va,
                            dst,
                            expr,
                            ValType::from_bits(32, mn == "sdiv"),
                        );
                        return;
                    }
                }
            }
            "clz" => {
                if ops.len() >= 2 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = arm_operand_expr(ops[1], insn, regs_read) {
                            push_assign32(
                                stmts,
                                insn.va,
                                dst,
                                Expr::Unary(UnaryOp::Clz32, Box::new(src)),
                                ValType::U32,
                            );
                            return;
                        }
                    }
                }
            }
            "sxtb" | "sxth" | "uxtb" | "uxth" => {
                if ops.len() >= 2 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        if let Some(src) = op2(regs_read, 1) {
                            let uop = match mn.as_str() {
                                "sxtb" => UnaryOp::Sxt8,
                                "sxth" => UnaryOp::Sxt16,
                                "uxtb" => UnaryOp::Zxt8,
                                _ => UnaryOp::Zxt16,
                            };
                            let signed = mn.starts_with('s');
                            push_assign32(
                                stmts,
                                insn.va,
                                dst,
                                Expr::Unary(uop, Box::new(src)),
                                ValType::from_bits(32, signed),
                            );
                            return;
                        }
                    }
                }
            }
            "push" => {
                if let Some(regs) = parse_arm_reglist(&ops) {
                    let n = regs.len() as i64;
                    for (i, &reg) in regs.iter().enumerate() {
                        let disp = -4 * n + 4 * i as i64;
                        let pm = ParsedMem {
                            base_reg: REG_SP,
                            index: None,
                            disp,
                            scale: 1,
                            extend: None,
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, 4),
                            src: Expr::Reg { reg, bits: 32 },
                            ty: ValType::U32,
                        });
                        *regs_read |= 1u32 << reg;
                    }
                    push_assign32(
                        stmts,
                        insn.va,
                        REG_SP,
                        Expr::Binary(
                            BinOp::Sub,
                            Box::new(Expr::Reg {
                                reg: REG_SP,
                                bits: 32,
                            }),
                            Box::new(Expr::Imm((4 * n) as u64)),
                        ),
                        ValType::U32,
                    );
                    return;
                }
            }
            "pop" => {
                if let Some(regs) = parse_arm_reglist(&ops) {
                    let n = regs.len() as i64;
                    for (i, &reg) in regs.iter().enumerate() {
                        let pm = ParsedMem {
                            base_reg: REG_SP,
                            index: None,
                            disp: 4 * i as i64,
                            scale: 1,
                            extend: None,
                        };
                        push_assign32(
                            stmts,
                            insn.va,
                            reg,
                            self.make_load_expr(insn.va, pm, 4, false),
                            ValType::U32,
                        );
                    }
                    push_assign32(
                        stmts,
                        insn.va,
                        REG_SP,
                        Expr::Binary(
                            BinOp::Add,
                            Box::new(Expr::Reg {
                                reg: REG_SP,
                                bits: 32,
                            }),
                            Box::new(Expr::Imm((4 * n) as u64)),
                        ),
                        ValType::U32,
                    );
                    return;
                }
            }
            "mrs" => {
                if ops.len() >= 2 {
                    if let Some(dst) = parse_arm_reg(ops[0]) {
                        let sysreg = ops[1].trim().trim_start_matches('#').to_string();
                        push_assign32(stmts, insn.va, dst, Expr::Raw(sysreg), ValType::U32);
                        return;
                    }
                }
            }
            _ => {}
        }
        asm_fallback(stmts);
    }
}
