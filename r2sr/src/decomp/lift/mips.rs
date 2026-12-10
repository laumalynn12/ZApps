use super::*;

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub(super) fn lift_mips_block(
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
            let (rd_mask, wr_mask) = mips_reg_masks(insn);
            regs_read |= rd_mask;
            regs_written |= wr_mask;
            let is_tail_insn = idx == last_idx
                && !matches!(
                    blk.tail,
                    BlockTailKind::Fallthrough | BlockTailKind::Truncated
                );
            if is_tail_insn {
                break;
            }
            self.lift_mips_insn(
                insn,
                &mut stmts,
                &mut last_cmp,
                &mut regs_read,
                regs_written & !wr_mask,
                &mut fp_versions,
            );
        }
        let term = self.build_term(
            blk,
            last_cmp.as_ref(),
            None,
            fp_versions[0].map(|id| (id, 64)),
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

    #[allow(clippy::too_many_arguments)]
    fn lift_mips_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        last_cmp: &mut Option<CmpFlags>,
        regs_read: &mut u32,
        regs_written_before: u32,
        fp_versions: &mut [Option<u32>; 32],
    ) {
        let is64 = self.elf.is_64;
        let bits: u8 = if is64 { 64 } else { 32 };
        let mn = insn.mnemonic.to_ascii_lowercase();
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
                writes: mips_reg_masks(insn).1,
            });
        };
        if insn.decode_failed {
            asm_fallback(stmts);
            return;
        }
        if insn.is_call {
            let (tva, tname, mut args) = self.resolve_call_info(insn);
            if args.is_empty() {
                // No dataflow callsite args for MIPS: recover integer
                // arguments from registers written earlier in the block
                // ($a0..$a3); propagation substitutes their SSA values.
                for r in 4..=7u8 {
                    if regs_written_before & (1u32 << r) != 0 {
                        args.push(Expr::Reg { reg: r, bits });
                    }
                }
            }
            stmts.push(Stmt::Call {
                va: insn.va,
                ret_reg: Some(2),
                ret_var: None,
                target_va: tva,
                target: tname,
                args,
                is_tail: false,
            });
            *last_cmp = None;
            return;
        }
        let reg_of = |tok: &str| parse_mips_reg(tok);
        let expr_of = |tok: &str, rr: &mut u32| mips_operand_expr(tok, rr, is64);
        let load_width = |m: &str| -> Option<(u8, bool)> {
            Some(match m {
                "lb" | "lbu" => (1, m == "lb"),
                "lh" | "lhu" => (2, m == "lh"),
                "lw" => (4, true),
                "ld" => (8, true),
                "lwc1" => (4, false),
                "ldc1" => (8, false),
                _ => return None,
            })
        };
        let store_width = |m: &str| -> Option<u8> {
            Some(match m {
                "sb" => 1,
                "sh" => 2,
                "sw" | "swc1" => 4,
                "sd" | "sdc1" => 8,
                _ => return None,
            })
        };

        // Loads: `lw $v0, 0x10($sp)` / FP `lwc1 $f0, 0($a0)`.
        if ops.len() >= 2 {
            if let Some((w, signed)) = load_width(&mn) {
                if let Some(pm) = parse_mips_mem(ops[1]) {
                    if mn == "lwc1" || mn == "ldc1" {
                        if let Some(fd) = parse_mips_fp_reg(ops[0]) {
                            let ty = ValType::from_fp_width(w);
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                                src: self.make_load_expr(insn.va, pm, w, false),
                                ty,
                            });
                            return;
                        }
                    } else if let Some(dst) = reg_of(ops[0]) {
                        if dst != REG_ZERO {
                            push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                bits,
                                self.make_load_expr(insn.va, pm, w, signed),
                                ValType::from_bits(bits, signed),
                            );
                            return;
                        }
                        return;
                    }
                }
            }
            if let Some(w) = store_width(&mn) {
                if let Some(pm) = parse_mips_mem(ops[1]) {
                    let src = if mn == "swc1" || mn == "sdc1" {
                        parse_mips_fp_reg(ops[0]).map(|r| fp_read_expr(fp_versions, r, w * 8))
                    } else {
                        expr_of(ops[0], regs_read)
                    };
                    if let Some(src) = src {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, w),
                            src,
                            ty: if mn == "swc1" || mn == "sdc1" {
                                ValType::from_fp_width(w)
                            } else {
                                ValType::from_bits(bits, false)
                            },
                        });
                        return;
                    }
                }
            }
        }

        // FP arithmetic/compares/conversions (`add.s`, `c.lt.d`, ...).
        if let Some((base, suffix)) = mn.split_once('.') {
            let fbits: u8 = if suffix == "d" { 64 } else { 32 };
            if matches!(base, "add" | "sub" | "mul" | "div") && ops.len() >= 3 {
                if let Some(fd) = parse_mips_fp_reg(ops[0]) {
                    let a = fp_operand_mips(fp_versions, ops[1], fbits);
                    let b = fp_operand_mips(fp_versions, ops[2], fbits)
                        .or_else(|| parse_mips_mem(ops[2]).map(|pm| self.make_load_expr(insn.va, pm, fbits / 8, false)));
                    if let (Some(a), Some(b)) = (a, b) {
                        let op = match base {
                            "add" => BinOp::Add,
                            "sub" => BinOp::Sub,
                            "mul" => BinOp::Mul,
                            _ => BinOp::SDiv,
                        };
                        let ty = ValType::from_fp_width(fbits / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                            src: Expr::Binary(op, Box::new(a), Box::new(b)),
                            ty,
                        });
                        return;
                    }
                }
            }
            if matches!(base, "abs" | "neg" | "mov") && ops.len() >= 2 {
                if let Some(fd) = parse_mips_fp_reg(ops[0]) {
                    if let Some(a) = fp_operand_mips(fp_versions, ops[1], fbits) {
                        let ty = ValType::from_fp_width(fbits / 8);
                        let src = match base {
                            "abs" => Expr::Call {
                                target_va: None,
                                target: "fabs".to_string(),
                                args: vec![a],
                            },
                            "neg" => Expr::Unary(UnaryOp::Neg, Box::new(a)),
                            _ => a,
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                            src,
                            ty,
                        });
                        return;
                    }
                }
            }
            if base == "cvt" && ops.len() >= 2 {
                // `cvt.<dst>.<src>`: dst "w" is a GPR, "s"/"d" an FP reg.
                let dst_kind = mn.split('.').nth(1).unwrap_or("");
                if dst_kind == "w" {
                    if let Some(dst) = reg_of(ops[0]) {
                        if let Some(a) = fp_operand_mips(fp_versions, ops[1], 64) {
                            let uop = if bits == 32 {
                                UnaryOp::Fcvtzs32
                            } else {
                                UnaryOp::Fcvtzs64
                            };
                            push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                bits,
                                Expr::Unary(uop, Box::new(a)),
                                ValType::from_bits(bits, true),
                            );
                            return;
                        }
                    }
                } else if let Some(fd) = parse_mips_fp_reg(ops[0]) {
                    let src_bits = if mn.split('.').nth(2) == Some("d") { 64 } else { 32 };
                    if let Some(a) = fp_operand_mips(fp_versions, ops[1], src_bits)
                        .or_else(|| expr_of(ops[1], regs_read))
                    {
                        let ty = ValType::from_fp_width(fbits / 8);
                        let uop = if fbits == 64 {
                            UnaryOp::Scvtf64
                        } else {
                            UnaryOp::Scvtf32
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                            src: Expr::Unary(uop, Box::new(a)),
                            ty,
                        });
                        return;
                    }
                }
                asm_fallback(stmts);
                return;
            }
            if base == "c" && ops.len() >= 2 {
                // FP compare (`c.lt.s`): record for bc1t/bc1f (approximated).
                let a = fp_operand_mips(fp_versions, ops[0], fbits);
                let b = fp_operand_mips(fp_versions, ops[1], fbits);
                if let (Some(a), Some(b)) = (a, b) {
                    *last_cmp = Some(CmpFlags::plain(a, b, false));
                    return;
                }
                asm_fallback(stmts);
                return;
            }
        }

        match mn.as_str() {
            "nop" => return,
            "move" if ops.len() >= 2 => {
                if let (Some(dst), Some(src)) = (reg_of(ops[0]), expr_of(ops[1], regs_read)) {
                    if dst != REG_ZERO {
                        push_assign_bits(stmts, insn.va, dst, bits, src, ValType::from_bits(bits, false));
                    }
                    return;
                }
            }
            "lui" if ops.len() >= 2 => {
                if let (Some(dst), Some(imm)) = (reg_of(ops[0]), parse_mips_imm(ops[1])) {
                    if dst != REG_ZERO {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            Expr::Imm(((imm as u64) & 0xFFFF) << 16),
                            ValType::from_bits(bits, false),
                        );
                    }
                    return;
                }
            }
            "addiu" | "addi" | "daddiu" | "daddi" | "ori" | "andi" | "xori" if ops.len() >= 3 => {
                if let (Some(dst), Some(src)) = (reg_of(ops[0]), expr_of(ops[1], regs_read)) {
                    if let Some(imm) = parse_mips_imm(ops[2]) {
                        if dst != REG_ZERO {
                            let (op, operand) = match mn.as_str() {
                                "ori" => (BinOp::Or, Expr::Imm((imm as u64) & 0xFFFF)),
                                "andi" => (BinOp::And, Expr::Imm((imm as u64) & 0xFFFF)),
                                "xori" => (BinOp::Xor, Expr::Imm((imm as u64) & 0xFFFF)),
                                _ => (BinOp::Add, Expr::SImm(((imm as i16) as i64))),
                            };
                            push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                bits,
                                Expr::Binary(op, Box::new(src), Box::new(operand)),
                                ValType::from_bits(bits, mn != "ori" && mn != "andi" && mn != "xori"),
                            );
                        }
                        return;
                    }
                }
            }
            "addu" | "add" | "daddu" | "dsubu" | "subu" | "sub" | "and" | "or" | "xor" | "nor"
            | "slt" | "sltu" | "mul" if ops.len() >= 3 =>
            {
                if let (Some(dst), Some(a), Some(b)) = (
                    reg_of(ops[0]),
                    expr_of(ops[1], regs_read),
                    expr_of(ops[2], regs_read),
                ) {
                    if dst != REG_ZERO {
                        let (op, ty_signed) = match mn.as_str() {
                            "addu" | "add" | "daddu" => (BinOp::Add, true),
                            "subu" | "sub" | "dsubu" => (BinOp::Sub, true),
                            "and" => (BinOp::And, false),
                            "or" => (BinOp::Or, false),
                            "xor" => (BinOp::Xor, false),
                            "slt" => (BinOp::SLt, false),
                            "sltu" => (BinOp::ULt, false),
                            _ => (BinOp::Mul, true),
                        };
                        let expr = if mn == "nor" {
                            Expr::Unary(
                                UnaryOp::BitNot,
                                Box::new(Expr::Binary(BinOp::Or, Box::new(a), Box::new(b))),
                            )
                        } else {
                            Expr::Binary(op, Box::new(a), Box::new(b))
                        };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            expr,
                            ValType::from_bits(bits, ty_signed),
                        );
                    }
                    return;
                }
            }
            "sll" | "srl" | "sra" | "sllv" | "srlv" | "srav" | "dsll" | "dsrl" | "dsra"
            | "dsllv" | "dsrlv" | "dsrav" | "dsll32" | "dsrl32" | "dsra32" if ops.len() >= 3 => {
                if let (Some(dst), Some(a), Some(amt)) = (
                    reg_of(ops[0]),
                    expr_of(ops[1], regs_read),
                    expr_of(ops[2], regs_read),
                ) {
                    if dst != REG_ZERO {
                        let op = match mn.as_str() {
                            "sll" | "sllv" | "dsll" | "dsllv" | "dsll32" => BinOp::Shl,
                            "srl" | "srlv" | "dsrl" | "dsrlv" | "dsrl32" => {
                                if bits == 32 {
                                    BinOp::UShr32
                                } else {
                                    BinOp::UShr64
                                }
                            }
                            _ => {
                                if bits == 32 {
                                    BinOp::AShr32
                                } else {
                                    BinOp::AShr64
                                }
                            }
                        };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            Expr::Binary(op, Box::new(a), Box::new(amt)),
                            ValType::from_bits(bits, false),
                        );
                    }
                    return;
                }
            }
            "div" | "divu" | "rem" | "remu" if ops.len() >= 3 => {
                if let (Some(dst), Some(a), Some(b)) = (
                    reg_of(ops[0]),
                    expr_of(ops[1], regs_read),
                    expr_of(ops[2], regs_read),
                ) {
                    if dst != REG_ZERO {
                        let op = match mn.as_str() {
                            "div" => BinOp::SDiv,
                            "divu" => BinOp::UDiv,
                            "rem" => BinOp::SMod,
                            _ => BinOp::UMod,
                        };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            Expr::Binary(op, Box::new(a), Box::new(b)),
                            ValType::from_bits(bits, true),
                        );
                    }
                    return;
                }
            }
            "mtc1" | "mtc2" | "dmtc1" | "dmtc2" if ops.len() >= 2 => {
                if let (Some(fd), Some(src)) = (
                    parse_mips_fp_reg(ops[1]),
                    expr_of(ops[0], regs_read),
                ) {
                    let ty = ValType::from_fp_width(if mn.starts_with('d') { 8 } else { 4 });
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, ty),
                        src,
                        ty,
                    });
                    return;
                }
            }
            "mfc1" | "mfc2" | "dmfc1" | "dmfc2" if ops.len() >= 2 => {
                if let (Some(dst), Some(fr)) = (reg_of(ops[0]), parse_mips_fp_reg(ops[1])) {
                    if dst != REG_ZERO {
                        let fb = if mn.starts_with('d') { 64 } else { 32 };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            fp_read_expr(fp_versions, fr, fb),
                            ValType::from_bits(bits, false),
                        );
                    }
                    return;
                }
            }
            "mfhi" | "mflo" if ops.len() >= 1 => {
                if let Some(dst) = reg_of(ops[0]) {
                    if dst != REG_ZERO {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            bits,
                            Expr::Call {
                                target_va: None,
                                target: mn.clone(),
                                args: Vec::new(),
                            },
                            ValType::from_bits(bits, false),
                        );
                    }
                    return;
                }
            }
            "beq" | "bne" | "beqz" | "bnez" | "blez" | "bgtz" | "bltz" | "bgez" | "bgezal"
            | "bltzal" | "bal" | "bc1t" | "bc1f" | "bc1tl" | "bc1fl" => {
                // Branch condition is derived in lift_branch_cond from
                // the branch insn itself; nothing to emit here.
                return;
            }
            _ => {}
        }
        asm_fallback(stmts);
    }
}

pub(super) fn fp_operand_mips(
    fp_versions: &[Option<u32>; 32],
    tok: &str,
    bits: u8,
) -> Option<Expr> {
    let r = parse_mips_fp_reg(tok)?;
    Some(fp_read_expr(fp_versions, r, bits))
}

pub(super) fn mips_reg_masks(insn: &DecodedInsn) -> (u32, u32) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);
    let mut read = 0u32;
    let mut written = 0u32;
    let is_store = matches!(
        mn.as_str(),
        "sb" | "sh" | "sw" | "sd" | "swc1" | "sdc1" | "swc" | "sdc"
    );
    let is_branch = mn.starts_with('b') || mn == "b" || mn.starts_with('j');
    for (i, tok) in ops.iter().enumerate() {
        if let Some(r) = parse_mips_reg(tok) {
            if (r as u32) < 32 {
                if i == 0 && !is_store && !is_branch && r != REG_ZERO {
                    written |= 1u32 << r;
                } else {
                    read |= 1u32 << r;
                }
            }
            continue;
        }
        if let Some(pm) = parse_mips_mem(tok) {
            if (pm.base_reg as u32) < 32 {
                read |= 1u32 << pm.base_reg;
            }
        }
    }
    if insn.is_call {
        written |= 1u32 << REG_LR;
    }
    (read, written)
}
