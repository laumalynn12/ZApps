use super::*;

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub(super) fn lift_x86_block(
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
            regs_read |= x86_ir_mask(insn.x86_regs_read);
            regs_written |= x86_ir_mask(insn.x86_regs_written);
            let is_tail_insn = idx == last_idx
                && !matches!(
                    blk.tail,
                    BlockTailKind::Fallthrough | BlockTailKind::Truncated
                );
            if is_tail_insn {
                break;
            }
            self.lift_x86_insn(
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

    pub(super) fn lift_x86_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        last_cmp: &mut Option<CmpFlags>,
        regs_read: &mut u32,
        fp_versions: &mut [Option<u32>; 32],
    ) {
        let mn_full = insn.mnemonic.to_ascii_lowercase();
        let mn = mn_full
            .strip_prefix("lock ")
            .unwrap_or(&mn_full)
            .to_string();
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
                writes: x86_ir_mask(insn.x86_regs_written),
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
            return;
        }
        match mn.as_str() {
            "nop" | "endbr64" | "endbr32" => return,
            _ => {}
        }
        // `add/sub rsp, imm` frame allocation is not program logic.
        if matches!(mn.as_str(), "add" | "sub") && ops.len() >= 2 {
            if let Some((REG_SP, _)) = parse_x86_reg(ops[0]) {
                if ops[1].trim().starts_with('-') || parse_imm_u64(ops[1].trim()).is_some() {
                    return;
                }
            }
        }
        // `lea reg, [rip+...]` / `mov reg, imm` via structured mov_imm.
        if matches!(mn.as_str(), "lea" | "mov") {
            if let Some((rd_dec, val)) = insn.mov_imm {
                let dst = if rd_dec == 4 { REG_SP } else { rd_dec };
                if dst != REG_SP {
                    let dbits = ops
                        .first()
                        .and_then(|t| parse_x86_reg(t))
                        .map(|(_, b)| b)
                        .unwrap_or(64);
                    let src = if mn == "lea" && insn.literal_va.is_some() {
                        self.resolve_va_expr(val)
                    } else if mn == "mov" && insn.literal_va.is_some() {
                        self.resolve_literal_load(val)
                    } else {
                        Expr::Imm(val)
                    };
                    let ty = if matches!(src, Expr::Sym { .. } | Expr::StrLit(_)) {
                        ValType::Ptr
                    } else {
                        ValType::from_bits(dbits, false)
                    };
                    push_assign_bits(stmts, insn.va, dst, dbits, src, ty);
                    return;
                }
            }
        }
        // Precompute the memory operand address/load for both the
        // load/store handling below and ALU fallbacks in the match.
        let mut mem_pm: Option<ParsedMem> = None;
        let mut mem_load: Option<Expr> = None;
        let mem_width: u8 = insn.mem_op.map(|m| m.width_bytes).unwrap_or(8);
        if let Some(mem) = insn.mem_op {
            if mem.base == 31 && mem.index.is_some() && insn.literal_va.is_none() {
                // Index-only addressing (`lea eax, [edi*4 - 8]`): no base
                // register, base term is the zero register.
                let ir = |d: u8| if d == 4 { REG_SP } else { d };
                let pm = ParsedMem {
                    base_reg: REG_ZERO,
                    index: mem.index.map(|i| (ir(i), 32)),
                    disp: mem.disp,
                    scale: 1u64 << mem.shift.min(6),
                    extend: None,
                };
                mem_pm = Some(pm);
                mem_load = Some(self.make_load_expr(insn.va, pm, mem.width_bytes, false));
            } else if mem.base == 31 && mem.index.is_none() && insn.literal_va.is_none() {
                // Absolute / segment-relative addressing (`gs:[0x14]` TLS
                // loads): base is the zero register, disp is the offset.
                let pm = ParsedMem {
                    base_reg: REG_ZERO,
                    index: None,
                    disp: mem.disp,
                    scale: 1,
                    extend: None,
                };
                mem_pm = Some(pm);
                mem_load = Some(self.make_load_expr(insn.va, pm, mem.width_bytes, false));
            } else if mem.base == 31 {
                mem_load = insn.literal_va.map(|lit| Expr::Load {
                    addr: Box::new(Expr::Imm(lit)),
                    width: mem.width_bytes,
                    signed: false,
                });
            } else {
                let ir = |d: u8| if d == 4 { REG_SP } else { d };
                let pm = ParsedMem {
                    base_reg: ir(mem.base),
                    index: mem.index.map(|i| (ir(i), 32)),
                    disp: mem.disp,
                    scale: 1u64 << mem.shift.min(6),
                    extend: None,
                };
                mem_pm = Some(pm);
                mem_load = Some(self.make_load_expr(insn.va, pm, mem.width_bytes, false));
            }
        }

        // Loads/stores via the decoder's structured mem_op.
        if let Some(mem) = insn.mem_op {
            let fp_move = mn.starts_with("movss")
                || mn.starts_with("movsd")
                || mn.starts_with("movaps")
                || mn.starts_with("movups")
                || mn.starts_with("movdqa")
                || mn.starts_with("movdqu");
            let load_store = matches!(
                mn.as_str(),
                "mov" | "movzx" | "movsx" | "movsxd" | "lea" | "cmp" | "test" | "add" | "adc"
                    | "sub" | "sbb" | "and" | "or" | "xor" | "inc" | "dec" | "neg" | "not"
            );
            if load_store && !fp_move {
                let ir = |d: u8| if d == 4 { REG_SP } else { d };
                if mem.base == 31 && mem_pm.is_none() {
                    // RIP-relative (literal_va set) or absolute.
                    if mn == "cmp" || mn == "test" {
                        if let Some(load) = mem_load.clone() {
                            let (lhs, rhs) = if ops[0].contains('[') {
                                (
                                    Some(load),
                                    ops.get(1).and_then(|t| x86_operand_expr(t, regs_read)),
                                )
                            } else {
                                (
                                    ops.first().and_then(|t| x86_operand_expr(t, regs_read)),
                                    Some(load),
                                )
                            };
                            if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
                                *last_cmp = Some(CmpFlags::plain(lhs, rhs, mn == "test"));
                                return;
                            }
                        }
                        asm_fallback(stmts);
                        return;
                    }
                    if mem.is_write {
                        if let (Some(lit), Some(src)) = (
                            insn.literal_va,
                            ops.get(1).and_then(|t| x86_operand_expr(t, regs_read)),
                        ) {
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: LVal::Mem {
                                    addr: Expr::Imm(lit),
                                    width: mem.width_bytes,
                                },
                                src,
                                ty: ValType::from_load(mem.width_bytes, false),
                            });
                            return;
                        }
                        asm_fallback(stmts);
                        return;
                    }
                    if insn.literal_va.is_some() && mn != "lea" {
                        if let Some(lit) = insn.literal_va {
                            if let Some((dst, dbits)) =
                                ops.first().and_then(|t| parse_x86_reg(t))
                            {
                                let signed = matches!(mn.as_str(), "movsx" | "movsxd");
                                push_assign_bits(
                                    stmts,
                                    insn.va,
                                    dst,
                                    dbits,
                                    self.resolve_literal_load(lit),
                                    ValType::from_bits(dbits, signed),
                                );
                                return;
                            }
                        }
                    }
                    asm_fallback(stmts);
                    return;
                }
                let pm = mem_pm.unwrap();
                if pm.base_reg < 32 {
                    *regs_read |= 1u32 << pm.base_reg;
                }
                if let Some((idx_r, _)) = pm.index {
                    if idx_r < 32 {
                        *regs_read |= 1u32 << idx_r;
                    }
                }
                if mn == "cmp" || mn == "test" {
                    let load = mem_load
                        .clone()
                        .unwrap_or_else(|| self.make_load_expr(insn.va, pm, mem.width_bytes, false));
                    let (lhs, rhs) = if ops[0].contains('[') {
                        (
                            Some(load),
                            ops.get(1).and_then(|t| x86_operand_expr(t, regs_read)),
                        )
                    } else {
                        (
                            ops.first().and_then(|t| x86_operand_expr(t, regs_read)),
                            Some(load),
                        )
                    };
                    if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
                        *last_cmp = Some(CmpFlags::plain(lhs, rhs, mn == "test"));
                        return;
                    }
                } else if matches!(mn.as_str(), "add" | "adc" | "sub" | "sbb" | "and" | "or" | "xor")
                    && mem.is_write
                {
                    // Read-modify-write on memory (`add [rax], rcx`).
                    if let (Some(load), Some(rhs)) = (
                        mem_load.clone(),
                        ops.get(1).and_then(|t| x86_operand_expr(t, regs_read)),
                    ) {
                        let binop = match mn.as_str() {
                            "add" | "adc" => BinOp::Add,
                            "sub" | "sbb" => BinOp::Sub,
                            "and" => BinOp::And,
                            "or" => BinOp::Or,
                            _ => BinOp::Xor,
                        };
                        let expr = Expr::Binary(binop, Box::new(load), Box::new(rhs));
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, mem.width_bytes),
                            src: expr.clone(),
                            ty: ValType::from_load(mem.width_bytes, false),
                        });
                        *last_cmp = Some(CmpFlags::plain(expr, Expr::Imm(0), false));
                        return;
                    }
                } else if matches!(mn.as_str(), "inc" | "dec" | "neg" | "not") && mem.is_write {
                    if let Some(load) = mem_load.clone() {
                        let expr = match mn.as_str() {
                            "inc" => Expr::Binary(BinOp::Add, Box::new(load), Box::new(Expr::Imm(1))),
                            "dec" => Expr::Binary(BinOp::Sub, Box::new(load), Box::new(Expr::Imm(1))),
                            "neg" => Expr::Unary(UnaryOp::Neg, Box::new(load)),
                            _ => Expr::Unary(UnaryOp::BitNot, Box::new(load)),
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, mem.width_bytes),
                            src: expr.clone(),
                            ty: ValType::from_load(mem.width_bytes, false),
                        });
                        if mn != "not" {
                            *last_cmp = Some(CmpFlags::plain(expr, Expr::Imm(0), false));
                        }
                        return;
                    }
                } else if mn == "lea" {
                    if let Some((dst, dbits)) = ops.first().and_then(|t| parse_x86_reg(t)) {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            build_mem_addr_expr(pm),
                            ValType::Ptr,
                        );
                        return;
                    }
                } else if mem.is_write {
                    let src = ops
                        .first()
                        .and_then(|t| x86_operand_expr(t, regs_read))
                        .unwrap_or(Expr::Reg {
                            reg: ir(mem.reg),
                            bits: mem.width_bytes.saturating_mul(8).max(8),
                        });
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: self.make_store_lval(insn.va, pm, mem.width_bytes),
                        src,
                        ty: ValType::from_load(mem.width_bytes, false),
                    });
                    return;
                } else if matches!(mn.as_str(), "mov" | "movzx" | "movsx" | "movsxd") {
                    let signed = matches!(mn.as_str(), "movsx" | "movsxd");
                    if let Some((dst, dbits)) = ops.first().and_then(|t| parse_x86_reg(t)) {
                        let src = self.make_load_expr(insn.va, pm, mem.width_bytes, signed);
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            src,
                            ValType::from_bits(dbits, signed),
                        );
                        return;
                    }
                }
            }
        }

        match mn.as_str() {
            "movss" | "movsd" | "movaps" | "movapd" | "movups" | "movupd" | "movdqa" | "movdqu"
                | "movq" | "movd"
                if ops.len() >= 2 =>
            {
                if ops[0].contains('[') {
                    if let (Some(pm), Some(src)) = (
                        mem_pm,
                        x86_fp_operand_expr(fp_versions, ops[1], &mem_load),
                    ) {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, mem_width),
                            src,
                            ty: ValType::from_fp_width(mem_width),
                        });
                        return;
                    }
                }
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let src = x86_fp_operand_expr(fp_versions, ops[1], &mem_load)
                        .or_else(|| x86_operand_expr(ops[1], regs_read));
                    if let Some(src) = src {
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
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    // `movd eax, xmm1`: GPR ← low bits of the FP register.
                    let src = parse_x86_fp_reg(ops[1])
                        .map(|(sr, sb)| fp_read_expr(fp_versions, sr, sb))
                        .or_else(|| if ops[1].contains('[') { mem_load.clone() } else { None });
                    if let Some(src) = src {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            src,
                            ValType::from_bits(dbits, false),
                        );
                        return;
                    }
                }
            }
            "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
                if ops.len() >= 2 =>
            {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    if let Some(rhs) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
                        let binop = match mn.as_str() {
                            "addss" | "addsd" => BinOp::Add,
                            "subss" | "subsd" => BinOp::Sub,
                            "mulss" | "mulsd" => BinOp::Mul,
                            _ => BinOp::SDiv,
                        };
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Binary(binop, Box::new(lhs), Box::new(rhs)),
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            "minss" | "maxss" | "minsd" | "maxsd" if ops.len() >= 2 => {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    if let Some(rhs) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
                        let target = if mn.starts_with("min") { "fmin" } else { "fmax" };
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Call {
                                target_va: None,
                                target: target.to_string(),
                                args: vec![lhs, rhs],
                            },
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            "cvtss2sd" | "cvtsd2ss" if ops.len() >= 2 => {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    if let Some(src) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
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
            }
            "cvtsi2ss" | "cvtsi2sd" if ops.len() >= 2 => {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let src = x86_operand_expr(ops[1], regs_read)
                        .or_else(|| if ops[1].contains('[') { mem_load.clone() } else { None });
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
            "cvttss2si" | "cvtsd2si" | "cvttsd2si" | "cvtss2si" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let Some(src) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
                        let uop = if dbits == 32 {
                            UnaryOp::Fcvtzs32
                        } else {
                            UnaryOp::Fcvtzs64
                        };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Unary(uop, Box::new(src)),
                            ValType::from_bits(dbits, true),
                        );
                        return;
                    }
                }
            }
            "comiss" | "comisd" | "ucomiss" | "ucomisd" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (
                    x86_fp_operand_expr(fp_versions, ops[0], &mem_load),
                    x86_fp_operand_expr(fp_versions, ops[1], &mem_load),
                ) {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, false));
                    return;
                }
            }
            "xorps" | "xorpd" | "pxor" if ops.len() >= 2 => {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let fp_ty = ValType::from_fp_width(fb / 8);
                    let src = if ops[1].trim().eq_ignore_ascii_case(ops[0].trim()) {
                        Expr::Imm(0)
                    } else if let Some(rhs) =
                        x86_fp_operand_expr(fp_versions, ops[1], &mem_load)
                    {
                        Expr::Binary(
                            BinOp::Xor,
                            Box::new(fp_read_expr(fp_versions, fd, fb)),
                            Box::new(rhs),
                        )
                    } else {
                        asm_fallback(stmts);
                        return;
                    };
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                        src,
                        ty: fp_ty,
                    });
                    return;
                }
            }
            "mov" | "movabs" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let Some(src) = x86_operand_expr(ops[1], regs_read) {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            src,
                            ValType::from_bits(dbits, false),
                        );
                        return;
                    }
                }
            }
            "movzx" | "movsx" | "movsxd" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let Some((sr, sbits)) = parse_x86_reg(ops[1]) {
                        *regs_read |= 1u32 << sr;
                        let uop = match (mn.as_str(), sbits) {
                            ("movzx", 8) => UnaryOp::Zxt8,
                            ("movzx", 16) => UnaryOp::Zxt16,
                            ("movzx", _) => UnaryOp::Zxt32,
                            ("movsx", 8) => UnaryOp::Sxt8,
                            ("movsx", 16) => UnaryOp::Sxt16,
                            _ => UnaryOp::Sxt32,
                        };
                        let signed = mn != "movzx";
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Unary(uop, Box::new(Expr::Reg { reg: sr, bits: sbits })),
                            ValType::from_bits(dbits, signed),
                        );
                        return;
                    }
                }
            }
            "add" | "adc" | "sub" | "sbb" | "and" | "or" | "xor" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let (lhs_tok, rhs_tok) = if ops.len() >= 3 {
                        (ops[1], ops[2])
                    } else {
                        (ops[0], ops[1])
                    };
                    let lhs = x86_operand_expr(lhs_tok, regs_read)
                        .or_else(|| if lhs_tok.contains('[') { mem_load.clone() } else { None });
                    let rhs = x86_operand_expr(rhs_tok, regs_read)
                        .or_else(|| if rhs_tok.contains('[') { mem_load.clone() } else { None });
                    if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
                        let (binop, signed) = match mn.as_str() {
                            "add" | "adc" => (BinOp::Add, true),
                            "sub" | "sbb" => (BinOp::Sub, true),
                            "and" => (BinOp::And, false),
                            "or" => (BinOp::Or, false),
                            _ => (BinOp::Xor, false),
                        };
                        let expr = Expr::Binary(binop, Box::new(lhs), Box::new(rhs));
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            expr,
                            ValType::from_bits(dbits, signed),
                        );
                        *last_cmp = Some(CmpFlags::plain(
                            Expr::Reg { reg: dst, bits: dbits },
                            Expr::Imm(0),
                            false,
                        ));
                        return;
                    }
                }
            }
            "inc" | "dec" | "neg" | "not" if ops.len() >= 1 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let Some(src) = x86_operand_expr(ops[0], regs_read) {
                        let expr = match mn.as_str() {
                            "inc" => Expr::Binary(BinOp::Add, Box::new(src), Box::new(Expr::Imm(1))),
                            "dec" => Expr::Binary(BinOp::Sub, Box::new(src), Box::new(Expr::Imm(1))),
                            "neg" => Expr::Unary(UnaryOp::Neg, Box::new(src)),
                            _ => Expr::Unary(UnaryOp::BitNot, Box::new(src)),
                        };
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            expr,
                            ValType::from_bits(dbits, true),
                        );
                        if mn != "not" {
                            *last_cmp = Some(CmpFlags::plain(
                                Expr::Reg { reg: dst, bits: dbits },
                                Expr::Imm(0),
                                false,
                            ));
                        }
                        return;
                    }
                }
            }
            "cmp" | "test" if ops.len() >= 2 => {
                let rhs = x86_operand_expr(ops[1], regs_read)
                    .or_else(|| if ops[1].contains('[') { mem_load.clone() } else { None });
                if let (Some(lhs), Some(rhs)) = (x86_operand_expr(ops[0], regs_read), rhs) {
                    *last_cmp = Some(CmpFlags::plain(lhs, rhs, mn == "test"));
                    return;
                }
            }
            "shl" | "sal" | "shr" | "sar" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let (Some(src), Some(amt)) = (
                        x86_operand_expr(ops[0], regs_read),
                        x86_operand_expr(ops[1], regs_read),
                    ) {
                        let binop = match mn.as_str() {
                            "shl" | "sal" => BinOp::Shl,
                            "shr" => {
                                if dbits == 32 {
                                    BinOp::UShr32
                                } else {
                                    BinOp::UShr64
                                }
                            }
                            _ => {
                                if dbits == 32 {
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
                            dbits,
                            Expr::Binary(binop, Box::new(src), Box::new(amt)),
                            ValType::from_bits(dbits, false),
                        );
                        *last_cmp = Some(CmpFlags::plain(
                            Expr::Reg { reg: dst, bits: dbits },
                            Expr::Imm(0),
                            false,
                        ));
                        return;
                    }
                }
            }
            "mul" if ops.len() >= 1 => {
                // Single-operand mul: accumulator (rax/eax/ax/al) *= src.
                let src = x86_operand_expr(ops[0], regs_read)
                    .or_else(|| if ops[0].contains('[') { mem_load.clone() } else { None });
                let dbits = parse_x86_reg(ops[0]).map(|(_, b)| b).unwrap_or(64);
                if let Some(src) = src {
                    push_assign_bits(
                        stmts,
                        insn.va,
                        0,
                        dbits,
                        Expr::Binary(
                            BinOp::Mul,
                            Box::new(Expr::Reg { reg: 0, bits: dbits }),
                            Box::new(src),
                        ),
                        ValType::from_bits(dbits, true),
                    );
                    return;
                }
            }
            "shrd" | "shld" if ops.len() >= 3 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let src = x86_operand_expr(ops[1], regs_read);
                    let amt = x86_operand_expr(ops[2], regs_read);
                    if let (Some(src), Some(amt)) = (src, amt) {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Call {
                                target_va: None,
                                target: mn.clone(),
                                args: vec![
                                    Expr::Reg { reg: dst, bits: dbits },
                                    src,
                                    amt,
                                ],
                            },
                            ValType::from_bits(dbits, false),
                        );
                        return;
                    }
                }
            }
            _ if matches!(
                mn.split(' ').last().unwrap_or(""),
                "movsb" | "movsw" | "movsd" | "movsq" | "stosb" | "stosw" | "stosl" | "stosq"
                    | "lodsb" | "lodsw" | "lodsl" | "lodsq" | "scasb" | "scasw" | "scasl"
                    | "scasq" | "cmpsb" | "cmpsw" | "cmpsl" | "cmpsq"
            ) =>
            {
                // String instructions: modelled as an opaque call so the
                // memory/clobber side effects stay visible in pseudo-code.
                stmts.push(Stmt::Call {
                    va: insn.va,
                    ret_reg: None,
                    ret_var: None,
                    target_va: None,
                    target: mn.clone(),
                    args: Vec::new(),
                    is_tail: false,
                });
                return;
            }
            "imul" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let (a_tok, b_tok) = if ops.len() >= 3 {
                        (ops[1], ops[2])
                    } else {
                        (ops[0], ops[1])
                    };
                    let a = x86_operand_expr(a_tok, regs_read)
                        .or_else(|| if a_tok.contains('[') { mem_load.clone() } else { None });
                    let b = x86_operand_expr(b_tok, regs_read)
                        .or_else(|| if b_tok.contains('[') { mem_load.clone() } else { None });
                    if let (Some(a), Some(b)) = (a, b) {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Binary(BinOp::Mul, Box::new(a), Box::new(b)),
                            ValType::from_bits(dbits, true),
                        );
                        return;
                    }
                }
            }
            "push" if ops.len() >= 1 => {
                let src = x86_operand_expr(ops[0], regs_read)
                    .or_else(|| if ops[0].contains('[') { mem_load.clone() } else { None });
                if let Some(src) = src {
                    let pm = ParsedMem {
                        base_reg: REG_SP,
                        index: None,
                        disp: -8,
                        scale: 1,
                        extend: None,
                    };
                    stmts.push(Stmt::Assign {
                        va: insn.va,
                        dst: self.make_store_lval(insn.va, pm, 8),
                        src,
                        ty: ValType::U64,
                    });
                    push_assign_bits(
                        stmts,
                        insn.va,
                        REG_SP,
                        64,
                        Expr::Binary(
                            BinOp::Sub,
                            Box::new(Expr::Reg { reg: REG_SP, bits: 64 }),
                            Box::new(Expr::Imm(8)),
                        ),
                        ValType::U64,
                    );
                    return;
                }
            }
            "pop" if ops.len() >= 1 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let pm = ParsedMem {
                        base_reg: REG_SP,
                        index: None,
                        disp: 0,
                        scale: 1,
                        extend: None,
                    };
                    let src = self.make_load_expr(insn.va, pm, 8, false);
                    push_assign_bits(
                        stmts,
                        insn.va,
                        dst,
                        dbits,
                        src,
                        ValType::from_bits(dbits, false),
                    );
                    push_assign_bits(
                        stmts,
                        insn.va,
                        REG_SP,
                        64,
                        Expr::Binary(
                            BinOp::Add,
                            Box::new(Expr::Reg { reg: REG_SP, bits: 64 }),
                            Box::new(Expr::Imm(8)),
                        ),
                        ValType::U64,
                    );
                    return;
                }
            }
            "leave" => {
                push_assign_bits(
                    stmts,
                    insn.va,
                    REG_SP,
                    64,
                    Expr::Reg { reg: 5, bits: 64 },
                    ValType::U64,
                );
                let pm = ParsedMem {
                    base_reg: REG_SP,
                    index: None,
                    disp: 0,
                    scale: 1,
                    extend: None,
                };
                let src = self.make_load_expr(insn.va, pm, 8, false);
                push_assign_bits(stmts, insn.va, 5, 64, src, ValType::U64);
                push_assign_bits(
                    stmts,
                    insn.va,
                    REG_SP,
                    64,
                    Expr::Binary(
                        BinOp::Add,
                        Box::new(Expr::Reg { reg: REG_SP, bits: 64 }),
                        Box::new(Expr::Imm(8)),
                    ),
                    ValType::U64,
                );
                return;
            }
            "cdqe" => {
                push_assign_bits(
                    stmts,
                    insn.va,
                    0,
                    64,
                    Expr::Unary(UnaryOp::Sxt32, Box::new(Expr::Reg { reg: 0, bits: 32 })),
                    ValType::I64,
                );
                return;
            }
            _ if mn.starts_with("set") => {
                if let Some(cc) = mn.strip_prefix("set").and_then(x86_cond_code) {
                    if let Some((dst, dbits)) = ops.first().and_then(|t| parse_x86_reg(t)) {
                        let cond = last_cmp
                            .as_ref()
                            .map(|c| c.to_cond_expr(cc))
                            .unwrap_or_else(|| Expr::Raw(format!("cond_{mn}")));
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Ternary {
                                cond: Box::new(cond),
                                t: Box::new(Expr::Imm(1)),
                                f: Box::new(Expr::Imm(0)),
                            },
                            ValType::from_load(1, false),
                        );
                        return;
                    }
                }
            }
            _ if mn.starts_with("cmov") => {
                if let Some(cc) = mn.strip_prefix("cmov").and_then(x86_cond_code) {
                    if let Some((dst, dbits)) = ops.first().and_then(|t| parse_x86_reg(t)) {
                        if let Some(src) = ops.get(1).and_then(|t| x86_operand_expr(t, regs_read))
                            .or_else(|| {
                                if ops[1].contains('[') {
                                    mem_load.clone()
                                } else {
                                    None
                                }
                            })
                        {
                            let cond = last_cmp
                                .as_ref()
                                .map(|c| c.to_cond_expr(cc))
                                .unwrap_or_else(|| Expr::Raw(format!("cond_{mn}")));
                            push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                dbits,
                                Expr::Ternary {
                                    cond: Box::new(cond),
                                    t: Box::new(src),
                                    f: Box::new(Expr::Reg { reg: dst, bits: dbits }),
                                },
                                ValType::from_bits(dbits, false),
                            );
                            return;
                        }
                    }
                }
            }
            "clc" => {
                *last_cmp = None;
                return;
            }
            "bswap" if ops.len() >= 1 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    push_assign_bits(
                        stmts,
                        insn.va,
                        dst,
                        dbits,
                        Expr::Call {
                            target_va: None,
                            target: "bswap".to_string(),
                            args: vec![Expr::Reg { reg: dst, bits: dbits }],
                        },
                        ValType::from_bits(dbits, false),
                    );
                    return;
                }
            }
            "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let src = x86_operand_expr(ops[1], regs_read)
                        .or_else(|| if ops[1].contains('[') { mem_load.clone() } else { None });
                    if let Some(src) = src {
                        push_assign_bits(
                            stmts,
                            insn.va,
                            dst,
                            dbits,
                            Expr::Call {
                                target_va: None,
                                target: mn.clone(),
                                args: vec![src],
                            },
                            ValType::from_bits(dbits, false),
                        );
                        return;
                    }
                }
            }
            "bt" | "bts" | "btr" | "btc" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    if let Some(bit) =
                        x86_operand_expr(ops[1], regs_read).or_else(|| {
                            if ops[1].contains('[') {
                                mem_load.clone()
                            } else {
                                None
                            }
                        })
                    {
                        let dst_expr = Expr::Reg { reg: dst, bits: dbits };
                        let mask = Expr::Binary(
                            BinOp::Shl,
                            Box::new(Expr::Imm(1)),
                            Box::new(bit),
                        );
                        match mn.as_str() {
                            "bt" => {
                                let shifted = Expr::Binary(
                                    if dbits == 32 { BinOp::UShr32 } else { BinOp::UShr64 },
                                    Box::new(dst_expr),
                                    Box::new(match x86_operand_expr(ops[1], regs_read) {
                                        Some(b) => b,
                                        None => Expr::Imm(0),
                                    }),
                                );
                                *last_cmp = Some(CmpFlags::plain(
                                    Expr::Binary(
                                        BinOp::And,
                                        Box::new(shifted),
                                        Box::new(Expr::Imm(1)),
                                    ),
                                    Expr::Imm(0),
                                    false,
                                ));
                            }
                            "bts" => push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                dbits,
                                Expr::Binary(BinOp::Or, Box::new(dst_expr), Box::new(mask)),
                                ValType::from_bits(dbits, false),
                            ),
                            "btr" => push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                dbits,
                                Expr::Binary(
                                    BinOp::And,
                                    Box::new(dst_expr),
                                    Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(mask))),
                                ),
                                ValType::from_bits(dbits, false),
                            ),
                            _ => push_assign_bits(
                                stmts,
                                insn.va,
                                dst,
                                dbits,
                                Expr::Binary(BinOp::Xor, Box::new(dst_expr), Box::new(mask)),
                                ValType::from_bits(dbits, false),
                            ),
                        }
                        return;
                    }
                }
            }
            "fld" | "fild" | "fstp" | "fistp" if ops.len() >= 1 => {
                // x87 stack is not modelled; st(0) is tracked in fp slot
                // 31. Register forms (`fld st(1)`) are approximated as
                // no-ops beyond the tracked st(0).
                const ST0: u8 = 31;
                if ops[0].contains('[') {
                    if mn == "fld" || mn == "fild" {
                        if let Some(src) = mem_load.clone() {
                            let w = mem_width;
                            let ty = ValType::from_fp_width(w);
                            stmts.push(Stmt::Assign {
                                va: insn.va,
                                dst: fp_write_lval(insn.va, fp_versions, ST0, ty),
                                src,
                                ty,
                            });
                            return;
                        }
                    } else if let Some(pm) = mem_pm {
                        let src = fp_read_expr(fp_versions, ST0, mem_width * 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: self.make_store_lval(insn.va, pm, mem_width),
                            src,
                            ty: ValType::from_fp_width(mem_width),
                        });
                        return;
                    }
                } else {
                    return;
                }
            }
            _ if (mn.starts_with("pshuf")
                || mn.starts_with("punpck")
                || mn.starts_with("shufp"))
                && ops.len() >= 2 =>
            {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    let rhs = x86_fp_operand_expr(fp_versions, ops[1], &mem_load);
                    let imm = if ops.len() >= 3 {
                        x86_operand_expr(ops[2], regs_read)
                    } else {
                        Some(Expr::Imm(0))
                    };
                    if let (Some(rhs), Some(imm)) = (rhs, imm) {
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Call {
                                target_va: None,
                                target: mn.clone(),
                                args: vec![lhs, rhs, imm],
                            },
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            _ if ops.len() >= 2
                && (mn.starts_with("padd")
                    || mn.starts_with("psub")
                    || mn.starts_with("pmul")
                    || mn.starts_with("pand")
                    || mn.starts_with("por")
                    || mn.starts_with("pxor")
                    || mn.starts_with("addp")
                    || mn.starts_with("subp")
                    || mn.starts_with("mulp")
                    || mn.starts_with("divp")
                    || mn.starts_with("andp")
                    || mn.starts_with("andnp")
                    || mn.starts_with("orps")
                    || mn.starts_with("orpd")
                    || mn.starts_with("xorp")) =>
            {
                // Packed SSE integer/FP arithmetic and logic: modelled
                // whole-register (lane semantics not tracked), like the
                // AArch64 NEON path.
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    if let Some(rhs) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
                        let expr = if mn.starts_with("padd") || mn.starts_with("addp") {
                            Expr::Binary(BinOp::Add, Box::new(lhs), Box::new(rhs))
                        } else if mn.starts_with("psub") || mn.starts_with("subp") {
                            Expr::Binary(BinOp::Sub, Box::new(lhs), Box::new(rhs))
                        } else if mn.starts_with("pmul") || mn.starts_with("mulp") {
                            Expr::Binary(BinOp::Mul, Box::new(lhs), Box::new(rhs))
                        } else if mn.starts_with("divp") {
                            Expr::Binary(BinOp::SDiv, Box::new(lhs), Box::new(rhs))
                        } else if mn.starts_with("pandn") || mn.starts_with("andnp") {
                            Expr::Binary(
                                BinOp::And,
                                Box::new(lhs),
                                Box::new(Expr::Unary(UnaryOp::BitNot, Box::new(rhs))),
                            )
                        } else if mn.starts_with("pand") || mn.starts_with("andp") {
                            Expr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs))
                        } else if mn.starts_with("por") || mn.starts_with("orp") {
                            Expr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs))
                        } else {
                            Expr::Binary(BinOp::Xor, Box::new(lhs), Box::new(rhs))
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
            }
            _ if ops.len() >= 2
                && mn.len() >= 7
                && mn.starts_with("cmp")
                && matches!(
                    &mn[3..mn.len() - 2],
                    "lt" | "le" | "gt" | "ge" | "eq" | "neq"
                ) =>
            {
                // Packed/scalar FP compare: result lanes are all-ones or
                // zero. Modelled whole-register as a ternary mask.
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    if let Some(rhs) = x86_fp_operand_expr(fp_versions, ops[1], &mem_load) {
                        let cop = match &mn[3..mn.len() - 2] {
                            "lt" => BinOp::SLt,
                            "le" => BinOp::SLe,
                            "gt" => BinOp::SGt,
                            "ge" => BinOp::SGe,
                            "eq" => BinOp::Eq,
                            _ => BinOp::Ne,
                        };
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Ternary {
                                cond: Box::new(Expr::Binary(cop, Box::new(lhs), Box::new(rhs))),
                                t: Box::new(Expr::SImm(-1)),
                                f: Box::new(Expr::Imm(0)),
                            },
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            "blendvpd" | "blendvps" | "pblendvb" if ops.len() >= 3 => {
                if let Some((fd, fb)) = parse_x86_fp_reg(ops[0]) {
                    let lhs = fp_read_expr(fp_versions, fd, fb);
                    let rhs = x86_fp_operand_expr(fp_versions, ops[1], &mem_load);
                    let mask = x86_fp_operand_expr(fp_versions, ops[2], &mem_load);
                    if let (Some(rhs), Some(mask)) = (rhs, mask) {
                        let fp_ty = ValType::from_fp_width(fb / 8);
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: fp_write_lval(insn.va, fp_versions, fd, fp_ty),
                            src: Expr::Call {
                                target_va: None,
                                target: mn.clone(),
                                args: vec![lhs, rhs, mask],
                            },
                            ty: fp_ty,
                        });
                        return;
                    }
                }
            }
            _ => {}
        }
        asm_fallback(stmts);
    }
}
