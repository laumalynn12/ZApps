use super::*;

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub(super) fn build_term(
        &self,
        blk: &BasicBlock,
        last_cmp: Option<&CmpFlags>,
        switch_index: Option<Expr>,
        fp0: Option<(u32, u8)>,
    ) -> BlockTerm {
        let last_va = blk.insns.last().map(|i| i.va).unwrap_or(blk.start_va);
        let succ_edge = |kind: CfgEdgeKind| {
            self.cfg
                .edges
                .iter()
                .find(|e| e.from_block == blk.id && e.kind == kind)
        };

        match blk.tail {
            BlockTailKind::Return => {
                let val = match self.elf.arch {
                    Arch::AArch64 | Arch::X86_64 => Some(Expr::Reg { reg: 0, bits: 64 }),
                    Arch::Arm | Arch::X86 => Some(Expr::Reg { reg: 0, bits: 32 }),
                    Arch::Mips32 => Some(Expr::Reg { reg: 2, bits: 32 }),
                    Arch::Mips64 => Some(Expr::Reg { reg: 2, bits: 64 }),
                    _ => None,
                };
                // FP-returning functions hand the result back in the
                // FP slot 0 register, not the GPR: when the return
                // block never writes the GPR but defines the FP slot,
                // the FP version is the return value.
                let val = match fp0 {
                    Some((id, fbits))
                        if !blk.insns.iter().any(|i| match self.elf.arch {
                            Arch::AArch64 => i.a64_regs_written & 1 != 0,
                            Arch::Arm => i.arm_regs_written & 1 != 0,
                            Arch::X86_64 | Arch::X86 => i.x86_regs_written & 1 != 0,
                            Arch::Mips32 | Arch::Mips64 => {
                                super::mips::mips_reg_masks(i).1 & (1u32 << 2) != 0
                            }
                            _ => false,
                        }) =>
                    {
                        Some(Expr::Var { id, bits: fbits })
                    }
                    _ => val,
                };
                BlockTerm::Return {
                    va: last_va,
                    value: val,
                }
            }
            BlockTailKind::TailCall => {
                if let Some(insn) = blk.insns.last() {
                    let (tva, tname, args) = self.resolve_call_info(insn);
                    BlockTerm::TailCall {
                        va: insn.va,
                        target_va: tva,
                        target: tname,
                        args,
                    }
                } else {
                    BlockTerm::Return {
                        va: last_va,
                        value: None,
                    }
                }
            }
            BlockTailKind::NoreturnCall => BlockTerm::NoreturnCall { va: last_va },
            BlockTailKind::IndirectJump => {
                // Dataflow may have resolved this indirect branch as a
                // tail call through a vtable/GOT slot; its verdict wins
                // over the CFG builder's conservative IndirectJump.
                if let Some(insn) = blk.insns.last() {
                    if let Some(cs) = self.call_by_va.get(&insn.va) {
                        if cs.is_indirect && cs.target_va.is_some() {
                            let (_tva, tname, args) = self.resolve_call_info(insn);
                            return BlockTerm::TailCall {
                                va: insn.va,
                                target_va: cs.target_va,
                                target: tname,
                                args,
                            };
                        }
                    }
                }
                let target = blk
                    .insns
                    .last()
                    .and_then(|i| i.indirect_reg)
                    .map(|reg| Expr::Reg {
                        reg: if self.elf.arch == Arch::Arm {
                            arm_ir_reg(reg)
                        } else {
                            reg
                        },
                        bits: if self.elf.arch == Arch::Arm { 32 } else { 64 },
                    })
                    .unwrap_or_else(|| Expr::Raw("indirect_target".to_string()));
                BlockTerm::IndirectJump {
                    va: last_va,
                    target,
                }
            }
            BlockTailKind::Truncated => BlockTerm::Truncated { va: last_va },
            BlockTailKind::Fallthrough => {
                if let Some(e) = succ_edge(CfgEdgeKind::Fallthrough) {
                    if let Some(tb) = e.to_block {
                        return BlockTerm::Fallthrough { next_block: tb };
                    }
                }
                BlockTerm::Truncated { va: last_va }
            }
            BlockTailKind::UncondJump => {
                if let Some(e) = succ_edge(CfgEdgeKind::UncondJump) {
                    BlockTerm::Jump {
                        target_block: e.to_block,
                        target_va: e.to_va,
                    }
                } else if let Some(e) = succ_edge(CfgEdgeKind::TailCall) {
                    let target = self
                        .cfg
                        .edges
                        .iter()
                        .find(|ed| ed.from_block == blk.id)
                        .map(|ed| ed.to_va)
                        .unwrap_or(0);
                    let name = self.name_for_va(target);
                    BlockTerm::TailCall {
                        va: last_va,
                        target_va: Some(e.to_va),
                        target: name,
                        args: Vec::new(),
                    }
                } else {
                    BlockTerm::Truncated { va: last_va }
                }
            }
            BlockTailKind::CondBranch => {
                let cond = blk
                    .insns
                    .last()
                    .map(|insn| self.lift_branch_cond(insn, last_cmp))
                    .unwrap_or_else(|| Expr::Raw("cond".to_string()));
                let t_edge = succ_edge(CfgEdgeKind::CondTrue);
                let f_edge = succ_edge(CfgEdgeKind::CondFalse);
                BlockTerm::CondBranch {
                    va: last_va,
                    cond,
                    true_block: t_edge.and_then(|e| e.to_block),
                    true_va: t_edge.map(|e| e.to_va).unwrap_or(0),
                    false_block: f_edge.and_then(|e| e.to_block),
                    false_va: f_edge.map(|e| e.to_va).unwrap_or(0),
                }
            }
            BlockTailKind::SwitchJump => {
                let mut by_target: Vec<(Vec<usize>, Option<usize>, u64)> = Vec::new();
                for e in &self.cfg.edges {
                    if e.from_block == blk.id && e.kind == CfgEdgeKind::SwitchCase {
                        let case_num = e.switch_case.unwrap_or(0);
                        if let Some(existing) = by_target
                            .iter_mut()
                            .find(|(_, tb, va)| *tb == e.to_block && *va == e.to_va)
                        {
                            existing.0.push(case_num);
                        } else {
                            by_target.push((vec![case_num], e.to_block, e.to_va));
                        }
                    }
                }
                let idx_expr = switch_index.unwrap_or_else(|| Expr::Raw("switch_idx".to_string()));
                // The default target comes from the CFG
                // (bounds-check branch target recorded by
                // `build_function_cfg`); it was always `None` before.
                let (default_block, default_va) = match self.cfg.switch_default_va(last_va) {
                    Some(dva) => (
                        self.cfg
                            .blocks
                            .iter()
                            .find(|b| b.start_va == dva)
                            .map(|b| b.id),
                        Some(dva),
                    ),
                    None => (None, None),
                };
                BlockTerm::Switch {
                    va: last_va,
                    index: idx_expr,
                    cases: by_target,
                    default_block,
                    default_va,
                }
            }
        }
    }

    pub(super) fn lift_branch_cond(&self, insn: &DecodedInsn, last_cmp: Option<&CmpFlags>) -> Expr {
        let mn = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);

        if matches!(self.elf.arch, Arch::Mips32 | Arch::Mips64) {
            // MIPS branches encode the comparison in the mnemonic/opcode.
            let is64 = self.elf.is_64;
            let mut sink = 0u32;
            let arg = |i: usize, sink: &mut u32| {
                ops.get(i).and_then(|t| mips_operand_expr(t, sink, is64))
            };
            let zero = || Expr::Imm(0);
            let pair = |op: BinOp, sink: &mut u32| {
                let a = arg(0, sink)?;
                let b = arg(1, sink)?;
                Some(Expr::Binary(op, Box::new(a), Box::new(b)))
            };
            let single = |op: BinOp, sink: &mut u32| {
                let a = arg(0, sink)?;
                Some(Expr::Binary(op, Box::new(a), Box::new(zero())))
            };
            let res = match mn.as_str() {
                "beq" => pair(BinOp::Eq, &mut sink),
                "bne" => pair(BinOp::Ne, &mut sink),
                "beqz" => single(BinOp::Eq, &mut sink),
                "bnez" => single(BinOp::Ne, &mut sink),
                "blez" => single(BinOp::SLe, &mut sink),
                "bgtz" => single(BinOp::SGt, &mut sink),
                "bltz" | "bltzal" => single(BinOp::SLt, &mut sink),
                "bgez" | "bgezal" => single(BinOp::SGe, &mut sink),
                "bal" => Some(Expr::Imm(1)),
                _ => None,
            };
            return res.unwrap_or_else(|| Expr::Raw(format!("cond_{mn}")));
        }
        if self.elf.arch == Arch::Arm && matches!(mn.as_str(), "cbz" | "cbnz") && !ops.is_empty() {
            let mut sink = 0u32;
            if let Some(op) = arm_operand_expr(ops[0], insn, &mut sink) {
                let cmp_op = if mn == "cbz" { BinOp::Eq } else { BinOp::Ne };
                return Expr::Binary(cmp_op, Box::new(op), Box::new(Expr::Imm(0)));
            }
        }
        if mn == "cbz" && !ops.is_empty() {
            if let Some(op) = operand_to_expr(ops[0]) {
                return Expr::Binary(BinOp::Eq, Box::new(op), Box::new(Expr::Imm(0)));
            }
        } else if mn == "cbnz" && !ops.is_empty() {
            if let Some(op) = operand_to_expr(ops[0]) {
                return Expr::Binary(BinOp::Ne, Box::new(op), Box::new(Expr::Imm(0)));
            }
        } else if matches!(mn.as_str(), "tbz" | "tbnz") && ops.len() >= 2 {
            if let (Some(op), Some(bit)) = (operand_to_expr(ops[0]), parse_imm_u64(ops[1])) {
                let mask = Expr::Imm(1u64.wrapping_shl((bit & 63) as u32));
                let and_e = Expr::Binary(BinOp::And, Box::new(op), Box::new(mask));
                let cmp_op = if mn == "tbz" { BinOp::Eq } else { BinOp::Ne };
                return Expr::Binary(cmp_op, Box::new(and_e), Box::new(Expr::Imm(0)));
            }
        } else if let Some(cc_str) = mn.strip_prefix("b.") {
            if let Some(cc) = CondCode::parse(cc_str) {
                if let Some(cmp) = last_cmp {
                    return cmp.to_cond_expr(cc);
                }
                return Expr::Raw(format!("cond_{cc_str}"));
            }
        } else if self.elf.arch == Arch::Arm {
            // `b<cond>`: strip the leading 'b' and parse the rest as a
            // condition code (`bl` is a call and never reaches here).
            if let Some(cc_str) = mn.strip_prefix('b') {
                if !cc_str.is_empty() && cc_str != "l" {
                    if let Some(cc) = CondCode::parse(cc_str) {
                        if let Some(cmp) = last_cmp {
                            return cmp.to_cond_expr(cc);
                        }
                        return Expr::Raw(format!("cond_{mn}"));
                    }
                }
            }
        } else if matches!(self.elf.arch, Arch::X86_64 | Arch::X86) {
            if let Some(cc) = mn.strip_prefix('j').and_then(x86_cond_code) {
                if let Some(cmp) = last_cmp {
                    return cmp.to_cond_expr(cc);
                }
                return Expr::Raw(format!("cond_{mn}"));
            }
        }
        Expr::Raw(format!("cond_{mn}"))
    }

    pub(super) fn resolve_call_info(&self, insn: &DecodedInsn) -> (Option<u64>, String, Vec<Expr>) {
        if let Some(cs) = self.call_by_va.get(&insn.va) {
            let name = format_func_ident(&cs.target_label, cs.target_va.unwrap_or(insn.va));
            let mut slot_exprs: Vec<Option<Expr>> = Vec::new();
            let mut fp_args: Vec<Expr> = Vec::new();
            for entry in &cs.args {
                if let Some((reg_lbl, val_str)) = entry.split_once('=') {
                    if let Some(slot) = parse_arg_slot_label(reg_lbl) {
                        while slot_exprs.len() <= slot {
                            slot_exprs.push(None);
                        }
                        slot_exprs[slot] = Some(parse_df_arg(slot as u8, val_str));
                    } else if let Some((freg, fbits)) = parse_fp_slot_label(reg_lbl) {
                        // FP register placeholder: the raw register
                        // name lets propagation substitute the version
                        // actually written into the register.
                        let e = parse_df_arg(freg, val_str);
                        fp_args.push(match e {
                            Expr::Reg { .. } => Expr::Raw(fp_reg_name(freg, fbits)),
                            other => other,
                        });
                    }
                }
            }
            let mut args: Vec<Expr> = slot_exprs
                .into_iter()
                .enumerate()
                .map(|(i, opt)| {
                    opt.unwrap_or(Expr::Reg {
                        reg: i as u8,
                        bits: 64,
                    })
                })
                .collect();
            args.extend(fp_args);
            return (cs.target_va, name, args);
        }
        if let Some(tva) = insn.branch_target {
            let name = self.name_for_va(tva);
            return (Some(tva), name, Vec::new());
        }
        if let Some(reg) = insn.indirect_reg {
            return (None, format!("/* call */ x{reg}"), Vec::new());
        }
        (None, format!("sub_{:x}", insn.va), Vec::new())
    }

    pub(super) fn name_for_va(&self, va: u64) -> String {
        if let Some(plt) = self.elf.plt_by_va.get(&va) {
            return format_func_ident(plt, va);
        }
        if let Some(sym) = (self.get_sym)(va) {
            return format_func_ident(&sym, va);
        }
        if let Some(f) = find_containing_function(self.funcs, va).filter(|f| f.va == va) {
            let mut scratch = DemangleScratch::default();
            let raw = f.display_name(self.data, self.elf, &mut scratch);
            return format_func_ident(&raw, va);
        }
        format!("sub_{va:x}")
    }

    pub(super) fn resolve_va_expr(&self, va: u64) -> Expr {
        if let Some(se) = (self.get_str)(va) {
            let preview = se.read_preview(self.data, 64);
            return Expr::StrLit(preview);
        }
        if let Some(sym) = (self.get_sym)(va) {
            return Expr::Sym {
                va,
                name: format_func_ident(&sym, va),
            };
        }
        if let Some(plt) = self.elf.plt_by_va.get(&va) {
            return Expr::Sym {
                va,
                name: format_func_ident(plt, va),
            };
        }
        if let Some(got) = self.elf.lookup_got_import(self.data, va) {
            return Expr::Sym {
                va,
                name: format_func_ident(&got, va),
            };
        }
        Expr::Imm(va)
    }

    /// Reads a float constant at `target_va` (an ADRP-resolved `.rodata`
    /// address or a literal-pool address) and returns it as a float
    /// literal expression. `None` when the address is unreadable, the
    /// width is not 4/8 bytes, or the bits are non-finite.
    pub(super) fn fp_load_const(&self, target_va: Option<u64>, width: u8) -> Option<Expr> {
        let va = target_va?;
        let off = self.elf.va_to_offset(va)?;
        match width {
            4 => {
                let v = f32::from_bits(read_u32(self.data, off, self.elf.is_le).ok()?);
                if !v.is_finite() {
                    return None;
                }
                Some(Expr::FImm(v as f64))
            }
            8 => {
                let v = f64::from_bits(read_u64(self.data, off, self.elf.is_le).ok()?);
                if !v.is_finite() {
                    return None;
                }
                Some(Expr::FImm(v))
            }
            _ => None,
        }
    }

    pub(super) fn resolve_literal_load(&self, lit_va: u64) -> Expr {
        if let Some(got) = self.elf.lookup_got_import(self.data, lit_va) {
            return Expr::Sym {
                va: lit_va,
                name: format_func_ident(&got, lit_va),
            };
        }
        if let Some(off) = self.elf.va_to_offset(lit_va) {
            if let Ok(v) = read_u64(self.data, off, self.elf.is_le) {
                return self.resolve_va_expr(v);
            }
        }
        self.resolve_va_expr(lit_va)
    }

    pub(super) fn make_load_expr(&self, site_va: u64, pm: ParsedMem, width: u8, signed: bool) -> Expr {
        if pm.index.is_none() {
            if let Some(acc) = self.access_by_va.get(&site_va) {
                return Expr::Field {
                    base: Box::new(Expr::Arg {
                        index: acc.base_arg,
                        bits: 64,
                    }),
                    off: acc.offset,
                    width: acc.width_bytes,
                    signed,
                };
            }
        }
        // `[sp, #off]` is a stable stack variable (`stack_0x<off>`)
        // under the fixed-SP model — a spill/reload pair names the
        // same local instead of `*(…)(sp + off)`.
        if pm.index.is_none() && pm.base_reg == REG_SP {
            if let Some(id) = stack_var_id(pm.disp) {
                return Expr::Var {
                    id,
                    bits: width.saturating_mul(8).min(128),
                };
            }
        }
        let addr = build_mem_addr_expr(pm);
        if pm.index.is_none() && pm.disp >= 0 && pm.disp <= 0x2000 && pm.base_reg != REG_SP {
            Expr::Field {
                base: Box::new(Expr::Reg {
                    reg: pm.base_reg,
                    bits: 64,
                }),
                off: pm.disp,
                width,
                signed,
            }
        } else {
            Expr::Load {
                addr: Box::new(addr),
                width,
                signed,
            }
        }
    }

    pub(super) fn make_store_lval(&self, site_va: u64, pm: ParsedMem, width: u8) -> LVal {
        if pm.index.is_none() {
            if let Some(acc) = self.access_by_va.get(&site_va) {
                return LVal::Field {
                    base: Expr::Arg {
                        index: acc.base_arg,
                        bits: 64,
                    },
                    off: acc.offset,
                    width: acc.width_bytes,
                };
            }
        }
        // A store to `[sp, #off]` defines the same named stack
        // local a later reload reads.
        if pm.index.is_none() && pm.base_reg == REG_SP {
            if let Some(id) = stack_var_id(pm.disp) {
                return LVal::Var {
                    id,
                    ty: ValType::from_load(width, false),
                };
            }
        }
        if pm.index.is_none() && pm.disp >= 0 && pm.disp <= 0x2000 && pm.base_reg != REG_SP {
            LVal::Field {
                base: Expr::Reg {
                    reg: pm.base_reg,
                    bits: 64,
                },
                off: pm.disp,
                width,
            }
        } else {
            LVal::Mem {
                addr: build_mem_addr_expr(pm),
                width,
            }
        }
    }
}
