//! Instruction-to-IR lifter for AArch64 basic blocks (with asm(...) fallback for other arches).

use crate::analysis::cfg::{BasicBlock, BlockTailKind, CfgEdgeKind, FunctionCfg};
use crate::analysis::dataflow::{CallSiteAnalysis, FunctionDataflow, StructAccess};
use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::arch::DecodedInsn;
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{read_u32, read_u64, Arch, ElfBinary};
use crate::decomp::ir::{
    format_func_ident, parse_a64_reg_bits, parse_imm_u64, BinOp, BlockTerm, CmpFlags, CondCode,
    Expr, LVal, LiftedBlock, Stmt, UnaryOp, ValType, REG_FP, REG_SP, REG_ZERO,
};
use std::borrow::Cow;
use std::collections::HashMap;

pub struct LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub data: &'a [u8],
    pub elf: &'a ElfBinary,
    pub funcs: &'a [FunctionEntry],
    pub cfg: &'a FunctionCfg,
    pub call_by_va: HashMap<u64, &'a CallSiteAnalysis>,
    pub access_by_va: HashMap<u64, &'a StructAccess>,
    pub get_str: FStr,
    pub get_sym: FSym,
}

#[derive(Debug, Clone, Copy)]
struct ParsedMem {
    base_reg: u8,
    index: Option<(u8, u8)>,
    disp: i64,
    scale: u64,
    extend: Option<UnaryOp>,
}

impl<'a, FStr, FSym> LiftCtx<'a, FStr, FSym>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    pub fn new(
        data: &'a [u8],
        elf: &'a ElfBinary,
        funcs: &'a [FunctionEntry],
        cfg: &'a FunctionCfg,
        df: &'a FunctionDataflow,
        get_str: FStr,
        get_sym: FSym,
    ) -> Self {
        let mut call_by_va = HashMap::with_capacity(df.call_sites.len());
        for c in &df.call_sites {
            call_by_va.insert(c.site_va, c);
        }
        let mut access_by_va = HashMap::with_capacity(df.struct_accesses.len());
        for a in &df.struct_accesses {
            access_by_va.insert(a.site_va, a);
        }
        Self {
            data,
            elf,
            funcs,
            cfg,
            call_by_va,
            access_by_va,
            get_str,
            get_sym,
        }
    }

    pub fn lift_block(&self, blk: &BasicBlock) -> LiftedBlock {
        if self.elf.arch != Arch::AArch64 {
            return self.lift_fallback_arch_block(blk);
        }

        let mut stmts: Vec<Stmt> = Vec::with_capacity(blk.insns.len());
        let mut adrp_pages: [Option<u64>; 33] = [None; 33];
        let mut last_cmp: Option<CmpFlags> = None;
        let mut regs_read: u32 = 0;
        let mut regs_written: u32 = 0;
        let mut switch_index_expr: Option<Expr> = None;

        let last_idx = blk.insns.len().saturating_sub(1);
        for (idx, insn) in blk.insns.iter().enumerate() {
            regs_read |= insn.a64_regs_read;
            regs_written |= insn.a64_regs_written;
            let is_tail_insn = idx == last_idx
                && !matches!(blk.tail, BlockTailKind::Fallthrough | BlockTailKind::Truncated);

            if idx + 4 >= blk.insns.len() {
                if let Some((rn, _)) = insn.cmp_imm {
                    if rn < 31 {
                        let bits = split_operands(&insn.operands)
                            .first()
                            .and_then(|t| parse_a64_reg_bits(t))
                            .map(|(_, b)| b)
                            .unwrap_or(64);
                        switch_index_expr = Some(Expr::Reg { reg: rn, bits });
                    }
                }
            }

            if is_tail_insn {
                break;
            }

            if is_frame_noise(insn) {
                continue;
            }

            self.lift_a64_insn(insn, &mut stmts, &mut adrp_pages, &mut last_cmp);
        }

        let term = self.build_term(blk, last_cmp.as_ref(), switch_index_expr);
        LiftedBlock {
            id: blk.id,
            start_va: blk.start_va,
            end_va: blk.end_va,
            stmts,
            term,
            regs_read,
            regs_written,
        }
    }

    fn lift_fallback_arch_block(&self, blk: &BasicBlock) -> LiftedBlock {
        let mut stmts = Vec::with_capacity(blk.insns.len());
        let last_idx = blk.insns.len().saturating_sub(1);
        for (idx, insn) in blk.insns.iter().enumerate() {
            let is_tail_insn = idx == last_idx
                && !matches!(blk.tail, BlockTailKind::Fallthrough | BlockTailKind::Truncated);
            if is_tail_insn {
                break;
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
            } else {
                let txt = if insn.operands.is_empty() {
                    insn.mnemonic.clone()
                } else {
                    format!("{} {}", insn.mnemonic, insn.operands)
                };
                stmts.push(Stmt::Asm { va: insn.va, text: txt });
            }
        }
        let term = self.build_term(blk, None, None);
        LiftedBlock {
            id: blk.id,
            start_va: blk.start_va,
            end_va: blk.end_va,
            stmts,
            term,
            regs_read: 0,
            regs_written: 0,
        }
    }

    fn lift_a64_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        adrp_pages: &mut [Option<u64>; 33],
        last_cmp: &mut Option<CmpFlags>,
    ) {
        let mn = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);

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
            if let Some(va) = resolved_va {
                let expr = self.resolve_va_expr(va);
                let ty = if matches!(expr, Expr::StrLit(_) | Expr::Sym { .. }) {
                    ValType::Ptr
                } else {
                    ValType::U64
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg { reg: rd, bits: rd_bits },
                    src: expr,
                    ty,
                });
                return;
            }
            let src_reg = Expr::Reg { reg: rn, bits: rn_bits };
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
                dst: LVal::Reg { reg: rd, bits: rd_bits },
                src,
                ty,
            });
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
            let src_reg = Expr::Reg { reg: rn, bits: rn_bits };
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
                dst: LVal::Reg { reg: rd, bits: rd_bits },
                src,
                ty: ValType::from_bits(rd_bits, true),
            });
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
            *last_cmp = Some(CmpFlags {
                lhs: Expr::Reg { reg: rn, bits: rn_bits },
                rhs: Expr::Imm(imm),
                is_tst: false,
            });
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
            } else {
                clear_adrp_mask(adrp_pages, insn.a64_regs_written);
            }
            if rd != REG_SP && rd != REG_ZERO {
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg { reg: rd, bits: rd_bits },
                    src: Expr::Reg { reg: rn, bits: rn_bits },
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
                let src = if insn.literal_va.is_some() {
                    self.resolve_va_expr(val)
                } else {
                    Expr::Imm(val)
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: LVal::Reg { reg: rd, bits: rd_bits },
                    src,
                    ty: ValType::from_bits(rd_bits, false),
                });
            }
            return;
        }

        // Memory loads & stores (parsing full bracket scale/extend `[base, idx, sxtw/lsl #n]`)
        if let Some(mem) = insn.mem_op {
            let parsed_mem = parse_a64_mem_brackets(&insn.operands).unwrap_or(ParsedMem {
                base_reg: mem.base,
                index: mem.index.map(|i| (i, 64)),
                disp: mem.disp,
                scale: 1,
                extend: None,
            });
            let adrp_resolved_va =
                if parsed_mem.index.is_none() && (parsed_mem.base_reg as usize) < adrp_pages.len() {
                    adrp_pages[parsed_mem.base_reg as usize]
                        .map(|page| (page as i64).wrapping_add(parsed_mem.disp) as u64)
                } else {
                    None
                };
            clear_adrp_mask(adrp_pages, insn.a64_regs_written);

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
                    Expr::Reg { reg: src_reg, bits: src_bits }
                };
                stmts.push(Stmt::Assign {
                    va: insn.va,
                    dst: self.make_store_lval(insn.va, parsed_mem, mem.width_bytes),
                    src: val_expr,
                    ty: ValType::from_load(mem.width_bytes, false),
                });
                return;
            } else {
                let (dst_reg, dst_bits) = ops
                    .first()
                    .and_then(|s| parse_a64_reg_bits(s))
                    .unwrap_or((mem.reg, if mem.width_bytes <= 4 { 32 } else { 64 }));
                if dst_reg == REG_SP || dst_reg == REG_ZERO {
                    return;
                }
                if let Some(target_va) = adrp_resolved_va {
                    if let Some(got_sym) = self.elf.lookup_got_import(self.data, target_va) {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: dst_reg, bits: dst_bits },
                            src: Expr::Sym {
                                va: target_va,
                                name: format_func_ident(&got_sym, target_va),
                            },
                            ty: ValType::Ptr,
                        });
                        return;
                    }
                    if let Some(off) = self.elf.va_to_offset(target_va) {
                        let ptr_val = if mem.width_bytes == 8 {
                            read_u64(self.data, off, self.elf.is_le).ok()
                        } else if mem.width_bytes == 4 {
                            read_u32(self.data, off, self.elf.is_le).ok().map(|v| v as u64)
                        } else {
                            None
                        };
                        if let Some(v) = ptr_val {
                            let resolved = self.resolve_va_expr(v);
                            if !matches!(resolved, Expr::Imm(_)) {
                                stmts.push(Stmt::Assign {
                                    va: insn.va,
                                    dst: LVal::Reg { reg: dst_reg, bits: dst_bits },
                                    src: resolved,
                                    ty: ValType::Ptr,
                                });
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
                    dst: LVal::Reg { reg: dst_reg, bits: dst_bits },
                    src: self.make_load_expr(insn.va, parsed_mem, mem.width_bytes, signed),
                    ty,
                });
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
                        dst: LVal::Reg { reg: rd, bits: rd_bits },
                        src: expr,
                        ty: ValType::from_bits(rd_bits, false),
                    });
                    return;
                }
            }
        }

        clear_adrp_mask(adrp_pages, insn.a64_regs_written);

        match mn.as_str() {
            "nop" | "hint" | "bti" | "autiasp" | "paciasp" | "clrex" => return,
            "cmp" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    *last_cmp = Some(CmpFlags { lhs, rhs, is_tst: false });
                    return;
                }
            }
            "cmn" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    let rhs_neg = match rhs {
                        Expr::Imm(v) => Expr::SImm(-(v as i64)),
                        other => Expr::Unary(UnaryOp::Neg, Box::new(other)),
                    };
                    *last_cmp = Some(CmpFlags {
                        lhs,
                        rhs: rhs_neg,
                        is_tst: false,
                    });
                    return;
                }
            }
            "tst" if ops.len() >= 2 => {
                if let (Some(lhs), Some(rhs)) = (operand_to_expr(ops[0]), operand_to_expr(ops[1])) {
                    *last_cmp = Some(CmpFlags { lhs, rhs, is_tst: true });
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
                        let width_mask = if rd_bits == 32 { 0xFFFF_FFFFu64 } else { u64::MAX };
                        let mask = (!(0xFFFFu64.wrapping_shl(shift as u32))) & width_mask;
                        let updated = Expr::Binary(
                            BinOp::Or,
                            Box::new(Expr::Binary(
                                BinOp::And,
                                Box::new(Expr::Reg { reg: rd, bits: rd_bits }),
                                Box::new(Expr::Imm(mask)),
                            )),
                            Box::new(Expr::Imm(part)),
                        );
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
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
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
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
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src: val,
                            ty: ValType::from_bits(rd_bits, true),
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
                            "csinc" => Expr::Binary(BinOp::Add, Box::new(rm), Box::new(Expr::Imm(1))),
                            "csinv" => Expr::Unary(UnaryOp::BitNot, Box::new(rm)),
                            "csneg" => Expr::Unary(UnaryOp::Neg, Box::new(rm)),
                            _ => rm,
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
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
            "mov" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    if rd < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src,
                            ty: ValType::from_bits(rd_bits, false),
                        });
                        return;
                    }
                }
            }
            "mvn" | "neg" | "negs" if ops.len() >= 2 => {
                if let (Some((rd, rd_bits)), Some(src)) =
                    (parse_a64_reg_bits(ops[0]), operand_to_expr(ops[1]))
                {
                    let uop = if mn == "mvn" { UnaryOp::BitNot } else { UnaryOp::Neg };
                    let expr = Expr::Unary(uop, Box::new(src));
                    if rd < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src: expr.clone(),
                            ty: ValType::from_bits(rd_bits, true),
                        });
                    }
                    if mn == "negs" {
                        *last_cmp = Some(CmpFlags {
                            lhs: expr,
                            rhs: Expr::Imm(0),
                            is_tst: false,
                        });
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
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src: Expr::Unary(uop, Box::new(src)),
                            ty: ValType::from_bits(rd_bits, signed),
                        });
                        return;
                    }
                }
            }
            "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "lsl" | "lsr"
            | "asr" | "mul" | "sdiv" | "udiv" | "smull" | "umull" | "smnegl"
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
                        "and" | "ands" => (BinOp::And, false, rd_bits),
                        "orr" => (BinOp::Or, false, rd_bits),
                        "eor" => (BinOp::Xor, false, rd_bits),
                        "lsl" => (BinOp::Shl, false, rd_bits),
                        "lsr" => (
                            if rd_bits == 32 { BinOp::UShr32 } else { BinOp::UShr64 },
                            false,
                            rd_bits,
                        ),
                        "asr" => (
                            if rd_bits == 32 { BinOp::AShr32 } else { BinOp::AShr64 },
                            true,
                            rd_bits,
                        ),
                        "smull" | "smnegl" => (BinOp::MulWideS, true, 64),
                        "umull" => (BinOp::MulWideU, false, 64),
                        "mul" => (BinOp::Mul, true, rd_bits),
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
                    } else if mn == "smnegl" {
                        Expr::Unary(
                            UnaryOp::Neg,
                            Box::new(Expr::Binary(bin_op, Box::new(lhs), Box::new(rhs_with_shift))),
                        )
                    } else {
                        Expr::Binary(bin_op, Box::new(lhs), Box::new(rhs_with_shift))
                    };
                    if rd < 31 {
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: out_bits },
                            src: expr.clone(),
                            ty: ValType::from_bits(out_bits, signed),
                        });
                    }
                    if matches!(mn.as_str(), "adds" | "subs" | "ands") {
                        let target_cmp = if rd < 31 {
                            Expr::Reg { reg: rd, bits: out_bits }
                        } else {
                            expr
                        };
                        *last_cmp = Some(CmpFlags {
                            lhs: target_cmp,
                            rhs: Expr::Imm(0),
                            is_tst: false,
                        });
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
                            dst: LVal::Reg { reg: rd, bits: out_bits },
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
                        let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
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
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src: shifted,
                            ty: ValType::from_bits(rd_bits, false),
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
                                Expr::Binary(BinOp::And, Box::new(shifted), Box::new(Expr::Imm(mask)))
                            }
                        };
                        stmts.push(Stmt::Assign {
                            va: insn.va,
                            dst: LVal::Reg { reg: rd, bits: rd_bits },
                            src: result_expr,
                            ty: ValType::from_bits(rd_bits, is_signed),
                        });
                        return;
                    }
                }
            }
            _ => {}
        }

        let txt = if insn.operands.is_empty() {
            mn
        } else {
            format!("{mn} {}", insn.operands)
        };
        stmts.push(Stmt::Asm { va: insn.va, text: txt });
    }

    fn build_term(
        &self,
        blk: &BasicBlock,
        last_cmp: Option<&CmpFlags>,
        switch_index: Option<Expr>,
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
                let val = if self.elf.arch == Arch::AArch64 {
                    Some(Expr::Reg { reg: 0, bits: 64 })
                } else {
                    None
                };
                BlockTerm::Return { va: last_va, value: val }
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
                    BlockTerm::Return { va: last_va, value: None }
                }
            }
            BlockTailKind::NoreturnCall => BlockTerm::NoreturnCall { va: last_va },
            BlockTailKind::IndirectJump => {
                let target = blk
                    .insns
                    .last()
                    .and_then(|i| i.indirect_reg)
                    .map(|reg| Expr::Reg { reg, bits: 64 })
                    .unwrap_or_else(|| Expr::Raw("indirect_target".to_string()));
                BlockTerm::IndirectJump { va: last_va, target }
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
                BlockTerm::Switch {
                    va: last_va,
                    index: idx_expr,
                    cases: by_target,
                    default_block: None,
                    default_va: None,
                }
            }
        }
    }

    fn lift_branch_cond(&self, insn: &DecodedInsn, last_cmp: Option<&CmpFlags>) -> Expr {
        let mn = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);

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
        }
        Expr::Raw(format!("cond_{mn}"))
    }

    fn resolve_call_info(&self, insn: &DecodedInsn) -> (Option<u64>, String, Vec<Expr>) {
        if let Some(cs) = self.call_by_va.get(&insn.va) {
            let name = format_func_ident(&cs.target_label, cs.target_va.unwrap_or(insn.va));
            let mut slot_exprs: Vec<Option<Expr>> = Vec::new();
            for entry in &cs.args {
                if let Some((reg_lbl, val_str)) = entry.split_once('=') {
                    if let Some(slot) = parse_arg_slot_label(reg_lbl) {
                        while slot_exprs.len() <= slot {
                            slot_exprs.push(None);
                        }
                        slot_exprs[slot] = Some(parse_df_arg(slot as u8, val_str));
                    }
                }
            }
            let args: Vec<Expr> = slot_exprs
                .into_iter()
                .enumerate()
                .map(|(i, opt)| opt.unwrap_or(Expr::Reg { reg: i as u8, bits: 64 }))
                .collect();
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

    fn name_for_va(&self, va: u64) -> String {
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

    fn resolve_va_expr(&self, va: u64) -> Expr {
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

    fn resolve_literal_load(&self, lit_va: u64) -> Expr {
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

    fn make_load_expr(
        &self,
        site_va: u64,
        pm: ParsedMem,
        width: u8,
        signed: bool,
    ) -> Expr {
        if pm.index.is_none() {
            if let Some(acc) = self.access_by_va.get(&site_va) {
                return Expr::Field {
                    base: Box::new(Expr::Arg { index: acc.base_arg, bits: 64 }),
                    off: acc.offset,
                    width: acc.width_bytes,
                    signed,
                };
            }
        }
        let addr = build_mem_addr_expr(pm);
        if pm.index.is_none() && pm.disp >= 0 && pm.disp <= 0x2000 && pm.base_reg != REG_SP {
            Expr::Field {
                base: Box::new(Expr::Reg { reg: pm.base_reg, bits: 64 }),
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

    fn make_store_lval(&self, site_va: u64, pm: ParsedMem, width: u8) -> LVal {
        if pm.index.is_none() {
            if let Some(acc) = self.access_by_va.get(&site_va) {
                return LVal::Field {
                    base: Expr::Arg { index: acc.base_arg, bits: 64 },
                    off: acc.offset,
                    width: acc.width_bytes,
                };
            }
        }
        if pm.index.is_none() && pm.disp >= 0 && pm.disp <= 0x2000 && pm.base_reg != REG_SP {
            LVal::Field {
                base: Expr::Reg { reg: pm.base_reg, bits: 64 },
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

/// Parses `[base, #off]` or `[base, idx, lsl/sxtw/uxtw #shift]` directly from Capstone operands.
fn parse_a64_mem_brackets(operands: &str) -> Option<ParsedMem> {
    let lb = operands.find('[')?;
    let rb = operands[lb + 1..].find(']')?;
    let inside = &operands[lb + 1..lb + 1 + rb];
    let parts = split_operands(inside);
    let (base_reg, _) = parse_a64_reg_bits(parts.first()?)?;

    let mut disp = 0i64;
    let mut index = None;
    let mut scale = 1u64;
    let mut extend = None;

    if let Some(op1) = parts.get(1) {
        if let Some(imm) = parse_imm_u64(op1) {
            disp = imm as i64;
        } else if let Some((idx_r, idx_bits)) = parse_a64_reg_bits(op1) {
            if idx_r != REG_ZERO {
                index = Some((idx_r, idx_bits));
            }
            if let Some(ext_tok) = parts.get(2) {
                let lower = ext_tok.trim().to_ascii_lowercase();
                let mut shift_val = 0u64;
                if let Some(rest) = lower.strip_prefix("lsl") {
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("sxtw") {
                    extend = Some(UnaryOp::Sxt32);
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("uxtw") {
                    extend = Some(UnaryOp::Zxt32);
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("sxtx") {
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                }
                scale = 1u64 << shift_val.min(4);
            }
        }
    }

    Some(ParsedMem {
        base_reg,
        index,
        disp,
        scale,
        extend,
    })
}

fn build_mem_addr_expr(pm: ParsedMem) -> Expr {
    let mut expr = Expr::Reg { reg: pm.base_reg, bits: 64 };
    if let Some((idx_r, idx_bits)) = pm.index {
        let mut idx_expr = Expr::Reg { reg: idx_r, bits: idx_bits };
        if let Some(ext) = pm.extend {
            idx_expr = Expr::Unary(ext, Box::new(idx_expr));
        }
        if pm.scale > 1 {
            idx_expr = Expr::Binary(BinOp::Mul, Box::new(idx_expr), Box::new(Expr::Imm(pm.scale)));
        }
        expr = Expr::Binary(BinOp::Add, Box::new(expr), Box::new(idx_expr));
    }
    if pm.disp > 0 {
        expr = Expr::Binary(BinOp::Add, Box::new(expr), Box::new(Expr::Imm(pm.disp as u64)));
    } else if pm.disp < 0 {
        expr = Expr::Binary(BinOp::Sub, Box::new(expr), Box::new(Expr::Imm((-pm.disp) as u64)));
    }
    expr
}

fn operand_to_expr(tok: &str) -> Option<Expr> {
    if let Some((r, bits)) = parse_a64_reg_bits(tok) {
        return Some(if r == REG_ZERO {
            Expr::Imm(0)
        } else {
            Expr::Reg { reg: r, bits }
        });
    }
    if let Some(imm) = parse_imm_u64(tok) {
        return Some(Expr::Imm(imm));
    }
    None
}

fn apply_optional_shift(expr: Expr, shift_tok: &str, bits: u8) -> Expr {
    let lower = shift_tok.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("lsl").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                return Expr::Binary(BinOp::Shl, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("lsr").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                let op = if bits == 32 { BinOp::UShr32 } else { BinOp::UShr64 };
                return Expr::Binary(op, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("asr").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                let op = if bits == 32 { BinOp::AShr32 } else { BinOp::AShr64 };
                return Expr::Binary(op, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("sxtw").map(str::trim) {
        let mut out = Expr::Unary(UnaryOp::Sxt32, Box::new(expr));
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                out = Expr::Binary(BinOp::Shl, Box::new(out), Box::new(Expr::Imm(n)));
            }
        }
        return out;
    } else if let Some(rest) = lower.strip_prefix("uxtw").map(str::trim) {
        let mut out = Expr::Unary(UnaryOp::Zxt32, Box::new(expr));
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                out = Expr::Binary(BinOp::Shl, Box::new(out), Box::new(Expr::Imm(n)));
            }
        }
        return out;
    }
    expr
}

fn parse_lsl_shift(tok: &str) -> Option<u64> {
    let lower = tok.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("lsl")?.trim();
    parse_imm_u64(rest)
}

fn clear_adrp_mask(pages: &mut [Option<u64>; 33], mut mask: u32) {
    while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        if bit < 32 {
            pages[bit] = None;
        }
        mask &= mask - 1;
    }
}

fn is_frame_noise(insn: &DecodedInsn) -> bool {
    let mn = insn.mnemonic.as_str();
    if let Some((rd, rn, _)) = insn.add_imm_pair {
        if (rd == REG_FP || rd == REG_SP) && rn == REG_SP {
            return true;
        }
    }
    if let Some((rd, rn, _)) = insn.sub_imm_pair {
        if rd == REG_SP && rn == REG_SP {
            return true;
        }
    }
    if matches!(mn, "stp" | "ldp") {
        if let Some(mem) = insn.mem_op {
            if mem.base == REG_SP {
                let lower = insn.operands.to_ascii_lowercase();
                if lower.contains("x29, x30") || lower.contains("fp, lr") {
                    return true;
                }
            }
        }
    }
    false
}

fn parse_arg_slot_label(label: &str) -> Option<usize> {
    match label.trim().to_ascii_lowercase().as_str() {
        "x0" | "w0" | "r0" | "rdi" => Some(0),
        "x1" | "w1" | "r1" | "rsi" => Some(1),
        "x2" | "w2" | "r2" | "rdx" => Some(2),
        "x3" | "w3" | "r3" | "rcx" => Some(3),
        "x4" | "w4" | "r8" => Some(4),
        "x5" | "w5" | "r9" => Some(5),
        _ => None,
    }
}

fn parse_df_arg(idx: u8, s: &str) -> Expr {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return Expr::StrLit(t[1..t.len() - 1].to_string());
    }
    if let Some(imm) = parse_imm_u64(t) {
        return Expr::Imm(imm);
    }
    if let Some(rest) = t.strip_prefix("arg") {
        if let Ok(n) = rest.parse::<u8>() {
            return Expr::Arg { index: n, bits: 64 };
        }
    }
    if t.starts_with('&') || t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        if !t.is_empty() {
            return Expr::Raw(t.to_string());
        }
    }
    if !t.is_empty() && t != "?" {
        return Expr::Raw(t.to_string());
    }
    Expr::Reg { reg: idx, bits: 64 }
}

pub fn split_operands(operands: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, b) in operands.bytes().enumerate() {
        match b {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth = (depth - 1).max(0),
            b',' if depth == 0 => {
                let part = operands[start..i].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = operands[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}
