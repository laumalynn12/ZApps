//! Instruction-to-IR lifter for AArch64 basic blocks (with asm(...) fallback for other arches).

use crate::analysis::cfg::{BasicBlock, BlockTailKind, CfgEdgeKind, FunctionCfg};
use crate::analysis::dataflow::{CallSiteAnalysis, FunctionDataflow, StructAccess};
use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::arch::{DecodedInsn, MemOpSummary};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{read_u32, read_u64, Arch, ElfBinary};
use crate::decomp::ir::{
    format_func_ident, fp_reg_name, fp_var_id, parse_a64_fp_reg, parse_a64_reg_bits, parse_imm_u64,
    stack_var_id, BinOp, BlockTerm, CmpFlags, CondCode, Expr, LVal, LiftedBlock, Stmt, UnaryOp,
    ValType, REG_FP, REG_LR, REG_SP, REG_ZERO,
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

    pub fn lift_block(
        &self,
        blk: &BasicBlock,
        entry_cmp: Option<&CmpFlags>,
    ) -> (LiftedBlock, Option<CmpFlags>) {
        if self.elf.arch == Arch::Arm {
            return self.lift_arm_block(blk, entry_cmp);
        }
        if matches!(self.elf.arch, Arch::X86_64 | Arch::X86) {
            return self.lift_x86_block(blk, entry_cmp);
        }
        if self.elf.arch != Arch::AArch64 {
            return (self.lift_fallback_arch_block(blk), None);
        }

        let mut stmts: Vec<Stmt> = Vec::with_capacity(blk.insns.len());
        let mut adrp_pages: [Option<u64>; 33] = [None; 33];
        let mut last_cmp: Option<CmpFlags> = entry_cmp.cloned();
        // Known-constant GPR values in this block (`mov`/`movn`/`movk`
        // chains), for the `mov w0, #0x40000000; fmov s0, w0`
        // bit-transfer form: the integer bits are an IEEE-754 float
        // literal, not an integer constant. Cleared for any
        // register an instruction writes, so it can never go stale.
        let mut gpr_imm: [Option<u64>; 32] = [None; 32];
        // Current SSA version (lift-minted `Var` id) of each FP/SIMD
        // register within this block; `None` = not (re)defined in this
        // block, so a read falls back to the raw register name (`s0`),
        // exactly like an uninitialised GPR read prints `xN`.
        // Indexed by register number only: `sN`/`dN`/`qN` overlap, so a
        // write to any width versions the whole physical register.
        let mut fp_versions: [Option<u32>; 32] = [None; 32];
        let mut regs_read: u32 = 0;
        let mut regs_written: u32 = 0;
        let mut switch_index_expr: Option<Expr> = None;

        let last_idx = blk.insns.len().saturating_sub(1);
        for (idx, insn) in blk.insns.iter().enumerate() {
            regs_read |= insn.a64_regs_read;
            regs_written |= insn.a64_regs_written;
            let is_tail_insn = idx == last_idx
                && !matches!(
                    blk.tail,
                    BlockTailKind::Fallthrough | BlockTailKind::Truncated
                );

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

            self.lift_a64_insn(
                insn,
                &mut stmts,
                &mut adrp_pages,
                &mut last_cmp,
                &mut fp_versions,
                &mut gpr_imm,
            );
        }

        let term = self.build_term(blk, last_cmp.as_ref(), switch_index_expr);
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

    fn lift_fallback_arch_block(&self, blk: &BasicBlock) -> LiftedBlock {
        let mut stmts = Vec::with_capacity(blk.insns.len());
        let last_idx = blk.insns.len().saturating_sub(1);
        for (idx, insn) in blk.insns.iter().enumerate() {
            let is_tail_insn = idx == last_idx
                && !matches!(
                    blk.tail,
                    BlockTailKind::Fallthrough | BlockTailKind::Truncated
                );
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
                stmts.push(Stmt::Asm {
                    va: insn.va,
                    text: txt,
                    writes: 0,
                });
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

    fn lift_arm_block(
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
        let term = self.build_term(blk, last_cmp.as_ref(), None);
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
    fn lift_arm_vfp_insn(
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
                    | "vmoveq" | "vmovne" | "vmrs"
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
                    if let Some(src) = fp_op(ops[1]) {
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

    fn lift_arm_insn(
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

    fn lift_x86_block(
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
        let term = self.build_term(blk, last_cmp.as_ref(), None);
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

    fn lift_x86_insn(
        &self,
        insn: &DecodedInsn,
        stmts: &mut Vec<Stmt>,
        last_cmp: &mut Option<CmpFlags>,
        regs_read: &mut u32,
        fp_versions: &mut [Option<u32>; 32],
    ) {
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
            if mem.base == 31 {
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
                if mem.base == 31 {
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
                *regs_read |= 1u32 << pm.base_reg;
                if let Some((idx_r, _)) = pm.index {
                    *regs_read |= 1u32 << idx_r;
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
            "imul" if ops.len() >= 2 => {
                if let Some((dst, dbits)) = parse_x86_reg(ops[0]) {
                    let (a_tok, b_tok) = if ops.len() >= 3 {
                        (ops[1], ops[2])
                    } else {
                        (ops[0], ops[1])
                    };
                    if let (Some(a), Some(b)) = (
                        x86_operand_expr(a_tok, regs_read),
                        x86_operand_expr(b_tok, regs_read),
                    ) {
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
                        if let Some(src) = ops.get(1).and_then(|t| x86_operand_expr(t, regs_read)) {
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
            _ => {}
        }
        asm_fallback(stmts);
    }

    fn lift_a64_insn(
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
                let val = match self.elf.arch {
                    Arch::AArch64 | Arch::X86_64 => Some(Expr::Reg { reg: 0, bits: 64 }),
                    Arch::Arm | Arch::X86 => Some(Expr::Reg { reg: 0, bits: 32 }),
                    _ => None,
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

    fn lift_branch_cond(&self, insn: &DecodedInsn, last_cmp: Option<&CmpFlags>) -> Expr {
        let mn = insn.mnemonic.to_ascii_lowercase();
        let ops = split_operands(&insn.operands);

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

    fn resolve_call_info(&self, insn: &DecodedInsn) -> (Option<u64>, String, Vec<Expr>) {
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

    /// Reads a float constant at `target_va` (an ADRP-resolved `.rodata`
    /// address or a literal-pool address) and returns it as a float
    /// literal expression. `None` when the address is unreadable, the
    /// width is not 4/8 bytes, or the bits are non-finite.
    fn fp_load_const(&self, target_va: Option<u64>, width: u8) -> Option<Expr> {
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

    fn make_load_expr(&self, site_va: u64, pm: ParsedMem, width: u8, signed: bool) -> Expr {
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

    fn make_store_lval(&self, site_va: u64, pm: ParsedMem, width: u8) -> LVal {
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
    let mut expr = Expr::Reg {
        reg: pm.base_reg,
        bits: 64,
    };
    if let Some((idx_r, idx_bits)) = pm.index {
        let mut idx_expr = Expr::Reg {
            reg: idx_r,
            bits: idx_bits,
        };
        if let Some(ext) = pm.extend {
            idx_expr = Expr::Unary(ext, Box::new(idx_expr));
        }
        if pm.scale > 1 {
            idx_expr = Expr::Binary(
                BinOp::Mul,
                Box::new(idx_expr),
                Box::new(Expr::Imm(pm.scale)),
            );
        }
        expr = Expr::Binary(BinOp::Add, Box::new(expr), Box::new(idx_expr));
    }
    if pm.disp > 0 {
        expr = Expr::Binary(
            BinOp::Add,
            Box::new(expr),
            Box::new(Expr::Imm(pm.disp as u64)),
        );
    } else if pm.disp < 0 {
        expr = Expr::Binary(
            BinOp::Sub,
            Box::new(expr),
            Box::new(Expr::Imm((-pm.disp) as u64)),
        );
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

/// Whole-register SIMD operand as an FP-versioned read.
fn simd_operand_expr(fp_versions: &[Option<u32>; 32], tok: &str) -> Option<Expr> {
    parse_a64_simd_reg(tok).map(|r| fp_read_expr(fp_versions, r, 128))
}

/// `movi v8.2s, #1` immediate pattern: the 8-bit immediate replicated
/// across every lane of the arrangement, as a hex literal.
fn movi_pattern_hex(dst_tok: &str, imm: u64) -> String {
    let pat = imm & 0xFF;
    let (esize, lanes): (u32, u32) = if dst_tok.contains(".16b") {
        (8, 16)
    } else if dst_tok.contains(".8b") {
        (8, 8)
    } else if dst_tok.contains(".8h") {
        (16, 8)
    } else if dst_tok.contains(".4h") {
        (16, 4)
    } else if dst_tok.contains(".4s") {
        (32, 4)
    } else if dst_tok.contains(".2s") {
        (32, 2)
    } else if dst_tok.contains(".2d") {
        (64, 2)
    } else if dst_tok.contains(".1d") {
        (64, 1)
    } else {
        (32, 4)
    };
    let elem_mask: u64 = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let elem = pat & elem_mask;
    let (mut lo, mut hi) = (0u64, 0u64);
    for i in 0..lanes {
        let bit = i * esize;
        if bit < 64 {
            lo |= elem << bit;
        } else {
            hi |= elem << (bit - 64);
        }
    }
    if hi == 0 {
        format!("0x{lo:x}")
    } else {
        format!("0x{hi:x}{lo:016x}")
    }
}

/// SIMD register number for `v0` / `v0.16b` / `v8.8h` spellings.
fn parse_a64_simd_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().to_ascii_lowercase();
    let rest = t.strip_prefix('v')?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: u8 = digits.parse().ok()?;
    (n <= 31).then_some(n)
}

/// Current value of FP register `reg` in this block: the lift-minted
/// `Var` when (re)defined here, else the raw register name.
fn fp_read_expr(fp_versions: &[Option<u32>; 32], reg: u8, bits: u8) -> Expr {
    match fp_versions[reg as usize] {
        Some(id) => Expr::Var { id, bits },
        None => Expr::Raw(fp_reg_name(reg, bits)),
    }
}

/// Defines FP register `reg` at `va` and returns its `LVal`.
fn fp_write_lval(va: u64, fp_versions: &mut [Option<u32>; 32], reg: u8, ty: ValType) -> LVal {
    let id = fp_var_id(va, reg);
    fp_versions[reg as usize] = Some(id);
    LVal::Var { id, ty }
}

/// An FP operand: an FP register, an FP immediate (`#1.0`, printed as a
/// float literal), or — for bit-transfer `fmov`/`fcvt` forms — a GPR /
/// integer immediate via the existing operand conversion.
fn fp_operand_expr(fp_versions: &[Option<u32>; 32], tok: &str) -> Option<Expr> {
    if let Some((r, b)) = parse_a64_fp_reg(tok) {
        return Some(fp_read_expr(fp_versions, r, b));
    }
    let t = tok.trim();
    if let Some(rest) = t.strip_prefix('#') {
        if let Ok(v) = rest.trim().parse::<f64>() {
            return Some(Expr::FImm(v));
        }
    }
    operand_to_expr(tok)
}

fn is_exclusive_store(mn: &str) -> bool {
    matches!(
        mn,
        "stxr" | "stlxr" | "stxp" | "stlxp" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh"
    )
}

/// True when the instruction writes its own memory base register, so a
/// writeback update must be emitted before the access. Stores
/// never write their value register; exclusive stores write the status
/// register (operand 0); loads write operand 0 (and operand 1 for
/// pairs). FP destinations can never be the GPR base.
fn mem_base_overwritten(mn: &str, ops: &[&str], mem: &MemOpSummary) -> bool {
    if mem.is_fp || (mem.is_write && !is_exclusive_store(mn)) {
        return false;
    }
    let is_pair = matches!(mn, "ldp" | "ldpsw" | "ldxp" | "ldaxp");
    let mut dests = [ops.first(), None];
    if is_pair {
        dests[1] = ops.get(1);
    }
    dests.into_iter().flatten().any(|t| {
        parse_a64_reg_bits(t)
            .map(|(r, _)| r == mem.base)
            .unwrap_or(false)
    })
}

/// After a load/store with writeback, the base register moves by
/// `mem.disp` — for post-index the effective address was `[base]` and
/// `disp` is the writeback amount; for pre-index the effective address
/// already included it, so the new base is the same `base + disp`.
/// SP is deliberately left fixed: this codebase models SP as a constant
/// frame base (`is_frame_noise`, `add`/`sub` with `rd == SP` dropped),
/// so SP-relative spills stay mutually consistent; modelling SP
/// writeback would shift every later `[sp, #off]` in the function.
/// Non-SP bases are modelled exactly. (E.g. `BuyAmmoPistol`'s
/// `stp x22,x21,[sp,#-48]!` / `ldp x22,x21,[sp],#48` keep addressing
/// the same slots under the fixed-SP model.)
fn push_writeback(stmts: &mut Vec<Stmt>, va: u64, mem: &MemOpSummary) {
    if !mem.writeback || mem.base == REG_SP || mem.disp == 0 {
        return;
    }
    let (op, mag) = if mem.disp < 0 {
        (BinOp::Sub, mem.disp.unsigned_abs())
    } else {
        (BinOp::Add, mem.disp as u64)
    };
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg {
            reg: mem.base,
            bits: 64,
        },
        src: Expr::Binary(
            op,
            Box::new(Expr::Reg {
                reg: mem.base,
                bits: 64,
            }),
            Box::new(Expr::Imm(mag)),
        ),
        ty: ValType::U64,
    });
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
                let op = if bits == 32 {
                    BinOp::UShr32
                } else {
                    BinOp::UShr64
                };
                return Expr::Binary(op, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("asr").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                let op = if bits == 32 {
                    BinOp::AShr32
                } else {
                    BinOp::AShr64
                };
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

/// Clears the known-constant entries for every GPR in `mask`
/// (bit `r` = `xR`); the register's value is unknown from here on.
fn clear_imm_mask(imm: &mut [Option<u64>; 32], mut mask: u32) {
    while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        if bit < 32 {
            imm[bit] = None;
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
    // Callee-saved spill stores at entry (`str x21, [sp, #0x38]`,
    // `stp d9, d8, [sp, #0x28]`): frame setup, not program logic.
    // Skipping them keeps pseudo-code free of uninitialized spill
    // values; a later reload still reads the same stack slot.
    if matches!(mn, "stp" | "str") {
        if let Some(mem) = insn.mem_op {
            if mem.is_write && (mem.base == REG_SP || mem.base == REG_FP) {
                let reg_ops: Vec<&str> = split_operands(&insn.operands)
                    .into_iter()
                    .take_while(|t| !t.contains('['))
                    .collect();
                if !reg_ops.is_empty() {
                    let all_callee = if parse_a64_fp_reg(reg_ops[0]).is_some() {
                        reg_ops
                            .iter()
                            .all(|t| matches!(parse_a64_fp_reg(t), Some((r, _)) if (8..=15).contains(&r)))
                    } else {
                        reg_ops
                            .iter()
                            .all(|t| matches!(parse_a64_reg_bits(t), Some((r, _)) if (19..=28).contains(&r)))
                    };
                    if all_callee {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// FP-slot label (`s0`/`d0`/`v0`) to (register, bits); GP labels are
/// handled by `parse_arg_slot_label`.
fn parse_fp_slot_label(label: &str) -> Option<(u8, u8)> {
    let t = label.trim().to_ascii_lowercase();
    let (prefix, bits) = match t.chars().next()? {
        's' => ('s', 32u8),
        'd' => ('d', 64u8),
        'v' => ('v', 128u8),
        _ => return None,
    };
    let rest = t.strip_prefix(prefix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = rest.parse().ok()?;
    (n <= 31).then_some((n, bits))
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
    // Dataflow pseudo-address descriptors (`(arg0+0x4BC)`, `[arg0]`,
    // `vt(arg0+0x4C0)[0x0]`, `[sp-128]`, `page(0x..)`, `got[0x..]`) are
    // not expressions; emit the register placeholder so versioning
    // substitutes the value actually computed into the register.
    if t.starts_with("(arg")
        || t.starts_with("[arg")
        || t.starts_with("vt(arg")
        || t.starts_with("[sp")
        || t.starts_with("page(")
        || t.starts_with("got[")
    {
        return Expr::Reg { reg: idx, bits: 64 };
    }
    if !t.is_empty()
        && (t.starts_with('&')
            || t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'))
    {
        return Expr::Raw(t.to_string());
    }
    if !t.is_empty() && t != "?" {
        return Expr::Raw(t.to_string());
    }
    Expr::Reg { reg: idx, bits: 64 }
}

/// Decoder-numbered ARM register (r0..r12, sp=13, lr=14, pc=15) mapped
/// to the IR numbering shared with AArch64 (fp=29, lr=30, sp=31).
fn arm_ir_reg(dec: u8) -> u8 {
    match dec {
        11 => REG_FP,
        13 => REG_SP,
        14 => REG_LR,
        n => n,
    }
}

/// `arm_regs_written` (decoder numbering) translated to IR bits.
fn arm_written_mask(insn: &DecodedInsn) -> u32 {
    let mut out = 0u32;
    for i in 0..16u8 {
        if insn.arm_regs_written & (1u16 << i) != 0 {
            out |= 1u32 << arm_ir_reg(i);
        }
    }
    out
}

/// Parse an x86 register name to (IR register, bits). Decoder
/// numbering is identity except rsp, which maps to REG_SP.
fn parse_x86_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    Some(match t.as_str() {
        "rax" => (0, 64),
        "eax" => (0, 32),
        "ax" => (0, 16),
        "al" | "ah" => (0, 8),
        "rcx" => (1, 64),
        "ecx" => (1, 32),
        "cx" => (1, 16),
        "cl" | "ch" => (1, 8),
        "rdx" => (2, 64),
        "edx" => (2, 32),
        "dx" => (2, 16),
        "dl" | "dh" => (2, 8),
        "rbx" => (3, 64),
        "ebx" => (3, 32),
        "bx" => (3, 16),
        "bl" | "bh" => (3, 8),
        "rsp" => (REG_SP, 64),
        "esp" => (REG_SP, 32),
        "sp" => (REG_SP, 16),
        "spl" => (REG_SP, 8),
        "rbp" => (5, 64),
        "ebp" => (5, 32),
        "bp" => (5, 16),
        "bpl" => (5, 8),
        "rsi" => (6, 64),
        "esi" => (6, 32),
        "si" => (6, 16),
        "sil" => (6, 8),
        "rdi" => (7, 64),
        "edi" => (7, 32),
        "di" => (7, 16),
        "dil" => (7, 8),
        _ => {
            let rest = t.strip_prefix('r')?;
            let (num, bits) = if let Some(n) = rest.strip_suffix('d') {
                (n, 32)
            } else if let Some(n) = rest.strip_suffix('w') {
                (n, 16)
            } else if let Some(n) = rest.strip_suffix('b') {
                (n, 8)
            } else {
                (rest, 64)
            };
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u8 = num.parse().ok()?;
            if !(8..=15).contains(&n) {
                return None;
            }
            (n, bits)
        }
    })
}

/// Parse an x86 FP/SIMD register name (`xmm0`, `ymm3`, `mm1`) to
/// (register, bits).
fn parse_x86_fp_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let (num, bits) = if let Some(n) = t.strip_prefix("xmm") {
        (n, 128)
    } else if let Some(n) = t.strip_prefix("ymm") {
        // YMM treated as an F128 var (upper half not modelled).
        (n, 128)
    } else if let Some(n) = t.strip_prefix("mm") {
        (n, 64)
    } else {
        return None;
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = num.parse().ok()?;
    (n <= 31).then_some((n, bits))
}

/// x86 FP operand: FP register read, or the precomputed memory load.
fn x86_fp_operand_expr(
    fp_versions: &[Option<u32>; 32],
    tok: &str,
    mem_load: &Option<Expr>,
) -> Option<Expr> {
    if let Some((r, bits)) = parse_x86_fp_reg(tok) {
        return Some(fp_read_expr(fp_versions, r, bits));
    }
    if tok.contains('[') {
        return mem_load.clone();
    }
    None
}

/// x86 operand (register or immediate) to IR expr.
fn x86_operand_expr(tok: &str, regs_read: &mut u32) -> Option<Expr> {
    if let Some((r, bits)) = parse_x86_reg(tok) {
        *regs_read |= 1u32 << r;
        return Some(Expr::Reg { reg: r, bits });
    }
    let t = tok.trim().trim_start_matches('#');
    if let Some(neg) = t.strip_prefix('-') {
        if let Some(v) = parse_imm_u64(neg) {
            return Some(Expr::SImm(-(v as i64)));
        }
    }
    parse_imm_u64(t).map(Expr::Imm)
}

/// Translate a decoder x86 register mask (rsp = bit 4) to IR bits
/// (rsp = REG_SP = bit 31).
fn x86_ir_mask(m: u32) -> u32 {
    let mut out = m & !(1u32 << 4);
    if m & (1u32 << 4) != 0 {
        out |= 1u32 << REG_SP;
    }
    out
}

fn push_assign_bits(stmts: &mut Vec<Stmt>, va: u64, reg: u8, bits: u8, src: Expr, ty: ValType) {
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg { reg, bits },
        src,
        ty,
    });
}

/// x86 condition suffix (`e`, `ne`, `l`, `ae`, ...) to CondCode.
fn x86_cond_code(suffix: &str) -> Option<CondCode> {
    Some(match suffix {
        "e" => CondCode::Eq,
        "ne" => CondCode::Ne,
        "l" => CondCode::Lt,
        "ge" => CondCode::Ge,
        "le" => CondCode::Le,
        "g" => CondCode::Gt,
        "a" => CondCode::Hi,
        "ae" => CondCode::Hs,
        "b" => CondCode::Lo,
        "be" => CondCode::Ls,
        "o" => CondCode::Vs,
        "no" => CondCode::Vc,
        "s" => CondCode::Mi,
        "ns" => CondCode::Pl,
        _ => return None,
    })
}

/// ARM VFP register (`s0`..`s31`, `d0`..`d31`) to (register, bits).
/// `dN` shares the versioning slot of `sN` (its low half in hardware).
fn parse_arm_fp_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let (num, bits) = if let Some(n) = t.strip_prefix('s') {
        (n, 32)
    } else if let Some(n) = t.strip_prefix('d') {
        (n, 64)
    } else {
        return None;
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = num.parse().ok()?;
    (n <= 31).then_some((n, bits))
}

/// Parse an ARM register name to its IR number (`pc` stays 15).
fn parse_arm_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    match t.as_str() {
        "sl" => Some(10),
        "fp" => Some(REG_FP),
        "ip" => Some(12),
        "sp" => Some(REG_SP),
        "lr" => Some(REG_LR),
        "pc" => Some(15),
        _ => {
            let rest = t.strip_prefix('r')?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u8 = rest.parse().ok()?;
            if n <= 15 {
                Some(arm_ir_reg(n))
            } else {
                None
            }
        }
    }
}

/// ARM operand to IR expr. `pc` reads fold to `va + 4` (Thumb bias;
/// Android ARM32 is Thumb-2 in practice, A32 mode is off by 4).
fn arm_operand_expr(tok: &str, insn: &DecodedInsn, regs_read: &mut u32) -> Option<Expr> {
    if let Some(r) = parse_arm_reg(tok) {
        if r == 15 {
            return Some(Expr::Imm(insn.va.wrapping_add(4)));
        }
        *regs_read |= 1u32 << r;
        return Some(Expr::Reg { reg: r, bits: 32 });
    }
    parse_imm_u64(tok).map(Expr::Imm)
}

/// Apply an ARM operand-2 shift (`lsl #2`, `lsl r3`, `ror #8`, ...).
/// `rrx` and rotate-by-register have no IR form: `None` (asm fallback).
fn arm_shifted_expr(
    expr: Expr,
    shift_toks: &[&str],
    insn: &DecodedInsn,
    regs_read: &mut u32,
) -> Option<Expr> {
    let mut out = expr;
    for tok in shift_toks {
        let lower = tok.trim().to_ascii_lowercase();
        if lower.starts_with('#') {
            // Bare rotation operand of a Thumb modified immediate
            // (`add ip, pc, #0, #12`). Only 0 is rotation-invariant
            // under every interpretation; anything else stays asm.
            if matches!(out, Expr::Imm(0)) && parse_imm_u64(&lower).is_some() {
                continue;
            }
            return None;
        }
        let (kind, rest) = match lower.split_once(char::is_whitespace) {
            Some((k, r)) => (k, r.trim()),
            None => (lower.as_str(), ""),
        };
        if kind == "rrx" {
            return None;
        }
        let amt = if let Some(r) = parse_arm_reg(rest) {
            if r == 15 {
                return None;
            }
            *regs_read |= 1u32 << r;
            Expr::Reg { reg: r, bits: 32 }
        } else if let Some(n) = parse_imm_u64(rest) {
            Expr::Imm(n)
        } else {
            return None;
        };
        let op = match kind {
            "lsl" => BinOp::Shl,
            "lsr" => BinOp::UShr32,
            "asr" => BinOp::AShr32,
            _ => return None, // ror: no IR op
        };
        out = Expr::Binary(op, Box::new(out), Box::new(amt));
        let _ = insn;
    }
    Some(out)
}

/// `lsl #n` scale inside a bracket token (`[r0, r1, lsl #2]` -> 4).
fn arm_bracket_scale(bracket: &str) -> u64 {
    let lower = bracket.to_ascii_lowercase();
    if let Some(pos) = lower.find("lsl") {
        let rest = &lower[pos + 3..];
        if let Some(n) = parse_imm_u64(rest.trim()) {
            if n < 31 {
                return 1u64 << n;
            }
        }
    }
    1
}

/// Register list of `push {...}` / `pop {...}` (the commas inside the
/// braces were split into separate operand tokens by `split_operands`).
fn parse_arm_reglist(ops: &[&str]) -> Option<Vec<u8>> {
    let joined = ops.join(",");
    let inner = joined.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut out = Vec::new();
    for tok in inner.split(',') {
        // `r4-r6` ranges do not appear in Capstone's push/pop text.
        out.push(parse_arm_reg(tok.trim())?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn push_assign32(stmts: &mut Vec<Stmt>, va: u64, reg: u8, src: Expr, ty: ValType) {
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg { reg, bits: 32 },
        src,
        ty,
    });
}

const ARM_MNEMONIC_BASES: &[&str] = &[
    "ldrsb", "ldrsh", "movw", "movt", "ldrb", "strb", "ldrh", "strh", "ldrd", "strd", "ldrex",
    "strex", "sxtb", "sxth", "uxtb", "uxth", "rev16", "revsh", "rbit", "smull", "umull", "smlal",
    "umlal", "umaal", "mla", "mls", "udiv", "sdiv", "clz", "mrs", "msr", "cmp", "cmn", "tst",
    "teq", "mov", "mvn", "add", "adc", "sub", "sbc", "rsb", "and", "orr", "eor", "bic", "mul",
    "lsl", "lsr", "asr", "ror", "ldr", "str", "push", "pop", "svc", "nop", "bkpt", "rev",
];

/// Split an ARM mnemonic into (base, sets_flags): strips `.w`/`.n`,
/// a condition suffix, and a trailing flag-setting `s`, in any order
/// Capstone emits (`add`, `adds`, `addeq`, `addseq`, ...).
fn split_arm_mnemonic(full: &str) -> (String, bool) {
    let m = full
        .strip_suffix(".w")
        .or_else(|| full.strip_suffix(".n"))
        .unwrap_or(full);
    const CONDS: &[&str] = &[
        "eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    for base in ARM_MNEMONIC_BASES {
        if m == *base {
            return (base.to_string(), false);
        }
        if m.strip_suffix('s') == Some(*base) {
            return (base.to_string(), true);
        }
        for c in CONDS {
            if m == format!("{base}{c}") {
                return (base.to_string(), false);
            }
            if m == format!("{base}{c}s") {
                return (base.to_string(), true);
            }
        }
    }
    (m.to_string(), false)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::cfg::build_function_cfg;
    use crate::analysis::dataflow::analyze_function_dataflow;
    use crate::analysis::functions::{FunctionEntry, FunctionSource};
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    /// Minimal synthetic AArch64 ELF for one function at 0x1000, mirroring
    /// the `make_a64_elf` helper in `analysis::cfg` tests.
    fn make_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    /// Decodes + CFG-builds + lifts `words` (little-endian A64 words at
    /// 0x1000) through the real pipeline, without `prop` (so lifted
    /// `Reg`/`Var` shapes can be asserted directly).
    fn lift_words(words: &[u32]) -> Vec<LiftedBlock> {
        let (bytes, elf, funcs) = make_a64_elf(words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        let ctx = LiftCtx::new(&bytes, &elf, &funcs, &cfg, &df, |_| None, |_| None);
        cfg.blocks.iter().map(|b| ctx.lift_block(b, None).0).collect()
    }

    fn all_stmts(blocks: &[LiftedBlock]) -> Vec<&Stmt> {
        blocks.iter().flat_map(|b| b.stmts.iter()).collect()
    }

    #[test]
    fn stlxr_stores_value_not_status() {
        // Real words from libUE4.so (`FAppEventManager::GetInstance`,
        // 0x2e7dec8): `ldaxr w10, [x9]` / `stlxr w11, w10, [x9]` / `ret`.
        let blocks = lift_words(&[0x885f_fd2a, 0x880b_fd2a, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        // The exclusive store must write w10 (operand 1) into memory…
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 10, .. },
                    ..
                }
            )),
            "stlxr must store w10: {stmts:?}"
        );
        // …and assign the (statically unknown) status to w11…
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 11, .. },
                    src: Expr::Raw(v),
                    ..
                } if v == "stxr_status"
            )),
            "stlxr must assign the status to w11: {stmts:?}"
        );
        // …and never store the status register as the value (the old bug).
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 11, .. },
                    ..
                }
            )),
            "status register must never be the stored value: {stmts:?}"
        );
        // The acquire load itself still lifts as a plain load into w10.
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 10, .. },
                    ..
                }
            )),
            "ldaxr must load into w10: {stmts:?}"
        );
    }

    #[test]
    fn stlxp_stores_both_values_not_status() {
        // Assembled `stlxp w11, w10, w12, [x9]` / `ret`.
        let blocks = lift_words(&[0x882b_b12a, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 10, .. },
                    ..
                }
            )),
            "stlxp must store w10: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 12, .. },
                    ..
                }
            )),
            "stlxp must store w12: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 11, .. },
                    ..
                }
            )),
            "status register must never be a stored value: {stmts:?}"
        );
    }

    #[test]
    fn fp_str_ldr_roundtrip_never_uses_sp_as_value() {
        // `str s0, [sp, #16]` (0x334d764) / `ldr s0, [sp, #16]` / `ret`.
        let blocks = lift_words(&[0xbd00_13e0, 0xbd40_13e0, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "str + ldr, nothing dropped: {stmts:?}");
        // The store value is the FP register itself, never `sp`
        // (the old bug stored `Expr::Reg{31}`).
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Raw(v),
                    ..
                } if v == "s0"
            )),
            "str s0 must store the FP register: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: REG_SP, .. },
                    ..
                }
            )),
            "sp must never appear as a stored/loaded FP value: {stmts:?}"
        );
        // The load is lifted (not silently dropped) as a typed FP var.
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    ..
                }
            )),
            "ldr s0 must define a float var: {stmts:?}"
        );
    }

    #[test]
    fn fp_arithmetic_lifts_typed() {
        // Real words from 0x2e5b9b0 / 0x2e5b8f0 / 0x2e5b804 / 0x2e5b8f4:
        // `fmov s1, #2.0` / `fadd s1, s1, s0` / `fmov s9, s0` /
        // `fcmpe s9, s1` / `ret`.
        let blocks = lift_words(&[
            0x1e20_1001,
            0x1e20_2821,
            0x1e20_4009,
            0x1e21_2130,
            0xd65f_03c0,
        ]);
        let stmts = all_stmts(&blocks);
        // `fmov s1, #2.0` -> float var = 2.0 (an `FImm`, not a raw
        // string, so `prop` can fold it).
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    src: Expr::FImm(v),
                    ..
                } if *v == 2.0
            )),
            "fmov immediate must become a float literal: {stmts:?}"
        );
        // `fadd s1, s1, s0` -> float var = <s1> + s0
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    src: Expr::Binary(BinOp::Add, _, _),
                    ..
                }
            )),
            "fadd must become a typed float add: {stmts:?}"
        );
        // `fcmpe` sets flags only, so exactly three assignments.
        assert_eq!(stmts.len(), 3, "fmov + fadd + fmov: {stmts:?}");
        assert!(
            !stmts.iter().any(|s| matches!(s, Stmt::Asm { .. })),
            "no FP insn may fall back to asm here: {stmts:?}"
        );
    }

    #[test]
    fn fp_pair_ldp_stp_lift() {
        // `ldp q0, q1, [x0, #16]` / `stp d0, d1, [x0, #16]` / `ret`.
        // (Callee-saved spills to sp are frame noise and skipped.)
        let blocks = lift_words(&[0xad40_8400, 0x6d01_0400, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        // Two 128-bit loads and two 64-bit stores, all FP-typed.
        assert_eq!(
            stmts
                .iter()
                .filter(|s| matches!(
                    s,
                    Stmt::Assign {
                        dst: LVal::Var {
                            ty: ValType::F128,
                            ..
                        },
                        ..
                    }
                ))
                .count(),
            2,
            "ldp q0, q1 must define two F128 vars: {stmts:?}"
        );
        assert_eq!(
            stmts
                .iter()
                .filter(|s| matches!(
                    s,
                    Stmt::Assign {
                        ty: ValType::F64,
                        ..
                    }
                ))
                .count(),
            2,
            "stp d0, d1 must store two doubles: {stmts:?}"
        );
    }

    #[test]
    fn cinc_lifts_as_ternary() {
        // `cmp w8, #0` / `cinc w8, w8, lt` / `ret`
        // (`BuyAmmoPistol`, 0x32bb0c4).
        let blocks = lift_words(&[0x7100_011f, 0x1a88_a508, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 8, .. },
                    src: Expr::Ternary { .. },
                    ..
                }
            )),
            "cinc must become a conditional select: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Ternary { f, .. },
                    ..
                } if matches!(
                    f.as_ref(),
                    Expr::Binary(BinOp::Add, _, _)
                )
            )),
            "cinc false arm must be rn + 1: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(s, Stmt::Asm { .. })),
            "cinc must not fall back to asm: {stmts:?}"
        );
    }

    #[test]
    fn ccmp_gates_flags_for_following_branch() {
        // `cmp w0, #3` / `ccmp w1, #0, #4, ne` / `b.eq 0x1010` /
        // `mov w0, #1` / `ret`. The branch condition must be a gated
        // ternary (gate ? new comparison : nzcv flags), never the stale
        // pre-`ccmp` comparison.
        let words = [
            0x7100_0c1f,
            0x7a40_1824,
            0x5400_0040,
            0x5280_0020,
            0xd65f_03c0,
        ];
        let blocks = lift_words(&words);
        let cond = match &blocks[0].term {
            BlockTerm::CondBranch { cond, .. } => cond,
            other => panic!("expected CondBranch term, got {other:?}"),
        };
        let dbg = format!("{cond:?}");
        assert!(
            dbg.contains("Ternary"),
            "ccmp must gate the flags for the branch: {dbg}"
        );
        // `nzcv #4` means Z=1, so `eq` is true when the gate fails.
        assert!(
            dbg.contains("Imm(1)"),
            "nzcv #4 must make eq true on gate-false: {dbg}"
        );
    }

    #[test]
    fn post_index_ldr_advances_base() {
        // `ldr w1, [x22], #4` / `ret` (0x2e5b878).
        let blocks = lift_words(&[0xb840_46c1, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "load + base advance: {stmts:?}");
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 1, .. },
                    ..
                }
            )),
            "post-index load must define w1: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 22, bits: 64 },
                    src: Expr::Binary(BinOp::Add, a, b),
                    ..
                } if matches!(a.as_ref(), Expr::Reg { reg: 22, .. })
                    && matches!(b.as_ref(), Expr::Imm(4))
            )),
            "post-index load must advance x22 by 4: {stmts:?}"
        );
    }

    #[test]
    fn pre_index_str_updates_base_before_sp_exception() {
        // `str x21, [x9, #-48]!` (assembled) / `ret`: non-SP pre-index
        // writeback must emit `x9 = x9 - 48` after the store.
        let blocks = lift_words(&[0xf81d_0d35, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "store + base update: {stmts:?}");
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 9, bits: 64 },
                    src: Expr::Binary(BinOp::Sub, a, b),
                    ..
                } if matches!(a.as_ref(), Expr::Reg { reg: 9, .. })
                    && matches!(b.as_ref(), Expr::Imm(48))
            )),
            "pre-index store must move x9 by -48: {stmts:?}"
        );
    }

    #[test]
    fn add_ammo_decompiles_without_asm_for_smull_movk() {
        // Full-pipeline check on the real `AWeapon::AddAmmo` (0x331aa94):
        // the `mov`/`movk`/`smull` magic-constant sequence must be lifted,
        // never `asm(...)`. The `% 5` recovery itself is the prop
        // worker's job; lifting must not lose the sequence.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        let out = s
            .decompile_function(0x331aa94, 0)
            .expect("decompile AddAmmo");
        assert!(out.contains("AddAmmo"), "output names the function: {out}");
        assert!(
            !out.contains("asm(\"smull"),
            "smull must be lifted, not asm: {out}"
        );
        assert!(
            !out.contains("asm(\"movk"),
            "movk must be lifted, not asm: {out}"
        );
        assert!(
            !out.contains("asm(\"mov"),
            "mov must be lifted, not asm: {out}"
        );
    }

    /// Decompiles `va` via the public API, retrying when the 1500 ms
    /// decompile budget is exceeded. The dataflow phase alone takes
    /// ~1 s on this fixture under load, so a single attempt is flaky
    /// when other workers are building in parallel; the timeout
    /// output is not cached, so a retry re-runs the pipeline. If
    /// every attempt times out, the last (timeout) output is
    /// returned and the caller's assertions fail honestly.
    fn decompile_retry(s: &crate::analysis::session::AnalysisSession, va: u64) -> String {
        let mut last = String::new();
        for _ in 0..3 {
            last = s
                .decompile_function(va, 0)
                .unwrap_or_else(|e| panic!("decompile 0x{va:X}: {e}"));
            if !last.contains("skipped: decompile timeout") {
                return last;
            }
        }
        last
    }

    #[test]
    fn add_money_decompiles_as_void_with_stack_slot() {
        // `AMan::AddMoney` writes x0 at 0x334d734 (the argument to
        // `ProcessEvent`) but returns nothing, so it must decompile
        // as `void` with no `return x0;` — and its `[sp, #8]` spill
        // must name the stable `stack_0x8` local.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        let out = decompile_retry(&s, 0x334d700);
        assert!(
            out.contains("void AMan_AddMoney("),
            "AddMoney must be void: {out}"
        );
        assert!(
            !out.contains("return x0") && !out.contains("return v"),
            "AddMoney must not return a value: {out}"
        );
        assert!(
            out.contains("stack_0x8"),
            "AddMoney spill must name stack_0x8: {out}"
        );
    }

    #[test]
    fn tick_and_release_resources_print_switch_default() {
        // On the real functions: `FAppEventManager::Tick`
        // (0x2f7b5f8, default 0x2f7b91c) and
        // `FVulkanRHI::FDeferredDeletionQueue::ReleaseResources`
        // (0x337c7c4, default 0x337c888) must both print a `switch`
        // with a `default:` arm.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        for (va, name) in [(0x2f7b5f8u64, "Tick"), (0x337c7c4u64, "ReleaseResources")] {
            let out = decompile_retry(&s, va);
            assert!(
                out.contains("switch ("),
                "{name} must contain a switch: {out}"
            );
            assert!(
                out.contains("default:"),
                "{name} must print default:: {out}"
            );
        }
    }
}
