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
        if matches!(self.elf.arch, Arch::Mips32 | Arch::Mips64) {
            return self.lift_mips_block(blk, entry_cmp);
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

        let term = self.build_term(
            blk,
            last_cmp.as_ref(),
            switch_index_expr,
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
        let term = self.build_term(blk, None, None, None);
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
}

mod a64;
mod arm;
mod common;
mod mips;
mod operands;
mod x86;

#[cfg(test)]
mod tests;

pub use operands::split_operands;

use operands::*;
