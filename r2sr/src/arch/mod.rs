//! Multi-architecture instruction decoder powered by Capstone.

use crate::binary::elf::Arch;
use capstone::arch::arm::{ArmCC, ArmInsn, ArmOperandType, ArmReg};
use capstone::arch::arm64::{
    Arm64CC, Arm64Extender, Arm64Insn, Arm64OperandType, Arm64Reg, Arm64Shift,
};
use capstone::arch::bpf::{BpfInsn, BpfInsnGroup, BpfOperand};
use capstone::arch::m68k::{M68kInsn, M68kOperand};
use capstone::arch::mips::{MipsInsn, MipsOperand};
use capstone::arch::ppc::{PpcBc, PpcInsn, PpcOperand};
use capstone::arch::riscv::{RiscVInsn, RiscVOperand, RiscVReg};
use capstone::arch::sh::{ShInsn, ShOperand};
use capstone::arch::sparc::{SparcCC, SparcInsn, SparcOperand};
use capstone::arch::sysz::{SysZInsn, SysZOperand};
use capstone::arch::x86::{X86Insn, X86OperandType, X86Reg};
use capstone::prelude::*;
use capstone::{Arch as CsArch, Endian, ExtraMode, InsnGroupType, Mode as CsMode, NO_EXTRA_MODE};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write;
use std::rc::Rc;

/// Summary of one AArch64/ARM load/store memory operand, decoded from
/// Capstone detail (never from string parsing).
///
/// Field semantics (the decompiler lift worker depends on this exact
/// interface — do not rename fields or silently change their meaning):
/// - `reg`: index (0-31) of the first accessed register (load destination /
///   store source) in the GPR file; 31 when the accessed register is not a
///   GPR (e.g. an FP/SIMD register).
/// - `reg2`: second register of `ldp` / `stp` / `ldpsw`, as an index into
///   the same register file as `reg` / `fp_reg` (GPR index when `!is_fp`,
///   FP index when `is_fp`); `None` for single-register loads/stores.
/// - `base`: index (0-31) of the base register (31 = SP).
/// - `index`: index register of a register-offset address, `None` for
///   immediate-offset addresses.
/// - `disp`: immediate displacement. For unsigned-offset and pre-index
///   addresses this is the displacement inside the brackets (part of the
///   effective address). For post-index (`writeback && !pre_index`)
///   Capstone reports the Mem displacement as 0, so `disp` is filled from
///   the trailing immediate operand instead and holds the writeback amount
///   (the effective address is then just `[base]`).
/// - `is_write`: true for stores (`st*`), false for loads.
/// - `width_bytes`: access width in bytes, taken from the accessed register
///   class (B=1, H=2, S/W=4, D/X=8, Q=16), with `ldrsw`/`ldursw` forced to
///   4 and the `b`/`h` mnemonic suffix as fallback (so `ldrb w0` is 1 even
///   though the destination register is 32-bit wide).
/// - `writeback`: Capstone `writeback()` — the base register is updated by
///   the instruction (pre-index `]!` or post-index `], #imm`).
/// - `pre_index`: only meaningful when `writeback` is true: true for
///   pre-index (`[base, #imm]!`, effective address is `base + disp`),
///   false for post-index (`[base], #imm`, effective address is `[base]`).
///   Capstone 5.0 exposes only a single `writeback` bit, so pre vs post is
///   distinguished via `'!'` in the operand string.
/// - `extend`: register-offset extend kind, from the operand's `ext`
///   (Capstone `arm64_extender`): 0=none (includes plain `lsl`, which has
///   no extend), 1=sxtw, 2=uxtw, 3=sxtx, 4=uxtx, 5=sxtb, 6=sxth, 7=uxtb,
///   8=uxth.
/// - `shift`: scale shift amount from the operand's `shift` (the `#n` in
///   `[base, index, sxtw #n]` or `[base, index, lsl #n]`); 0 when no shift
///   is present. The effective index contribution is
///   `extend(index) << shift`.
/// - `fp_reg`: index (0-31) of the accessed register when it is an FP/SIMD
///   register (B/H/S/D/Q view of v0-v31); `None` for GPR accesses.
/// - `is_fp`: true when the accessed register is FP/SIMD
///   (`fp_reg.is_some()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemOpSummary {
    pub reg: u8,
    pub reg2: Option<u8>,
    pub base: u8,
    pub index: Option<u8>,
    pub disp: i64,
    pub is_write: bool,
    pub width_bytes: u8,
    pub writeback: bool,
    pub pre_index: bool,
    pub extend: u8,
    pub shift: u32,
    pub fp_reg: Option<u8>,
    pub is_fp: bool,
}

#[derive(Debug, Clone)]
pub struct DecodedInsn {
    pub va: u64,
    pub len: u8,
    pub raw: [u8; 16],
    pub mnemonic: String,
    pub operands: String,
    pub branch_target: Option<u64>,
    pub is_call: bool,
    pub is_jump: bool,
    pub is_cond_branch: bool,
    pub is_ret: bool,
    pub is_indirect_branch: bool,
    pub indirect_reg: Option<u8>,
    pub is_table_branch: bool,
    pub toggles_thumb: bool,
    pub a64_regs_written: u32,
    pub a64_regs_read: u32,
    pub adrp_reg: Option<(u8, u64)>,
    pub add_imm_pair: Option<(u8, u8, i64)>,
    pub sub_imm_pair: Option<(u8, u8, i64)>,
    pub mem_base_imm: Option<(u8, i64)>,
    pub mem_op: Option<MemOpSummary>,
    pub mov_pair: Option<(u8, u8)>,
    pub mov_imm: Option<(u8, u64)>,
    pub cmp_imm: Option<(u8, u64)>,
    /// `cmp rn, rm` / `cmn rn, rm` (register-register compare): (rn, rm).
    /// Used by the switch resolver as a bound source when the compared
    /// register holds a known constant.
    pub cmp_reg: Option<(u8, u8)>,
    /// `add rd, rn, rm, <extend> #shift` (register-offset add, no load):
    /// (rd, rn, rm, extend code as in `MemOpSummary::extend`, shift).
    /// Used by the switch resolver for no-load branch tables.
    pub add_reg_extend: Option<(u8, u8, u8, u8, u32)>,
    /// `fmov sN/dN, #imm`: (fp reg index, width bytes 4/8, value).
    pub fp_mov_imm: Option<(u8, u8, f64)>,
    /// `fmov sN/dN, sM/dM`: (dst fp reg, src fp reg).
    pub fp_mov_pair: Option<(u8, u8)>,
    /// `fmov sN/dN, wM/xM` (GPR bit-pattern to FP): (dst fp reg, src gpr,
    /// width bytes 4/8).
    pub fp_mov_gpr: Option<(u8, u8, u8)>,
    pub literal_va: Option<u64>,
    pub arm_regs_written: u16,
    pub arm_ldr_pc: Option<(u8, u64)>,
    pub arm_add_pc: Option<(u8, u8)>,
    pub arm_movw: Option<(u8, u16)>,
    pub arm_movt: Option<(u8, u16)>,
    /// Per-instruction condition code (ARM cond numbering: 0=EQ, 1=NE,
    /// 2=HS/CS, 3=LO/CC, 4=MI, 5=PL, 6=VS, 7=VC, 8=HI, 9=LS, 10=GE,
    /// 11=LT, 12=GT, 13=LE); `None` = unconditional (AL). Filled from
    /// Capstone `d.cc()` for AArch64/ARM32 encodings that carry their own
    /// condition. For Thumb IT blocks the condition comes from the
    /// `scan_instructions` state machine (`apply_thumb_it_state`), which
    /// is authoritative: Capstone's `d.cc()` does NOT reflect the IT
    /// block in this build (verified: a streamed `moveq` reports AL),
    /// and a lone `decode_instruction_ex` of an IT-block instruction
    /// reports `None` because each call starts with a fresh IT state.
    pub cond: Option<u8>,
    /// True when no instruction could be decoded here: `insn_detail()`
    /// failed, no Capstone engine exists for the arch (`Arch::Unknown`),
    /// or the bytes contain no valid instruction (garbage). Consumers
    /// must not treat such an entry as a real instruction; the
    /// `.inst`/`.hword` fallback mnemonic is still filled so the bytes
    /// stay visible. Deliberate data items (`data_item`) are NOT marked.
    pub decode_failed: bool,
    /// x86/x86-64 register masks, bit = `x86_gpr_index` (rax=0.. r15=15):
    /// written/read GPRs, including Mem-operand base/index reads and, for
    /// calls, the System V caller-saved clobber (x86-64: rax, rcx, rdx,
    /// rsi, rdi, r8-r11; x86-32: eax, ecx, edx).
    pub x86_regs_written: u32,
    pub x86_regs_read: u32,
    /// Per-byte keep mask (1 = byte is significant) for signature
    /// matching: address-immediate fields are cleared.
    pub addr_mask: [u8; 16],
}

impl DecodedInsn {
    pub fn raw_hex(&self) -> String {
        let mut s = String::with_capacity(self.len as usize * 3);
        for (i, byte) in self.raw.iter().take(self.len as usize).enumerate() {
            if i > 0 {
                s.push(' ');
            }
            let _ = write!(&mut s, "{:02X}", byte);
        }
        s
    }

    /// Mnemonic with the condition suffix appended (`bx` + EQ -> `bxeq`),
    /// matching LLVM disassembly spelling. Display only: `mnemonic` stays
    /// suffix-free for raw matching. AArch64 dotted forms (`b.eq`) already
    /// carry the condition and are left unchanged.
    pub fn display_mnemonic(&self) -> String {
        const SUFFIX: [&str; 14] = [
            "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
            "gt", "le",
        ];
        match self.cond {
            Some(cc) if (cc as usize) < SUFFIX.len()
                && !self.mnemonic.contains('.')
                && !self.mnemonic.starts_with('.')
                // Capstone already suffixes most ARM32 mnemonics (`bmi`);
                // appending again would double the condition (`bmimi`).
                && !self.mnemonic.ends_with(SUFFIX[cc as usize])
                // AArch64 conditional data instructions (csel & friends)
                // already spell the condition as the last operand.
                && !self
                    .operands
                    .rsplit(',')
                    .next()
                    .map(str::trim)
                    .is_some_and(|last| last == SUFFIX[cc as usize]) =>
                format!("{}{}", self.mnemonic, SUFFIX[cc as usize]),
            _ => self.mnemonic.clone(),
        }
    }

    pub fn fallback(va: u64, bytes: &[u8]) -> Self {
        Self::fallback_ex(Arch::AArch64, va, bytes, true, false)
    }

    pub fn fallback_ex(arch: Arch, va: u64, bytes: &[u8], is_le: bool, thumb: bool) -> Self {
        let step = arch_fallback_step(arch, thumb).min(bytes.len()).max(1);
        let len = step.min(16) as u8;
        let mut raw = [0u8; 16];
        raw[..len as usize].copy_from_slice(&bytes[..len as usize]);
        let (mnemonic, operands) = format_raw_directive(&raw[..len as usize], is_le, true);
        DecodedInsn {
            va,
            len,
            raw,
            mnemonic: mnemonic.to_string(),
            operands,
            branch_target: None,
            is_call: false,
            is_jump: false,
            is_cond_branch: false,
            is_ret: false,
            is_indirect_branch: false,
            indirect_reg: None,
            is_table_branch: false,
            toggles_thumb: false,
            a64_regs_written: 0,
            a64_regs_read: 0,
            adrp_reg: None,
            add_imm_pair: None,
            sub_imm_pair: None,
            mem_base_imm: None,
            mem_op: None,
            mov_pair: None,
            mov_imm: None,
            cmp_imm: None,
            cmp_reg: None,
            add_reg_extend: None,
            fp_mov_imm: None,
            fp_mov_pair: None,
            fp_mov_gpr: None,
            literal_va: None,
            arm_regs_written: 0,
            arm_ldr_pc: None,
            arm_add_pc: None,
            arm_movw: None,
            arm_movt: None,
            cond: None,
            decode_failed: true,
            x86_regs_written: 0,
            x86_regs_read: 0,
            addr_mask: [0xFF; 16],
        }
    }

    pub fn data_item(va: u64, bytes: &[u8], is_le: bool, max_bytes: usize) -> Self {
        let avail = bytes.len().min(max_bytes);
        let step = if avail >= 4 && va.is_multiple_of(4) {
            4
        } else if avail >= 2 && va.is_multiple_of(2) {
            2
        } else {
            avail.min(1)
        };
        let len = step.max(1).min(bytes.len()).min(16) as u8;
        let mut raw = [0u8; 16];
        raw[..len as usize].copy_from_slice(&bytes[..len as usize]);
        let (mnemonic, operands) = format_raw_directive(&raw[..len as usize], is_le, false);
        DecodedInsn {
            va,
            len,
            raw,
            mnemonic: mnemonic.to_string(),
            operands,
            branch_target: None,
            is_call: false,
            is_jump: false,
            is_cond_branch: false,
            is_ret: false,
            is_indirect_branch: false,
            indirect_reg: None,
            is_table_branch: false,
            toggles_thumb: false,
            a64_regs_written: 0,
            a64_regs_read: 0,
            adrp_reg: None,
            add_imm_pair: None,
            sub_imm_pair: None,
            mem_base_imm: None,
            mem_op: None,
            mov_pair: None,
            mov_imm: None,
            cmp_imm: None,
            cmp_reg: None,
            add_reg_extend: None,
            fp_mov_imm: None,
            fp_mov_pair: None,
            fp_mov_gpr: None,
            literal_va: None,
            arm_regs_written: 0,
            arm_ldr_pc: None,
            arm_add_pc: None,
            arm_movw: None,
            arm_movt: None,
            cond: None,
            decode_failed: false,
            x86_regs_written: 0,
            x86_regs_read: 0,
            addr_mask: [0xFF; 16],
        }
    }
}

mod detail;
mod engine;
mod extract;
mod scan;

#[cfg(test)]
mod tests;

pub use detail::capstone_smoke_arm64_nop;
pub use engine::arch_fallback_step;
pub use scan::{
    decode_instruction, decode_instruction_ex, fast_a64_adr, fast_a64_adrp, fast_a64_branch_target,
    is_prologue_bytes, scan_instructions, scan_raw_insns,
};

use detail::*;
use engine::*;
use extract::*;
use scan::*;
