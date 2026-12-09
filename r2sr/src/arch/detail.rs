use super::*;

pub(super) fn load_raw_u32(raw: &[u8; 16], is_le: bool) -> u32 {
    if is_le {
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
    } else {
        u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
    }
}

pub(super) fn load_raw_u16(raw: &[u8; 16], off: usize, is_le: bool) -> u16 {
    if is_le {
        u16::from_le_bytes([raw[off], raw[off + 1]])
    } else {
        u16::from_be_bytes([raw[off], raw[off + 1]])
    }
}

pub(super) fn mask_bit_ranges(mask: &mut [u8; 16], total_bytes: usize, is_le: bool, ranges: &[(u8, u8)]) {
    for &(lo, hi) in ranges {
        let mut bit = lo;
        while bit <= hi {
            let byte_idx = if is_le {
                (bit / 8) as usize
            } else {
                total_bytes.saturating_sub(1) - (bit / 8) as usize
            };
            if byte_idx < mask.len() {
                mask[byte_idx] &= !(1u8 << (bit % 8));
            }
            bit = bit.saturating_add(1);
        }
    }
}

pub(super) fn apply_addr_mask(out: &mut DecodedInsn, arch: Arch, thumb: bool, is_le: bool) {
    let len = out.len as usize;
    if len == 0 || out.decode_failed {
        return;
    }
    match arch {
        Arch::AArch64 => {
            if len < 4 {
                return;
            }
            let w = load_raw_u32(&out.raw, is_le);
            let top = (w >> 26) & 0x3F;
            if top == 0b000101 || top == 0b100101 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(0, 25)]);
            } else if w & 0xFF00_0010 == 0x5400_0000 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(5, 23)]);
            } else if w & 0x7E00_0000 == 0x3400_0000 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(5, 23)]);
            } else if w & 0x7E00_0000 == 0x3600_0000 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(5, 18)]);
            } else if w & 0x1F00_0000 == 0x1000_0000 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(5, 23), (29, 30)]);
            } else if w & 0x3F00_0000 == 0x1800_0000 {
                mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(5, 23)]);
            }
        }
        Arch::Arm => {
            if thumb {
                if len == 2 {
                    let h = load_raw_u16(&out.raw, 0, is_le);
                    if out.mnemonic.starts_with("cbz") || out.mnemonic.starts_with("cbnz") {
                        mask_bit_ranges(&mut out.addr_mask, 2, is_le, &[(3, 9)]);
                    } else if (h >> 11) == 0b11100 {
                        mask_bit_ranges(&mut out.addr_mask, 2, is_le, &[(0, 10)]);
                    } else if (h >> 12) == 0b1100 {
                        mask_bit_ranges(&mut out.addr_mask, 2, is_le, &[(0, 7)]);
                    } else if (h >> 11) == 0b01001 || (h >> 11) == 0b10100 {
                        mask_bit_ranges(&mut out.addr_mask, 2, is_le, &[(0, 7)]);
                    }
                } else if len >= 4 {
                    if out.branch_target.is_some() {
                        let hw2 = load_raw_u16(&out.raw, 2, is_le);
                        out.addr_mask[0] &= 0x00;
                        out.addr_mask[1] &= if (hw2 >> 12) & 1 == 0 { 0xEB } else { 0xF8 };
                        out.addr_mask[2] &= 0x00;
                        out.addr_mask[3] &= 0xD0;
                    } else if out.arm_ldr_pc.is_some()
                        || (out.arm_add_pc.is_some() && out.operands.contains('#'))
                    {
                        out.addr_mask[2] &= 0x00;
                        out.addr_mask[3] &= 0xF0;
                    }
                }
            } else if len >= 4 {
                let w = load_raw_u32(&out.raw, is_le);
                if (w >> 25) & 0x7 == 0b101 {
                    mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(0, 23)]);
                } else if out.arm_ldr_pc.is_some() || out.mnemonic == "adr" {
                    mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(0, 11)]);
                } else if out.arm_add_pc.is_some() && out.operands.contains('#') {
                    mask_bit_ranges(&mut out.addr_mask, 4, is_le, &[(0, 11)]);
                }
            }
        }
        _ => {}
    }
}

/// Extend code shared by `MemOpSummary::extend` and
/// `DecodedInsn::add_reg_extend`: 0=none (includes plain `lsl`, which has
/// no extend), 1=sxtw, 2=uxtw, 3=sxtx, 4=uxtx, 5=sxtb, 6=sxth, 7=uxtb,
/// 8=uxth.
pub(super) fn a64_extend_code(ext: Arm64Extender) -> u8 {
    match ext {
        Arm64Extender::ARM64_EXT_SXTW => 1,
        Arm64Extender::ARM64_EXT_UXTW => 2,
        Arm64Extender::ARM64_EXT_SXTX => 3,
        Arm64Extender::ARM64_EXT_UXTX => 4,
        Arm64Extender::ARM64_EXT_SXTB => 5,
        Arm64Extender::ARM64_EXT_SXTH => 6,
        Arm64Extender::ARM64_EXT_UXTB => 7,
        Arm64Extender::ARM64_EXT_UXTH => 8,
        _ => 0,
    }
}

/// Shift amount carried by an operand (`lsl #n` / extend `#n` /...);
/// 0 when the operand has no shift.
pub(super) fn a64_shift_amount(shift: Arm64Shift) -> u32 {
    match shift {
        Arm64Shift::Lsl(n)
        | Arm64Shift::Msl(n)
        | Arm64Shift::Lsr(n)
        | Arm64Shift::Asr(n)
        | Arm64Shift::Ror(n) => n,
        Arm64Shift::Invalid => 0,
    }
}

/// ARM condition code (0-13) from a Capstone `cc` value. Both the ARM
/// and AArch64 enums number EQ=1.. LE=14, AL=15, INVALID=0, so one
/// mapping serves both; `None` means unconditional (AL/INVALID/NV).
pub(super) fn arm_cc_code(cc: u32) -> Option<u8> {
    if (1..=14).contains(&cc) {
        Some((cc - 1) as u8)
    } else {
        None
    }
}

/// Access width in bytes implied by an ARM32 load/store mnemonic
/// byte/halfword/doubleword suffixes win over the default
/// word width. Condition suffixes (`ldrbeq`, …) are harmless because the
/// match is a prefix test. `ldm`/`stm` transfer 4 bytes per register.
pub(super) fn arm_mem_width(mnem: &str) -> u8 {
    if mnem.starts_with("ldrb") || mnem.starts_with("strb") || mnem.starts_with("ldrsb") {
        1
    } else if mnem.starts_with("ldrh") || mnem.starts_with("strh") || mnem.starts_with("ldrsh") {
        2
    } else if mnem.starts_with("ldrd") || mnem.starts_with("strd") {
        8
    } else {
        4
    }
}

/// Access width in bytes implied by a RISC-V load/store mnemonic.
/// `None` for non-memory mnemonics.
pub(super) fn riscv_mem_width(mnem: &str) -> Option<u8> {
    Some(match mnem {
        "lb" | "lbu" | "sb" => 1,
        "lh" | "lhu" | "sh" => 2,
        "lw" | "lwu" | "sw" | "c.lw" | "c.sw" | "c.lwsp" | "c.swsp" => 4,
        "ld" | "sd" | "c.ld" | "c.sd" | "c.ldsp" | "c.sdsp" => 8,
        _ => return None,
    })
}

/// Index (0-15) of an x86/x86-64 general register, using the same
/// numbering as the old string-based helper (`rax/eax=0, rcx/ecx=1,
/// rdx/edx=2, rbx/ebx=3, rsp/esp=4, rbp/ebp=5, rsi/esi=6, rdi/edi=7,
/// r8..r15=8..15`) across the 64/32/16/8-bit views. Returns `None` for
/// RIP/EIP, segment registers, and non-GPRs.
pub(super) fn x86_gpr_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    Some(match r {
        X86Reg::X86_REG_RAX
        | X86Reg::X86_REG_EAX
        | X86Reg::X86_REG_AX
        | X86Reg::X86_REG_AL
        | X86Reg::X86_REG_AH => 0,
        X86Reg::X86_REG_RCX
        | X86Reg::X86_REG_ECX
        | X86Reg::X86_REG_CX
        | X86Reg::X86_REG_CL
        | X86Reg::X86_REG_CH => 1,
        X86Reg::X86_REG_RDX
        | X86Reg::X86_REG_EDX
        | X86Reg::X86_REG_DX
        | X86Reg::X86_REG_DL
        | X86Reg::X86_REG_DH => 2,
        X86Reg::X86_REG_RBX
        | X86Reg::X86_REG_EBX
        | X86Reg::X86_REG_BX
        | X86Reg::X86_REG_BL
        | X86Reg::X86_REG_BH => 3,
        X86Reg::X86_REG_RSP | X86Reg::X86_REG_ESP | X86Reg::X86_REG_SP | X86Reg::X86_REG_SPL => 4,
        X86Reg::X86_REG_RBP | X86Reg::X86_REG_EBP | X86Reg::X86_REG_BP | X86Reg::X86_REG_BPL => 5,
        X86Reg::X86_REG_RSI | X86Reg::X86_REG_ESI | X86Reg::X86_REG_SI | X86Reg::X86_REG_SIL => 6,
        X86Reg::X86_REG_RDI | X86Reg::X86_REG_EDI | X86Reg::X86_REG_DI | X86Reg::X86_REG_DIL => 7,
        _ if (X86Reg::X86_REG_R8..=X86Reg::X86_REG_R15).contains(&r) => {
            (r - X86Reg::X86_REG_R8 + 8) as u8
        }
        _ if (X86Reg::X86_REG_R8D..=X86Reg::X86_REG_R15D).contains(&r) => {
            (r - X86Reg::X86_REG_R8D + 8) as u8
        }
        _ if (X86Reg::X86_REG_R8W..=X86Reg::X86_REG_R15W).contains(&r) => {
            (r - X86Reg::X86_REG_R8W + 8) as u8
        }
        _ if (X86Reg::X86_REG_R8B..=X86Reg::X86_REG_R15B).contains(&r) => {
            (r - X86Reg::X86_REG_R8B + 8) as u8
        }
        _ => return None,
    })
}

/// Index (0-31) of a RISC-V integer register (`x0`..`x31`, including the
/// `zero`/`ra`/`sp` aliases, which share the same ids).
pub(super) fn riscv_gpr_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (RiscVReg::RISCV_REG_X0..=RiscVReg::RISCV_REG_X31).contains(&r) {
        Some((r - RiscVReg::RISCV_REG_X0) as u8)
    } else {
        None
    }
}

pub(super) fn a64_mem_width(mnem: &str, first_op: Option<&capstone::arch::arm64::Arm64Operand>) -> u8 {
    // Sign-extending word loads always transfer 4 bytes even though the
    // destination is a 64-bit register.
    if mnem == "ldrsw" || mnem == "ldursw" {
        return 4;
    }
    // Byte/halfword accesses carry the width in the mnemonic suffix; this
    // must win over the register class (`ldrb w0` transfers 1 byte, not 4).
    if mnem.ends_with('b') {
        1
    } else if mnem.ends_with('h') {
        2
    } else if let Some(op) = first_op {
        if let Arm64OperandType::Reg(r) = op.op_type {
            if let Some(w) = a64_reg_width(r) {
                return w;
            }
        }
        8
    } else {
        8
    }
}

/// Access width in bytes implied by an AArch64 register class:
/// B=1, H=2, S/W=4, D/X=8, Q/V=16. Returns `None` for registers that are
/// not a data register (system regs, WZR/XZR are handled by callers via
/// their own mapping where relevant).
pub(super) fn a64_reg_width(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (Arm64Reg::ARM64_REG_B0..=Arm64Reg::ARM64_REG_B31).contains(&r) {
        Some(1)
    } else if (Arm64Reg::ARM64_REG_H0..=Arm64Reg::ARM64_REG_H31).contains(&r) {
        Some(2)
    } else if (Arm64Reg::ARM64_REG_S0..=Arm64Reg::ARM64_REG_S31).contains(&r)
        || (Arm64Reg::ARM64_REG_W0..=Arm64Reg::ARM64_REG_W30).contains(&r)
        || r == Arm64Reg::ARM64_REG_WZR
    {
        Some(4)
    } else if (Arm64Reg::ARM64_REG_D0..=Arm64Reg::ARM64_REG_D31).contains(&r)
        || (Arm64Reg::ARM64_REG_X0..=Arm64Reg::ARM64_REG_X28).contains(&r)
        || r == Arm64Reg::ARM64_REG_FP
        || r == Arm64Reg::ARM64_REG_LR
        || r == Arm64Reg::ARM64_REG_SP
        || r == Arm64Reg::ARM64_REG_XZR
    {
        Some(8)
    } else if (Arm64Reg::ARM64_REG_Q0..=Arm64Reg::ARM64_REG_Q31).contains(&r)
        || (Arm64Reg::ARM64_REG_V0..=Arm64Reg::ARM64_REG_V31).contains(&r)
    {
        Some(16)
    } else {
        None
    }
}

/// Index (0-31) of an FP/SIMD scalar register (B/H/S/D/Q view of v0-v31),
/// or `None` for GPRs/system registers. Kept separate from
/// `a64_gpr_index` on purpose: the two files number different registers,
/// and `a64_gpr_index` must keep returning `None` for s/d/q.
pub(super) fn a64_fp_reg_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (Arm64Reg::ARM64_REG_B0..=Arm64Reg::ARM64_REG_B31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_B0) as u8)
    } else if (Arm64Reg::ARM64_REG_H0..=Arm64Reg::ARM64_REG_H31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_H0) as u8)
    } else if (Arm64Reg::ARM64_REG_S0..=Arm64Reg::ARM64_REG_S31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_S0) as u8)
    } else if (Arm64Reg::ARM64_REG_D0..=Arm64Reg::ARM64_REG_D31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_D0) as u8)
    } else if (Arm64Reg::ARM64_REG_Q0..=Arm64Reg::ARM64_REG_Q31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_Q0) as u8)
    } else if (Arm64Reg::ARM64_REG_V0..=Arm64Reg::ARM64_REG_V31).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_V0) as u8)
    } else {
        None
    }
}

pub(super) fn arm_gpr_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (ArmReg::ARM_REG_R0..=ArmReg::ARM_REG_R12).contains(&r) {
        Some((r - ArmReg::ARM_REG_R0) as u8)
    } else if r == ArmReg::ARM_REG_SP {
        Some(13)
    } else if r == ArmReg::ARM_REG_LR {
        Some(14)
    } else if r == ArmReg::ARM_REG_PC {
        Some(15)
    } else {
        None
    }
}

pub(super) fn a64_gpr_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (Arm64Reg::ARM64_REG_X0..=Arm64Reg::ARM64_REG_X28).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_X0) as u8)
    } else if r == Arm64Reg::ARM64_REG_FP {
        Some(29)
    } else if r == Arm64Reg::ARM64_REG_LR {
        Some(30)
    } else if (Arm64Reg::ARM64_REG_W0..=Arm64Reg::ARM64_REG_W30).contains(&r) {
        Some((r - Arm64Reg::ARM64_REG_W0) as u8)
    } else if r == Arm64Reg::ARM64_REG_SP || r == Arm64Reg::ARM64_REG_WSP {
        Some(31)
    } else {
        None
    }
}

/// Trivial Capstone smoke helper kept from Langkah 0 toolchain verification.
pub fn capstone_smoke_arm64_nop() -> Result<(String, (u32, u32)), String> {
    let ver = Capstone::lib_version();
    let cs = Capstone::new()
        .arm64()
        .mode(capstone::arch::arm64::ArchMode::Arm)
        .build()
        .map_err(|e| format!("capstone build: {e}"))?;
    let insns = cs
        .disasm_count(&[0x1F, 0x20, 0x03, 0xD5], 0x1000, 1)
        .map_err(|e| format!("capstone disasm: {e}"))?;
    let mnem = insns
        .as_ref()
        .first()
        .and_then(|i| i.mnemonic())
        .unwrap_or("")
        .to_string();
    Ok((mnem, ver))
}
