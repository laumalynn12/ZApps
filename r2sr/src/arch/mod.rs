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

pub fn arch_fallback_step(arch: Arch, thumb: bool) -> usize {
    match arch {
        Arch::AArch64
        | Arch::Mips32
        | Arch::Mips64
        | Arch::Ppc32
        | Arch::Ppc64
        | Arch::Sparc
        | Arch::Sparc64 => 4,
        Arch::Arm => {
            if thumb {
                2
            } else {
                4
            }
        }
        Arch::RiscV32 | Arch::RiscV64 | Arch::SuperH | Arch::SystemZ | Arch::M68k => 2,
        Arch::X86 | Arch::X86_64 => 1,
        Arch::Bpf => 8,
        Arch::Unknown(_) => 4,
    }
}

fn format_raw_directive(
    slice: &[u8],
    is_le: bool,
    is_code_fallback: bool,
) -> (&'static str, String) {
    match slice.len() {
        8 => {
            let v = if is_le {
                u64::from_le_bytes(slice[..8].try_into().unwrap())
            } else {
                u64::from_be_bytes(slice[..8].try_into().unwrap())
            };
            (".quad", format!("0x{v:016X}"))
        }
        4 => {
            let v = if is_le {
                u32::from_le_bytes(slice[..4].try_into().unwrap())
            } else {
                u32::from_be_bytes(slice[..4].try_into().unwrap())
            };
            let mnem = if is_code_fallback { ".inst" } else { ".word" };
            (mnem, format!("0x{v:08X}"))
        }
        2 => {
            let v = if is_le {
                u16::from_le_bytes([slice[0], slice[1]])
            } else {
                u16::from_be_bytes([slice[0], slice[1]])
            };
            let mnem = if is_code_fallback { ".hword" } else { ".short" };
            (mnem, format!("0x{v:04X}"))
        }
        _ => {
            let b = slice.first().copied().unwrap_or(0);
            (".byte", format!("0x{b:02X}"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EngineKey {
    arch: Arch,
    is_le: bool,
    thumb: bool,
    detail: bool,
}

thread_local! {
    static ENGINE_CACHE: RefCell<HashMap<EngineKey, Option<Rc<Capstone>>>> =
        RefCell::new(HashMap::new());
}

fn build_capstone(key: EngineKey) -> Option<Capstone> {
    let endian = if key.is_le {
        Endian::Little
    } else {
        Endian::Big
    };
    let res = match key.arch {
        Arch::AArch64 => Capstone::new_raw(CsArch::ARM64, CsMode::Arm, NO_EXTRA_MODE, Some(endian)),
        Arch::Arm => {
            let mode = if key.thumb {
                CsMode::Thumb
            } else {
                CsMode::Arm
            };
            Capstone::new_raw(CsArch::ARM, mode, [ExtraMode::V8].into_iter(), Some(endian))
        }
        Arch::X86 => Capstone::new_raw(
            CsArch::X86,
            CsMode::Mode32,
            NO_EXTRA_MODE,
            Some(Endian::Little),
        ),
        Arch::X86_64 => Capstone::new_raw(
            CsArch::X86,
            CsMode::Mode64,
            NO_EXTRA_MODE,
            Some(Endian::Little),
        ),
        Arch::Mips32 => {
            Capstone::new_raw(CsArch::MIPS, CsMode::Mips32, NO_EXTRA_MODE, Some(endian))
        }
        Arch::Mips64 => {
            Capstone::new_raw(CsArch::MIPS, CsMode::Mips64, NO_EXTRA_MODE, Some(endian))
        }
        Arch::Ppc32 => Capstone::new_raw(CsArch::PPC, CsMode::Mode32, NO_EXTRA_MODE, Some(endian)),
        Arch::Ppc64 => Capstone::new_raw(CsArch::PPC, CsMode::Mode64, NO_EXTRA_MODE, Some(endian)),
        Arch::RiscV32 => Capstone::new_raw(
            CsArch::RISCV,
            CsMode::RiscV32,
            [ExtraMode::RiscVC].into_iter(),
            Some(endian),
        ),
        Arch::RiscV64 => Capstone::new_raw(
            CsArch::RISCV,
            CsMode::RiscV64,
            [ExtraMode::RiscVC].into_iter(),
            Some(endian),
        ),
        Arch::Sparc => Capstone::new_raw(
            CsArch::SPARC,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::Sparc64 => {
            Capstone::new_raw(CsArch::SPARC, CsMode::V9, NO_EXTRA_MODE, Some(Endian::Big))
        }
        Arch::SystemZ => Capstone::new_raw(
            CsArch::SYSZ,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::SuperH => Capstone::new_raw(CsArch::SH, CsMode::Sh4a, NO_EXTRA_MODE, Some(endian)),
        Arch::M68k => Capstone::new_raw(
            CsArch::M68K,
            CsMode::M68k040,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::Bpf => Capstone::new_raw(CsArch::BPF, CsMode::Ebpf, NO_EXTRA_MODE, Some(endian)),
        Arch::Unknown(_) => return None,
    };

    let mut cs = res.ok()?;
    cs.set_detail(key.detail).ok()?;
    Some(cs)
}

fn with_engine_opt<R>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    detail: bool,
    f: impl FnOnce(Option<&Capstone>) -> R,
) -> R {
    let key = EngineKey {
        arch,
        is_le,
        thumb: thumb && arch == Arch::Arm,
        detail,
    };
    let cs = ENGINE_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        map.entry(key)
            .or_insert_with(|| build_capstone(key).map(Rc::new));
        map.get(&key).and_then(|opt| opt.as_ref().cloned())
    });
    f(cs.as_deref())
}

fn with_engine<R>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    f: impl FnOnce(Option<&Capstone>) -> R,
) -> R {
    with_engine_opt(arch, is_le, thumb, true, f)
}

/// Fast streaming scanner with `detail = false` and zero heap String/Vec allocations.
/// Passes `(va, insn_id, raw_bytes)` to `on_insn`.
pub fn scan_raw_insns<F>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    bytes: &[u8],
    start_va: u64,
    mut on_insn: F,
) where
    F: FnMut(u64, u32, &[u8]) -> bool,
{
    if bytes.is_empty() {
        return;
    }
    with_engine_opt(arch, is_le, thumb, false, |opt_cs| {
        let Some(cs) = opt_cs else {
            return;
        };
        let Ok(mut iter) = cs.disasm_iter(bytes, start_va) else {
            return;
        };
        loop {
            while let Some(insn) = iter.next() {
                if !on_insn(insn.address(), insn.id().0, insn.bytes()) {
                    return;
                }
            }
            let off = (iter.addr().saturating_sub(start_va)) as usize;
            if off >= bytes.len() {
                break;
            }
            let step = arch_fallback_step(arch, thumb)
                .min(bytes.len() - off)
                .max(1);
            let next_off = off + step;
            if next_off >= bytes.len() {
                break;
            }
            iter.reset(&bytes[next_off..], start_va.wrapping_add(next_off as u64));
        }
    });
}

/// Fast AArch64 bitwise prefilters used by high-throughput scanners before invoking Capstone.
pub fn fast_a64_branch_target(va: u64, w: u32) -> Option<(u64, bool)> {
    let op31_26 = w >> 26;
    if op31_26 == 0x25 || op31_26 == 0x05 {
        let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
        let target = (va as i64).wrapping_add((imm26 as i64) * 4) as u64;
        return Some((target, op31_26 == 0x25));
    }
    if (w & 0xFF00_0010) == 0x5400_0000 || (w & 0x7E00_0000) == 0x3400_0000 {
        let imm19 = ((((w >> 5) & 0x7_FFFF) as i32) << 13) >> 13;
        let target = (va as i64).wrapping_add((imm19 as i64) * 4) as u64;
        return Some((target, false));
    }
    if (w & 0x7E00_0000) == 0x3600_0000 {
        let imm14 = ((((w >> 5) & 0x3FFF) as i32) << 18) >> 18;
        let target = (va as i64).wrapping_add((imm14 as i64) * 4) as u64;
        return Some((target, false));
    }
    None
}

pub fn fast_a64_adr(va: u64, w: u32) -> Option<u64> {
    if (w & 0x9F00_0000) != 0x1000_0000 {
        return None;
    }
    let immlo = ((w >> 29) & 0x3) as i64;
    let immhi = ((w >> 5) & 0x7_FFFF) as i64;
    let mut imm = (immhi << 2) | immlo;
    if (imm & (1 << 20)) != 0 {
        imm |= !((1 << 21) - 1);
    }
    Some((va as i64).wrapping_add(imm) as u64)
}

pub fn fast_a64_adrp(va: u64, w: u32) -> Option<(u8, u64)> {
    if (w & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    let rd = (w & 0x1F) as u8;
    let immlo = ((w >> 29) & 0x3) as i64;
    let immhi = ((w >> 5) & 0x7_FFFF) as i64;
    let mut imm = (immhi << 2) | immlo;
    if (imm & (1 << 20)) != 0 {
        imm |= !((1 << 21) - 1);
    }
    let page = ((va & !0xFFF) as i64).wrapping_add(imm << 12) as u64;
    Some((rd, page))
}

pub fn is_prologue_bytes(arch: Arch, is_le: bool, thumb: bool, bytes: &[u8]) -> bool {
    match arch {
        Arch::AArch64 if bytes.len() >= 4 => {
            let w = if is_le {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            };
            // STP x29, x30, [sp, #...], PACIASP, PACIBSP, BTI c/jc, SUB sp, sp, #imm
            (w & 0xFFC0_7FFF) == 0xA980_7BFD
                || w == 0xD503_233F
                || w == 0xD503_237F
                || w == 0xD503_245F
                || w == 0xD503_24DF
                || (w & 0xFF80_03FF) == 0xD100_03FF
        }
        Arch::Arm if !thumb && bytes.len() >= 4 => {
            let w = if is_le {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            };
            (w & 0xFFFF_4000) == 0xE92D_4000
        }
        Arch::Arm if thumb && bytes.len() >= 2 => {
            let h0 = if is_le {
                u16::from_le_bytes([bytes[0], bytes[1]])
            } else {
                u16::from_be_bytes([bytes[0], bytes[1]])
            };
            if (h0 & 0xFF00) == 0xB500 {
                return true;
            }
            if h0 == 0xE92D && bytes.len() >= 4 {
                let h1 = if is_le {
                    u16::from_le_bytes([bytes[2], bytes[3]])
                } else {
                    u16::from_be_bytes([bytes[2], bytes[3]])
                };
                return (h1 & 0x4000) != 0;
            }
            false
        }
        Arch::X86_64 => {
            bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA]) // endbr64
                || bytes.starts_with(&[0x55, 0x48, 0x89, 0xE5]) // push rbp; mov rbp, rsp
        }
        Arch::X86 => {
            bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFB]) // endbr32
                || bytes.starts_with(&[0x55, 0x89, 0xE5]) // push ebp; mov ebp, esp
        }
        Arch::Mips32 | Arch::Mips64 if bytes.len() >= 4 => {
            let w = if is_le {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            };
            (w & 0xFFFF_8000) == 0x27BD_8000 || (w & 0xFFFF_8000) == 0x67BD_8000
        }
        Arch::Ppc32 | Arch::Ppc64 if bytes.len() >= 4 => {
            let w = if is_le {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            };
            w == 0x7C08_02A6 || (w & 0xFFFF_8000) == 0x9421_8000 || (w & 0xFFFF_8003) == 0xF821_8001
        }
        Arch::RiscV32 | Arch::RiscV64 => {
            if bytes.len() >= 4 {
                let w = if is_le {
                    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                } else {
                    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                };
                if (w & 0x800F_FFFF) == 0x8001_0113 {
                    return true;
                }
            }
            if bytes.len() >= 2 {
                let h = if is_le {
                    u16::from_le_bytes([bytes[0], bytes[1]])
                } else {
                    u16::from_be_bytes([bytes[0], bytes[1]])
                };
                // C.ADDI16SP sp, -N (sign bit 12 = 1)
                if (h & 0xFF83) == 0x7101 && h != 0x7101 {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

pub fn decode_instruction(arch: Arch, va: u64, bytes: &[u8]) -> DecodedInsn {
    decode_instruction_ex(arch, va, bytes, true, false)
}

pub fn decode_instruction_ex(
    arch: Arch,
    va: u64,
    bytes: &[u8],
    is_le: bool,
    thumb: bool,
) -> DecodedInsn {
    if bytes.is_empty() {
        return DecodedInsn::fallback_ex(arch, va, bytes, is_le, thumb);
    }
    let window = &bytes[..bytes.len().min(16)];
    with_engine(arch, is_le, thumb, |opt_cs| {
        let Some(cs) = opt_cs else {
            return DecodedInsn::fallback_ex(arch, va, window, is_le, thumb);
        };
        let Ok(insns) = cs.disasm_count(window, va, 1) else {
            return DecodedInsn::fallback_ex(arch, va, window, is_le, thumb);
        };
        let Some(insn) = insns.as_ref().first() else {
            return DecodedInsn::fallback_ex(arch, va, window, is_le, thumb);
        };
        extract_decoded(cs, arch, insn, thumb, is_le)
    })
}

/// Advances the Thumb IT-block state machine for one streamed
/// instruction and fixes up its `cond`.
///
/// `it` (16-bit `0xBFxx`: firstcond in bits 7-4, mask in bits 3-0)
/// opens a block of `popcount(mask)` instructions; mask bit 3 is the
/// first instruction, bit 2 the second, and so on — a set bit means the
/// instruction uses the first condition, a clear bit its inverse
/// (condition inversion is XOR 1). Outside a block, Thumb
/// data-processing instructions carry no condition of their own, so a
/// `cond` inherited from stale per-handle IT state is cleared;
/// branches keep the condition from their own encoding.
fn apply_thumb_it_state(
    dec: &mut DecodedInsn,
    it_left: &mut u8,
    it_pos: &mut u8,
    it_first: &mut u8,
    it_mask: &mut u8,
    is_le: bool,
) {
    // Capstone prints the IT instruction with its mask letters appended
    // (`it`, `ite`, `itt`, `itet`, …), never bare `it` for multi-insn
    // blocks — match the whole family.
    let is_it = dec.mnemonic.starts_with("it")
        && dec.mnemonic.len() <= 5
        && dec.mnemonic[2..].chars().all(|c| c == 't' || c == 'e');
    if is_it && dec.len == 2 {
        let w = if is_le {
            u16::from_le_bytes([dec.raw[0], dec.raw[1]])
        } else {
            u16::from_be_bytes([dec.raw[0], dec.raw[1]])
        };
        *it_first = ((w >> 4) & 0xF) as u8;
        *it_mask = (w & 0xF) as u8;
        *it_left = it_mask.count_ones() as u8;
        *it_pos = 0;
        dec.cond = None;
        return;
    }
    if *it_left > 0 {
        let bit = (*it_mask >> (3 - *it_pos)) & 1;
        let c = if bit == 1 { *it_first } else { *it_first ^ 1 };
        // Firstcond AL/NV would be an invalid IT block; never report a
        // condition of 14/15.
        dec.cond = if c < 14 { Some(c) } else { None };
        *it_pos += 1;
        *it_left -= 1;
        return;
    }
    if !dec.is_jump && !dec.is_call && !dec.is_ret {
        dec.cond = None;
    }
}

/// Streams a contiguous code buffer with Capstone's zero-per-insn `disasm_iter`,
/// stepping past invalid bytes using the architecture fallback step so scanning never stalls.
pub fn scan_instructions<F>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    bytes: &[u8],
    start_va: u64,
    mut on_insn: F,
) where
    F: FnMut(&DecodedInsn) -> bool,
{
    if bytes.is_empty() {
        return;
    }
    with_engine(arch, is_le, thumb, |opt_cs| {
        let Some(cs) = opt_cs else {
            return;
        };
        let Ok(mut iter) = cs.disasm_iter(bytes, start_va) else {
            return;
        };
        // Thumb IT-block state, tracked here because Capstone's `d.cc()`
        // does not reflect the enclosing IT block in this build.
        // An `it` resets the state; skipping bytes (iter.reset)
        // clears it.
        let mut it_left: u8 = 0;
        let mut it_pos: u8 = 0;
        let mut it_first: u8 = 0;
        let mut it_mask: u8 = 0;
        let track_it = arch == Arch::Arm && thumb;
        loop {
            while let Some(insn) = iter.next() {
                let mut dec = extract_decoded(cs, arch, &insn, thumb, is_le);
                if track_it {
                    apply_thumb_it_state(
                        &mut dec,
                        &mut it_left,
                        &mut it_pos,
                        &mut it_first,
                        &mut it_mask,
                        is_le,
                    );
                }
                if !on_insn(&dec) {
                    return;
                }
            }
            let off = (iter.addr().saturating_sub(start_va)) as usize;
            if off >= bytes.len() {
                break;
            }
            let step = arch_fallback_step(arch, thumb)
                .min(bytes.len() - off)
                .max(1);
            let next_off = off + step;
            if next_off >= bytes.len() {
                break;
            }
            iter.reset(&bytes[next_off..], start_va.wrapping_add(next_off as u64));
            // A reset skips bytes, so any open IT block is abandoned.
            it_left = 0;
            it_pos = 0;
        }
    });
}

fn extract_decoded(
    cs: &Capstone,
    arch: Arch,
    insn: &capstone::Insn<'_>,
    thumb: bool,
    is_le: bool,
) -> DecodedInsn {
    let va = insn.address();
    let raw_slice = insn.bytes();
    let len = raw_slice.len().min(16) as u8;
    let mut raw = [0u8; 16];
    raw[..len as usize].copy_from_slice(&raw_slice[..len as usize]);

    let mnemonic = insn.mnemonic().unwrap_or(".unknown").to_string();
    let operands = insn.op_str().unwrap_or("").to_string();

    let mut out = DecodedInsn {
        va,
        len,
        raw,
        mnemonic,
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
    };

    let Ok(detail) = cs.insn_detail(insn) else {
        // Detail failure: the mnemonic/operands are still usable, but no
        // consumer may trust the derived flags — mark it.
        out.decode_failed = true;
        return out;
    };
    let groups = detail.groups();
    out.is_call = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_CALL as u8);
    out.is_ret = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_RET as u8 || g.0 == InsnGroupType::CS_GRP_IRET as u8);
    let is_jump = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_JUMP as u8);
    out.is_jump = is_jump;
    let id = insn.id().0;
    let is_branch = out.is_call || is_jump;

    match detail.arch_detail() {
        ArchDetail::Arm64Detail(d) => {
            let mut written_mask: u32 = 0;
            let mut read_mask: u32 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = a64_gpr_index(reg) {
                    if idx < 32 {
                        written_mask |= 1u32 << idx;
                    }
                }
            }
            for &reg in detail.regs_read() {
                if let Some(idx) = a64_gpr_index(reg) {
                    if idx < 32 {
                        read_mask |= 1u32 << idx;
                    }
                }
            }
            if is_jump && !out.is_call && !out.is_ret {
                let cc_cond = !matches!(
                    d.cc(),
                    Arm64CC::ARM64_CC_INVALID | Arm64CC::ARM64_CC_AL | Arm64CC::ARM64_CC_NV
                );
                let cbz_cond = id == Arm64Insn::ARM64_INS_CBZ as u32
                    || id == Arm64Insn::ARM64_INS_CBNZ as u32
                    || id == Arm64Insn::ARM64_INS_TBZ as u32
                    || id == Arm64Insn::ARM64_INS_TBNZ as u32;
                out.is_cond_branch = cc_cond || cbz_cond;
            }
            // Per-instruction condition for every insn, not just branches
            // (csel/cset/… carry one too); AL/INVALID/NV map to None.
            out.cond = arm_cc_code(d.cc() as u32);
            let ops: Vec<capstone::arch::arm64::Arm64Operand> = d.operands().collect();
            // Replicates `cs_regs_access()` (`AArch64_reg_access`): the static
            // `regs_read`/`regs_write` tables list `{ 0 }, { 0 }` for every
            // LDR/STR variant, so base/index registers and the writeback
            // destination only show up when taken from the Mem operand here.
            let writeback = d.writeback();
            for op in &ops {
                match op.op_type {
                    Arm64OperandType::Mem(m) => {
                        if let Some(idx) = a64_gpr_index(m.base()) {
                            read_mask |= 1u32 << idx;
                            if writeback {
                                written_mask |= 1u32 << idx;
                            }
                        }
                        if m.index().0 != 0 {
                            if let Some(idx) = a64_gpr_index(m.index()) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    Arm64OperandType::Reg(r) => {
                        if op.access.map(|a| a.is_writable()).unwrap_or(false) {
                            if let Some(idx) = a64_gpr_index(r) {
                                written_mask |= 1u32 << idx;
                            }
                        }
                        if op.access.map(|a| a.is_readable()).unwrap_or(false) {
                            if let Some(idx) = a64_gpr_index(r) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if out.is_call {
                // AAPCS64 caller-saved scratch/arg/link registers X0..X18 and X30.
                written_mask |= 0x4007_FFFF;
            }
            out.a64_regs_written = written_mask;
            out.a64_regs_read = read_mask;
            if is_branch {
                out.branch_target = ops.iter().rev().find_map(|op| match op.op_type {
                    Arm64OperandType::Imm(v) => Some(v as u64),
                    _ => None,
                });
                if out.branch_target.is_none() && !out.is_ret {
                    out.is_indirect_branch = true;
                    out.indirect_reg = ops.first().and_then(|op| match op.op_type {
                        Arm64OperandType::Reg(r) => a64_gpr_index(r),
                        _ => None,
                    });
                }
            }
            if id == Arm64Insn::ARM64_INS_ADRP as u32 && ops.len() >= 2 {
                if let (Arm64OperandType::Reg(rd), Arm64OperandType::Imm(page)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rd_i) = a64_gpr_index(*rd) {
                        out.adrp_reg = Some((rd_i, *page as u64));
                    }
                }
            } else if (id == Arm64Insn::ARM64_INS_ADD as u32
                || id == Arm64Insn::ARM64_INS_ADDS as u32)
                && ops.len() >= 3
            {
                if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Imm(imm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    if let (Some(rd_i), Some(rn_i)) = (a64_gpr_index(*rd), a64_gpr_index(*rn)) {
                        let shifted = match ops[2].shift {
                            Arm64Shift::Lsl(s) => imm.wrapping_shl(s),
                            _ => *imm,
                        };
                        out.add_imm_pair = Some((rd_i, rn_i, shifted));
                    }
                } else if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Reg(rm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    // `add rd, rn, rm, <extend> #shift`: the register-offset
                    // form used by no-load branch tables (and by the
                    // `add xT, xT, xBase` step after a table load).
                    if let (Some(rd_i), Some(rn_i), Some(rm_i)) =
                        (a64_gpr_index(*rd), a64_gpr_index(*rn), a64_gpr_index(*rm))
                    {
                        out.add_reg_extend = Some((
                            rd_i,
                            rn_i,
                            rm_i,
                            a64_extend_code(ops[2].ext),
                            a64_shift_amount(ops[2].shift),
                        ));
                    }
                }
            } else if (id == Arm64Insn::ARM64_INS_SUB as u32
                || id == Arm64Insn::ARM64_INS_SUBS as u32)
                && ops.len() >= 3
            {
                if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Imm(imm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    if let (Some(rd_i), Some(rn_i)) = (a64_gpr_index(*rd), a64_gpr_index(*rn)) {
                        let shifted = match ops[2].shift {
                            Arm64Shift::Lsl(s) => imm.wrapping_shl(s),
                            _ => *imm,
                        };
                        out.sub_imm_pair = Some((rd_i, rn_i, shifted));
                    }
                }
            } else if id == Arm64Insn::ARM64_INS_ADR as u32 && ops.len() >= 2 {
                if let Arm64OperandType::Imm(target) = ops[1].op_type {
                    out.literal_va = Some(target as u64);
                }
                if let Arm64OperandType::Reg(rd) = ops[0].op_type {
                    if let (Some(rd_i), Some(va_lit)) = (a64_gpr_index(rd), out.literal_va) {
                        out.mov_imm = Some((rd_i, va_lit));
                    }
                }
            } else if matches!(out.mnemonic.as_str(), "mov" | "movz") && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (Arm64OperandType::Reg(rd), Arm64OperandType::Reg(rn)) => {
                        if let (Some(d_i), Some(s_i)) =
                            (a64_fp_reg_index(*rd), a64_fp_reg_index(*rn))
                        {
                            // FP/SIMD copy (`mov v1.16b, v8.16b`).
                            out.fp_mov_pair = Some((d_i, s_i));
                        } else if let (Some(rd_i), Some(rn_i)) =
                            (a64_gpr_index(*rd), a64_gpr_index(*rn))
                        {
                            out.mov_pair = Some((rd_i, rn_i));
                        } else if let Some(rd_i) = a64_gpr_index(*rd) {
                            // `mov rd, wzr/xzr` (the zero idiom): the source
                            // reads as 0, not as a copy of SP (31).
                            let r = rn.0 as u32;
                            if r == Arm64Reg::ARM64_REG_WZR || r == Arm64Reg::ARM64_REG_XZR {
                                out.mov_imm = Some((rd_i, 0));
                            }
                        }
                    }
                    (Arm64OperandType::Reg(rd), Arm64OperandType::Imm(v)) => {
                        if let Some(rd_i) = a64_gpr_index(*rd) {
                            let shifted = match ops[1].shift {
                                Arm64Shift::Lsl(s) => (*v as u64).wrapping_shl(s),
                                _ => *v as u64,
                            };
                            out.mov_imm = Some((rd_i, shifted));
                        }
                    }
                    _ => {}
                }
            } else if matches!(out.mnemonic.as_str(), "cmp" | "cmn") && ops.len() >= 2 {
                if let (Arm64OperandType::Reg(rn), Arm64OperandType::Imm(v)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rn_i) = a64_gpr_index(*rn) {
                        // `cmn rn, #imm` is `adds xzr, rn, #imm`: it compares
                        // rn against -imm, so record the negated immediate.
                        let val = if out.mnemonic == "cmn" {
                            (*v as u64).wrapping_neg()
                        } else {
                            *v as u64
                        };
                        out.cmp_imm = Some((rn_i, val));
                    }
                } else if let (Arm64OperandType::Reg(rn), Arm64OperandType::Reg(rm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    // `cmp rn, rm`: the bound is the value of rm when known.
                    if let (Some(rn_i), Some(rm_i)) = (a64_gpr_index(*rn), a64_gpr_index(*rm)) {
                        out.cmp_reg = Some((rn_i, rm_i));
                    }
                }
            } else if out.mnemonic == "fmov" && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (Arm64OperandType::Reg(dst), Arm64OperandType::Fp(v)) => {
                        if let (Some(d_i), Some(w)) = (a64_fp_reg_index(*dst), a64_reg_width(*dst))
                        {
                            out.fp_mov_imm = Some((d_i, w, *v));
                        }
                    }
                    (Arm64OperandType::Reg(dst), Arm64OperandType::Reg(src)) => {
                        if let Some(d_i) = a64_fp_reg_index(*dst) {
                            if let Some(s_i) = a64_fp_reg_index(*src) {
                                out.fp_mov_pair = Some((d_i, s_i));
                            } else {
                                // GPR source (`fmov sN, wM` / `fmov sN, wzr`):
                                // WZR/XZR read as zero and are reported as
                                // GPR 31 by the dataflow layer.
                                let g = a64_gpr_index(*src).or_else(|| {
                                    let r = src.0 as u32;
                                    if r == Arm64Reg::ARM64_REG_WZR || r == Arm64Reg::ARM64_REG_XZR
                                    {
                                        Some(31)
                                    } else {
                                        None
                                    }
                                });
                                if let (Some(g_i), Some(w)) = (g, a64_reg_width(*dst)) {
                                    out.fp_mov_gpr = Some((d_i, g_i, w));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            } else if (out.mnemonic == "mov" || out.mnemonic == "orr") && ops.len() >= 2 {
                // Vector register copy (`mov v1.16b, v8.16b`): copies
                // the abstract FP value for the dataflow layer.
                if let (Arm64OperandType::Reg(dst), Arm64OperandType::Reg(src)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let (Some(d_i), Some(s_i)) =
                        (a64_fp_reg_index(*dst), a64_fp_reg_index(*src))
                    {
                        out.fp_mov_pair = Some((d_i, s_i));
                    }
                }
            }

            for op in &ops {
                if let Arm64OperandType::Mem(m) = op.op_type {
                    if m.index().0 == 0 {
                        if let Some(base) = a64_gpr_index(m.base()) {
                            out.mem_base_imm = Some((base, m.disp() as i64));
                        }
                    }
                    if let Some(base) = a64_gpr_index(m.base()) {
                        let first_reg = ops.first().and_then(|o| match o.op_type {
                            Arm64OperandType::Reg(r) => Some(r),
                            _ => None,
                        });
                        let reg_i = first_reg.and_then(a64_gpr_index).unwrap_or(31);
                        let fp_i = first_reg.and_then(a64_fp_reg_index);
                        let is_fp = fp_i.is_some();
                        // Second register of ldp/stp/ldpsw (GPR index when the
                        // pair is GPR, FP index when the pair is FP/SIMD).
                        let reg2 = if matches!(out.mnemonic.as_str(), "ldp" | "stp" | "ldpsw") {
                            ops.get(1).and_then(|o| match o.op_type {
                                Arm64OperandType::Reg(r) => {
                                    a64_gpr_index(r).or_else(|| a64_fp_reg_index(r))
                                }
                                _ => None,
                            })
                        } else {
                            None
                        };
                        let is_write = out.mnemonic.starts_with("st");
                        let width_bytes = a64_mem_width(&out.mnemonic, ops.first());
                        // Capstone 5.0 exposes only a single writeback bit;
                        // pre-index (`]!`) vs post-index (`], #imm`) is
                        // distinguished via '!' in the operand string.
                        let pre_index = writeback && out.operands.contains('!');
                        // Post-index: Capstone reports the Mem displacement
                        // as 0; the writeback amount is the trailing
                        // immediate operand (`[base], #imm`).
                        let mut disp = m.disp() as i64;
                        if writeback && !pre_index {
                            if let Some(Arm64OperandType::Imm(v)) = ops.last().map(|o| &o.op_type) {
                                disp = *v;
                            }
                        }
                        let extend = a64_extend_code(op.ext);
                        let shift = a64_shift_amount(op.shift);
                        let idx_i = if m.index().0 != 0 {
                            a64_gpr_index(m.index())
                        } else {
                            None
                        };
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            reg2,
                            base,
                            index: idx_i,
                            disp,
                            is_write,
                            width_bytes,
                            writeback,
                            pre_index,
                            extend,
                            shift,
                            fp_reg: fp_i,
                            is_fp,
                        });
                    }
                    break;
                }
            }
            if out.literal_va.is_none() && out.mnemonic.starts_with("ldr") && ops.len() == 2 {
                if let (Arm64OperandType::Reg(_), Arm64OperandType::Imm(lit)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    out.literal_va = Some(*lit as u64);
                }
            }
        }
        ArchDetail::ArmDetail(d) => {
            let mut written_mask: u16 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = arm_gpr_index(reg) {
                    if idx < 16 {
                        written_mask |= 1u16 << idx;
                    }
                }
            }
            if is_jump && !out.is_call && !out.is_ret {
                let cc_cond = !matches!(d.cc(), ArmCC::ARM_CC_INVALID | ArmCC::ARM_CC_AL);
                let cbz_cond =
                    id == ArmInsn::ARM_INS_CBZ as u32 || id == ArmInsn::ARM_INS_CBNZ as u32;
                out.is_cond_branch = cc_cond || cbz_cond;
            }
            // Per-instruction condition (A32 cond bits; for Thumb IT
            // blocks the condition comes from the `scan_instructions`
            // state machine, not from `d.cc()`).
            out.cond = arm_cc_code(d.cc() as u32);
            out.is_table_branch = matches!(out.mnemonic.as_str(), "tbb" | "tbh");
            let ops: Vec<capstone::arch::arm::ArmOperand> = d.operands().collect();
            for op in &ops {
                if op.access.map(|a| a.is_writable()).unwrap_or(false) {
                    if let ArmOperandType::Reg(r) = op.op_type {
                        if let Some(idx) = arm_gpr_index(r) {
                            if idx < 16 {
                                written_mask |= 1u16 << idx;
                            }
                        }
                    }
                }
            }
            if out.is_call {
                written_mask |= 0x500F; // r0..r3, r12 (ip), r14 (lr)
            }
            out.arm_regs_written = written_mask;
            if is_branch {
                out.branch_target = ops.iter().rev().find_map(|op| match op.op_type {
                    ArmOperandType::Imm(v) => Some(v as u32 as u64),
                    _ => None,
                });
                if id == ArmInsn::ARM_INS_BLX as u32 && out.branch_target.is_some() {
                    out.toggles_thumb = true;
                }
                if out.branch_target.is_none() && !out.is_ret {
                    out.is_indirect_branch = true;
                    out.indirect_reg = ops.first().and_then(|op| match op.op_type {
                        ArmOperandType::Reg(r) => arm_gpr_index(r),
                        _ => None,
                    });
                }
            }
            // Any other write to PC can change the ARM/Thumb mode: `bx Rm`,
            // `blx Rm`, `pop`/`ldm` with PC in the list, `ldr pc, …`,
            // `mov pc, …`, `add pc, …`. Direct immediate branches (`b`/`bl`,
            // `cbz`/`cbnz`, `tbb`/`tbh`) stay in the same mode and are
            // excluded — note `b`/`bl` still list PC in `regs_write`, so a
            // blanket "writes PC" rule would be wrong. (BLX-immediate is
            // covered by this rule too; the branch block above sets it
            // explicitly as well.)
            let writes_pc = (written_mask & (1u16 << 15)) != 0;
            let same_mode_branch = id == ArmInsn::ARM_INS_B as u32
                || id == ArmInsn::ARM_INS_BL as u32
                || id == ArmInsn::ARM_INS_CBZ as u32
                || id == ArmInsn::ARM_INS_CBNZ as u32
                || id == ArmInsn::ARM_INS_TBB as u32
                || id == ArmInsn::ARM_INS_TBH as u32;
            if writes_pc && !same_mode_branch {
                out.toggles_thumb = true;
            }
            if id == ArmInsn::ARM_INS_ADR as u32 && ops.len() >= 2 {
                if let ArmOperandType::Imm(off) = ops[1].op_type {
                    let pc_base = if thumb { (va + 4) & !3 } else { va + 8 };
                    out.literal_va = Some((pc_base as i64).wrapping_add(off as i64) as u64);
                }
            } else if id == ArmInsn::ARM_INS_MOVW as u32 && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rd), ArmOperandType::Imm(imm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(idx) = arm_gpr_index(*rd) {
                        out.arm_movw = Some((idx, (*imm as u32) as u16));
                    }
                }
            } else if id == ArmInsn::ARM_INS_MOVT as u32 && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rd), ArmOperandType::Imm(imm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(idx) = arm_gpr_index(*rd) {
                        out.arm_movt = Some((idx, (*imm as u32) as u16));
                    }
                }
            } else if out.mnemonic == "mov" && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (ArmOperandType::Reg(rd), ArmOperandType::Reg(rn)) => {
                        if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*rn)) {
                            out.mov_pair = Some((d_i, s_i));
                        }
                    }
                    (ArmOperandType::Reg(rd), ArmOperandType::Imm(v)) => {
                        if let Some(d_i) = arm_gpr_index(*rd) {
                            out.mov_imm = Some((d_i, *v as u32 as u64));
                        }
                    }
                    _ => {}
                }
            } else if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rn), ArmOperandType::Imm(v)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rn_i) = arm_gpr_index(*rn) {
                        out.cmp_imm = Some((rn_i, *v as u32 as u64));
                    }
                }
            } else if id == ArmInsn::ARM_INS_ADD as u32 {
                let pc = ArmReg::ARM_REG_PC as u16;
                if ops.len() == 2 {
                    if let (ArmOperandType::Reg(rd), ArmOperandType::Reg(rn)) =
                        (&ops[0].op_type, &ops[1].op_type)
                    {
                        if rn.0 == pc {
                            if let Some(idx) = arm_gpr_index(*rd) {
                                out.arm_add_pc = Some((idx, idx));
                            }
                        }
                    }
                } else if ops.len() >= 3 {
                    if let (
                        ArmOperandType::Reg(rd),
                        ArmOperandType::Reg(r1),
                        ArmOperandType::Reg(r2),
                    ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                    {
                        if r1.0 == pc {
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r2))
                            {
                                out.arm_add_pc = Some((d_i, s_i));
                            }
                        } else if r2.0 == pc {
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r1))
                            {
                                out.arm_add_pc = Some((d_i, s_i));
                            }
                        }
                    } else if let (
                        ArmOperandType::Reg(rd),
                        ArmOperandType::Reg(rn),
                        ArmOperandType::Imm(v),
                    ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                    {
                        if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*rn)) {
                            if rn.0 == pc {
                                // `add rd, pc, #imm` is a PC-relative PIC
                                // computation (e.g. the switch-table base
                                // `add r1, pc, #8` in libUE4_32bit.so), not
                                // a plain add-immediate: route it to
                                // `arm_add_pc` like the `add rd, pc` /
                                // `add rd, pc, rn` forms. The (rd, rd)
                                // shape follows the two-operand `add rd, pc`
                                // precedent above; the immediate itself is
                                // not representable in `arm_add_pc`'s
                                // (rd, rs) tuple, so a consumer that needs
                                // pc+imm exactly must read the raw bytes.
                                out.arm_add_pc = Some((d_i, d_i));
                            } else {
                                out.add_imm_pair = Some((d_i, s_i, *v as i64));
                            }
                        }
                    }
                }
            }
            for op in &ops {
                if let ArmOperandType::Mem(m) = op.op_type {
                    if m.base().0 == ArmReg::ARM_REG_PC as u16
                        && m.index().0 == 0
                        && out.literal_va.is_none()
                    {
                        let pc_base = if thumb { (va + 4) & !3 } else { va + 8 };
                        let pool_va = (pc_base as i64).wrapping_add(m.disp() as i64) as u64;
                        out.literal_va = Some(pool_va);
                        if id == ArmInsn::ARM_INS_LDR as u32 {
                            if let Some(ArmOperandType::Reg(rd)) = ops.first().map(|o| &o.op_type) {
                                if let Some(idx) = arm_gpr_index(*rd) {
                                    out.arm_ldr_pc = Some((idx, pool_va));
                                }
                            }
                        }
                    }
                    if let Some(base) = arm_gpr_index(m.base()) {
                        let reg_i = ops
                            .first()
                            .and_then(|o| match o.op_type {
                                ArmOperandType::Reg(r) => arm_gpr_index(r),
                                _ => None,
                            })
                            .unwrap_or(13);
                        let idx_i = if m.index().0 != 0 {
                            arm_gpr_index(m.index())
                        } else {
                            None
                        };
                        let is_write = out.mnemonic.starts_with("st");
                        // `ldrd`/`strd` transfer a register pair.
                        let reg2 = if out.mnemonic.starts_with("ldrd")
                            || out.mnemonic.starts_with("strd")
                        {
                            ops.get(1).and_then(|o| match o.op_type {
                                ArmOperandType::Reg(r) => arm_gpr_index(r),
                                _ => None,
                            })
                        } else {
                            None
                        };
                        // Capstone reports the Mem displacement as 0 for
                        // post-index (`[base], #imm`); the writeback
                        // amount is the trailing immediate operand, as on
                        // A64. Pre-index (`]!`) keeps the Mem displacement.
                        let writeback = d.writeback();
                        let pre_index = writeback && out.operands.contains('!');
                        let mut disp = m.disp() as i64;
                        if writeback && !pre_index {
                            if let Some(ArmOperandType::Imm(v)) = ops.last().map(|o| &o.op_type) {
                                disp = *v as i64;
                            }
                        }
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            reg2,
                            base,
                            index: idx_i,
                            disp,
                            is_write,
                            width_bytes: arm_mem_width(&out.mnemonic),
                            writeback,
                            pre_index,
                            extend: 0,
                            shift: 0,
                            fp_reg: None,
                            is_fp: false,
                        });
                    }
                    break;
                }
            }
            // `ldm`/`stm` have no Mem operand in Capstone's ARM detail, so
            // the loop above never fires for them. Build the summary from
            // the register list instead: base from the first operand, the
            // accessed registers from the written (load) / read (store)
            // masks minus the base, 4 bytes per register. `push`/`pop` are
            // skipped — they address below/above SP, not `[base]`, so a
            // `[base]` summary would mis-model the stack.
            if out.mem_op.is_none()
                && (out.mnemonic.starts_with("ldm") || out.mnemonic.starts_with("stm"))
            {
                let is_write = out.mnemonic.starts_with("stm");
                let list_mask: u16 = if is_write {
                    let mut m: u16 = 0;
                    for &reg in detail.regs_read() {
                        if let Some(idx) = arm_gpr_index(reg) {
                            if idx < 16 {
                                m |= 1u16 << idx;
                            }
                        }
                    }
                    m
                } else {
                    written_mask
                };
                let base_i = ops.first().and_then(|o| match o.op_type {
                    ArmOperandType::Reg(r) => arm_gpr_index(r),
                    _ => None,
                });
                if let Some(base) = base_i {
                    // The base itself is in the mask when writeback
                    // (`ldm r0!, …`) updates it; a list that genuinely
                    // contains the base register loses it here (accepted
                    // edge case — the first listed register is what
                    // consumers model).
                    let list = list_mask & !(1u16 << base);
                    let mut regs = (0..16).filter(|b| (list >> b) & 1 == 1);
                    if let Some(first) = regs.next() {
                        out.mem_op = Some(MemOpSummary {
                            reg: first as u8,
                            reg2: regs.next().map(|b| b as u8),
                            base,
                            index: None,
                            disp: 0,
                            is_write,
                            width_bytes: 4,
                            writeback: d.writeback(),
                            pre_index: d.writeback() && out.operands.contains('!'),
                            extend: 0,
                            shift: 0,
                            fp_reg: None,
                            is_fp: false,
                        });
                    }
                }
            }
        }
        ArchDetail::X86Detail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != X86Insn::X86_INS_JMP as u32;
            }
            let ops: Vec<capstone::arch::x86::X86Operand> = d.operands().collect();
            // Register masks from the detail tables, plus the Mem-operand
            // base/index registers (patched in the same way as the A64
            // masks, whose static tables omit them for loads/stores).
            let mut written_mask: u32 = 0;
            let mut read_mask: u32 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = x86_gpr_index(reg) {
                    written_mask |= 1u32 << idx;
                }
            }
            for &reg in detail.regs_read() {
                if let Some(idx) = x86_gpr_index(reg) {
                    read_mask |= 1u32 << idx;
                }
            }
            if out.is_call {
                // System V caller-saved clobber (the A64 side does the
                // same with 0x4007_FFFF): x86-64 rax, rcx, rdx, rsi, rdi,
                // r8-r11; x86-32 eax, ecx, edx.
                written_mask |= if arch == Arch::X86_64 { 0x0FC7 } else { 0x07 };
            }
            for op in &ops {
                match op.op_type {
                    X86OperandType::Imm(v) if is_branch && out.branch_target.is_none() => {
                        out.branch_target = Some(if arch == Arch::X86 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                    X86OperandType::Mem(m) => {
                        if m.base().0 == X86Reg::X86_REG_RIP as u16
                            && m.index().0 == 0
                            && out.literal_va.is_none()
                        {
                            out.literal_va =
                                Some(va.wrapping_add(len as u64).wrapping_add_signed(m.disp()));
                        }
                        if let Some(idx) = x86_gpr_index(m.base()) {
                            read_mask |= 1u32 << idx;
                        }
                        if m.index().0 != 0 {
                            if let Some(idx) = x86_gpr_index(m.index()) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    _ => {}
                }
            }
            out.x86_regs_written = written_mask;
            out.x86_regs_read = read_mask;
            if is_branch && out.branch_target.is_none() && !out.is_ret {
                out.is_indirect_branch = true;
                // From the operand detail, not the operand string: the
                // first Mem operand's base register, else a plain register
                // operand (`call qword ptr [rax]` used to yield None).
                out.indirect_reg = ops.iter().find_map(|op| match op.op_type {
                    X86OperandType::Mem(m) => x86_gpr_index(m.base()),
                    X86OperandType::Reg(r) => x86_gpr_index(r),
                    _ => None,
                });
            }
            if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let X86OperandType::Imm(v) = ops[1].op_type {
                    // `cmp dword ptr [rbp-0x10], 5`: the compared location
                    // is rooted at the Mem base register.
                    let rn_i = match ops[0].op_type {
                        X86OperandType::Reg(r) => x86_gpr_index(r),
                        X86OperandType::Mem(m) => x86_gpr_index(m.base()),
                        _ => None,
                    };
                    if let Some(rn_i) = rn_i {
                        out.cmp_imm = Some((rn_i, v as u64));
                    }
                }
            } else if matches!(out.mnemonic.as_str(), "mov" | "lea") && ops.len() >= 2 {
                if let X86OperandType::Reg(rd) = ops[0].op_type {
                    if let Some(rd_i) = x86_gpr_index(rd) {
                        match ops[1].op_type {
                            X86OperandType::Imm(v) => out.mov_imm = Some((rd_i, v as u64)),
                            X86OperandType::Mem(_)
                                if out.mnemonic == "lea" && out.literal_va.is_some() =>
                            {
                                out.mov_imm = out.literal_va.map(|va_v| (rd_i, va_v));
                            }
                            _ => {}
                        }
                    }
                }
            }
            // Memory operand : base/index/scale/disp plus the
            // operand size as the access width. `shift` carries log2(scale)
            // so the effective index contribution stays `index << shift`,
            // as in `MemOpSummary`'s A64 contract. A missing/non-GPR base
            // (RIP-relative, absolute) is reported as 31, the same
            // "not a GPR" sentinel the A64 side uses for `reg`.
            for op in &ops {
                if let X86OperandType::Mem(m) = op.op_type {
                    let base_i = x86_gpr_index(m.base()).unwrap_or(31);
                    let idx_i = if m.index().0 != 0 {
                        x86_gpr_index(m.index())
                    } else {
                        None
                    };
                    let scale = m.scale();
                    let shift = if scale > 1 {
                        (scale as u32).trailing_zeros()
                    } else {
                        0
                    };
                    let is_write = op.access.map(|a| a.is_writable()).unwrap_or(false);
                    // First accessed register: load destination / store
                    // source — the Reg operand on the other side of the Mem.
                    let reg_i = ops
                        .iter()
                        .find_map(|o| match o.op_type {
                            X86OperandType::Reg(r) => x86_gpr_index(r),
                            _ => None,
                        })
                        .unwrap_or(31);
                    out.mem_op = Some(MemOpSummary {
                        reg: reg_i,
                        reg2: None,
                        base: base_i,
                        index: idx_i,
                        disp: m.disp(),
                        is_write,
                        width_bytes: op.size,
                        writeback: false,
                        pre_index: false,
                        extend: 0,
                        shift,
                        fp_reg: None,
                        is_fp: false,
                    });
                    break;
                }
            }
        }
        ArchDetail::MipsDetail(d) => {
            if !out.is_call {
                out.is_call = id == MipsInsn::MIPS_INS_JAL as u32
                    || id == MipsInsn::MIPS_INS_JALR as u32
                    || id == MipsInsn::MIPS_INS_JALX as u32
                    || id == MipsInsn::MIPS_INS_BAL as u32
                    || id == MipsInsn::MIPS_INS_BGEZAL as u32
                    || id == MipsInsn::MIPS_INS_BLTZAL as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != MipsInsn::MIPS_INS_B as u32
                    && id != MipsInsn::MIPS_INS_J as u32
                    && id != MipsInsn::MIPS_INS_JR as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let MipsOperand::Imm(v) = op {
                        out.branch_target = Some(if arch == Arch::Mips32 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                }
            }
        }
        ArchDetail::PpcDetail(d) => {
            if !out.is_call {
                out.is_call = id == PpcInsn::PPC_INS_BL as u32
                    || id == PpcInsn::PPC_INS_BCL as u32
                    || id == PpcInsn::PPC_INS_BCTRL as u32
                    || id == PpcInsn::PPC_INS_BLRL as u32;
            }
            if !out.is_ret {
                out.is_ret = id == PpcInsn::PPC_INS_BLR as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch =
                    d.bc() != PpcBc::PPC_BC_INVALID || id == PpcInsn::PPC_INS_BC as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let PpcOperand::Imm(v) = op {
                        out.branch_target = Some(if arch == Arch::Ppc32 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                }
            }
        }
        ArchDetail::RiscVDetail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != RiscVInsn::RISCV_INS_JAL as u32
                    && id != RiscVInsn::RISCV_INS_JALR as u32
                    && id != RiscVInsn::RISCV_INS_C_J as u32
                    && id != RiscVInsn::RISCV_INS_C_JR as u32
                    && id != RiscVInsn::RISCV_INS_C_JAL as u32
                    && id != RiscVInsn::RISCV_INS_C_JALR as u32;
            }
            let is_direct_riscv = id == RiscVInsn::RISCV_INS_JAL as u32
                || id == RiscVInsn::RISCV_INS_C_J as u32
                || id == RiscVInsn::RISCV_INS_C_JAL as u32
                || out.is_cond_branch;
            if is_direct_riscv && (is_branch || out.is_call) {
                for op in d.operands() {
                    if let RiscVOperand::Imm(v) = op {
                        out.branch_target = Some(va.wrapping_add_signed(v));
                    }
                }
            }
            let ops: Vec<RiscVOperand> = d.operands().collect();
            if !out.is_ret {
                // `ret` is `jalr x0, 0(ra)`, but Capstone does not put it
                // in the RET group — and without this it would be
                // misclassified as an indirect call (same id/group as
                // `jalr ra, …`). The detail operands carry only rs1, so
                // rd/imm are read from the raw encoding; `c.jr ra` is the
                // compressed form (single rs1 operand).
                if id == RiscVInsn::RISCV_INS_JALR as u32 && len == 4 {
                    let w = if is_le {
                        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
                    } else {
                        u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                    };
                    let rd = (w >> 7) & 0x1F;
                    let rs1 = (w >> 15) & 0x1F;
                    let imm = (((w >> 20) & 0xFFF) as i32) << 20 >> 20;
                    if rd == 0 && rs1 == 1 && imm == 0 {
                        out.is_ret = true;
                        out.is_call = false;
                    }
                } else if id == RiscVInsn::RISCV_INS_C_JR as u32 {
                    if let Some(RiscVOperand::Reg(r)) = ops.first() {
                        if riscv_gpr_index(*r) == Some(1) {
                            out.is_ret = true;
                            out.is_call = false;
                        }
                    }
                }
            }
            // Indirect jumps/calls (`jalr`): the target register comes from
            // the Mem base or the register operand. Note Capstone reports
            // `jalr` with a single operand — the source register (rd is
            // implied) — so there is nothing to skip here.
            // the Mem base or the second register operand.
            if (is_branch || out.is_call) && out.branch_target.is_none() && !out.is_ret {
                out.is_indirect_branch = true;
                out.indirect_reg = ops.iter().find_map(|op| match op {
                    RiscVOperand::Reg(r) => riscv_gpr_index(*r),
                    RiscVOperand::Mem(m) => riscv_gpr_index(m.base()),
                    _ => None,
                });
            }
            // Loads/stores : `lw/sw` and friends, including the
            // compressed `c.lw/c.sw/c.ld/c.sd(+sp)` forms. Width comes from
            // the mnemonic; FP loads/stores (`flw/fld/fsw/fsd`) are not
            // covered — no FP register mapping exists for RISC-V yet.
            if let Some(width) = riscv_mem_width(&out.mnemonic) {
                let is_write = matches!(
                    out.mnemonic.as_str(),
                    "sb" | "sh" | "sw" | "sd" | "c.sw" | "c.sd" | "c.swsp" | "c.sdsp"
                );
                // Two operand shapes: plain `[Reg, Mem]` for normal
                // loads/stores, and `[Reg, Imm, Reg]` for the compressed
                // forms (Capstone splits `c.lw rd, disp(rs1)` instead of
                // using a Mem operand).
                let mem = ops.iter().find_map(|op| match op {
                    RiscVOperand::Mem(m) => Some((m.base(), m.disp())),
                    _ => None,
                });
                let split = match ops.as_slice() {
                    [RiscVOperand::Reg(_), RiscVOperand::Imm(disp), RiscVOperand::Reg(base)] => {
                        Some((*base, *disp))
                    }
                    _ => None,
                };
                let reg_i = ops.first().and_then(|op| match op {
                    RiscVOperand::Reg(r) => riscv_gpr_index(*r),
                    _ => None,
                });
                let addr = mem
                    .or(split)
                    .and_then(|(base, disp)| riscv_gpr_index(base).map(|b| (b, disp)));
                if let (Some((base_i, disp)), Some(reg_i)) = (addr, reg_i) {
                    out.mem_op = Some(MemOpSummary {
                        reg: reg_i,
                        reg2: None,
                        base: base_i,
                        index: None,
                        disp,
                        is_write,
                        width_bytes: width,
                        writeback: false,
                        pre_index: false,
                        extend: 0,
                        shift: 0,
                        fp_reg: None,
                        is_fp: false,
                    });
                }
            }
            // `mv rd, rs` (an `addi` alias Capstone prints as `mv`) and
            // `li rd, imm` (`addi rd, zero, imm`).
            if out.mnemonic == "mv" && ops.len() >= 2 {
                if let (RiscVOperand::Reg(rd), RiscVOperand::Reg(rs)) = (&ops[0], &ops[1]) {
                    if let (Some(d_i), Some(s_i)) = (riscv_gpr_index(*rd), riscv_gpr_index(*rs)) {
                        out.mov_pair = Some((d_i, s_i));
                    }
                }
            } else if out.mnemonic == "addi" && ops.len() >= 3 {
                if let (RiscVOperand::Reg(rd), RiscVOperand::Reg(rs), RiscVOperand::Imm(v)) =
                    (&ops[0], &ops[1], &ops[2])
                {
                    if rs.0 as u32 == RiscVReg::RISCV_REG_ZERO {
                        if let Some(d_i) = riscv_gpr_index(*rd) {
                            out.mov_imm = Some((d_i, *v as u64));
                        }
                    }
                }
            }
        }
        ArchDetail::SparcDetail(d) => {
            if !out.is_call {
                out.is_call = id == SparcInsn::SPARC_INS_CALL as u32
                    || id == SparcInsn::SPARC_INS_JMPL as u32;
            }
            if !out.is_ret {
                out.is_ret =
                    id == SparcInsn::SPARC_INS_RET as u32 || id == SparcInsn::SPARC_INS_RETL as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = !matches!(
                    d.cc(),
                    SparcCC::SPARC_CC_INVALID | SparcCC::SPARC_CC_ICC_A | SparcCC::SPARC_CC_FCC_A
                );
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let SparcOperand::Imm(v) = op {
                        out.branch_target = Some(v as u64);
                    }
                }
            }
        }
        ArchDetail::SysZDetail(d) => {
            if !out.is_call {
                out.is_call = id == SysZInsn::SYSZ_INS_BRAS as u32
                    || id == SysZInsn::SYSZ_INS_BRASL as u32
                    || id == SysZInsn::SYSZ_INS_BASR as u32
                    || id == SysZInsn::SYSZ_INS_BALR as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != SysZInsn::SYSZ_INS_J as u32
                    && id != SysZInsn::SYSZ_INS_JG as u32
                    && id != SysZInsn::SYSZ_INS_B as u32
                    && id != SysZInsn::SYSZ_INS_BR as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let SysZOperand::Imm(v) = op {
                        out.branch_target = Some(v as u64);
                    }
                }
            }
        }
        ArchDetail::ShDetail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id == ShInsn::SH_INS_BF as u32
                    || id == ShInsn::SH_INS_BF_S as u32
                    || id == ShInsn::SH_INS_BT as u32
                    || id == ShInsn::SH_INS_BT_S as u32;
            }
            if is_branch {
                for op in d.operands() {
                    if let ShOperand::Imm(v) = op {
                        out.branch_target = Some(v);
                    }
                }
            }
        }
        ArchDetail::M68kDetail(d) => {
            if !out.is_call {
                out.is_call =
                    id == M68kInsn::M68K_INS_BSR as u32 || id == M68kInsn::M68K_INS_JSR as u32;
            }
            if !out.is_ret {
                out.is_ret = id == M68kInsn::M68K_INS_RTS as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch =
                    id != M68kInsn::M68K_INS_BRA as u32 && id != M68kInsn::M68K_INS_JMP as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    match op {
                        M68kOperand::Displacement(disp) => {
                            out.branch_target =
                                Some(va.wrapping_add(2).wrapping_add_signed(disp.disp as i64));
                        }
                        M68kOperand::Mem(m) => {
                            if let Some(addr) = m.imm() {
                                out.branch_target = Some(addr as u64);
                            }
                        }
                        M68kOperand::Imm(v) => {
                            out.branch_target = Some(v as u64);
                        }
                        _ => {}
                    }
                }
            }
        }
        ArchDetail::BpfDetail(d) => {
            let bpf_jump = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_JUMP as u8);
            out.is_call = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_CALL as u8);
            out.is_ret = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_RETURN as u8);
            if bpf_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != BpfInsn::BPF_INS_JMP as u32;
            }
            if bpf_jump || out.is_call {
                for op in d.operands() {
                    match op {
                        BpfOperand::Off(off) => {
                            out.branch_target = Some(
                                va.wrapping_add(len as u64)
                                    .wrapping_add_signed((off as i16 as i64) * 8),
                            );
                        }
                        BpfOperand::Imm(v) => {
                            out.branch_target = Some(v);
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }

    apply_addr_mask(&mut out, arch, thumb, is_le);
    out
}

fn load_raw_u32(raw: &[u8; 16], is_le: bool) -> u32 {
    if is_le {
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
    } else {
        u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
    }
}

fn load_raw_u16(raw: &[u8; 16], off: usize, is_le: bool) -> u16 {
    if is_le {
        u16::from_le_bytes([raw[off], raw[off + 1]])
    } else {
        u16::from_be_bytes([raw[off], raw[off + 1]])
    }
}

fn mask_bit_ranges(mask: &mut [u8; 16], total_bytes: usize, is_le: bool, ranges: &[(u8, u8)]) {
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

fn apply_addr_mask(out: &mut DecodedInsn, arch: Arch, thumb: bool, is_le: bool) {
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
fn a64_extend_code(ext: Arm64Extender) -> u8 {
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
fn a64_shift_amount(shift: Arm64Shift) -> u32 {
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
fn arm_cc_code(cc: u32) -> Option<u8> {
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
fn arm_mem_width(mnem: &str) -> u8 {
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
fn riscv_mem_width(mnem: &str) -> Option<u8> {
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
fn x86_gpr_index(reg: RegId) -> Option<u8> {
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
fn riscv_gpr_index(reg: RegId) -> Option<u8> {
    let r = reg.0 as u32;
    if (RiscVReg::RISCV_REG_X0..=RiscVReg::RISCV_REG_X31).contains(&r) {
        Some((r - RiscVReg::RISCV_REG_X0) as u8)
    } else {
        None
    }
}

fn a64_mem_width(mnem: &str, first_op: Option<&capstone::arch::arm64::Arm64Operand>) -> u8 {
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
fn a64_reg_width(reg: RegId) -> Option<u8> {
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
fn a64_fp_reg_index(reg: RegId) -> Option<u8> {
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

fn arm_gpr_index(reg: RegId) -> Option<u8> {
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

fn a64_gpr_index(reg: RegId) -> Option<u8> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capstone_decodes_arm64_nop_and_branch() {
        let (mnem, (major, _minor)) = capstone_smoke_arm64_nop().expect("capstone smoke");
        assert_eq!(mnem, "nop");
        assert!(major >= 5);

        let dec = decode_instruction(Arch::AArch64, 0x1004, &0x9400_0003u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "bl");
        assert!(dec.is_call);
        assert!(!dec.is_cond_branch);
        assert_eq!(dec.branch_target, Some(0x1010));
    }

    #[test]
    fn capstone_decodes_x86_64_rip_relative_and_branch() {
        // 0x1000: lea rax, [rip + 0x20] -> 48 8d 05 20 00 00 00 (7 bytes -> 0x1027)
        let lea = [0x48, 0x8D, 0x05, 0x20, 0x00, 0x00, 0x00];
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &lea, true, false);
        assert_eq!(dec.mnemonic, "lea");
        assert_eq!(dec.len, 7);
        assert_eq!(dec.literal_va, Some(0x1027));

        // 0x1000: jne 0x1010 -> 75 0e (2 bytes)
        let jne = [0x75, 0x0E];
        let j = decode_instruction_ex(Arch::X86_64, 0x1000, &jne, true, false);
        assert!(j.is_cond_branch);
        assert!(!j.is_call);
        assert_eq!(j.branch_target, Some(0x1010));
    }

    #[test]
    fn capstone_decodes_arm_thumb_blx_and_fallback() {
        // Thumb-2 BLX 0x1010 from 0x1004: F000 E804
        // In Thumb-2, Align(PC=1008,4) + 8 = 0x1010 -> op1=F000 op2=E804 => bytes 00 F0 04 E8
        let blx = [0x00, 0xF0, 0x04, 0xE8];
        let dec = decode_instruction_ex(Arch::Arm, 0x1004, &blx, true, true);
        assert_eq!(dec.mnemonic, "blx");
        assert!(dec.is_call);
        assert!(dec.toggles_thumb);
        assert_eq!(dec.branch_target, Some(0x1010));

        // Unallocated AArch64 opcode (0x00010000) falls back to 4-byte.inst cleanly.
        let bad = decode_instruction_ex(
            Arch::AArch64,
            0x2000,
            &0x0001_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(bad.mnemonic, ".inst");
        assert_eq!(bad.len, 4);
    }

    #[test]
    fn capstone_decodes_big_endian_mips_and_riscv() {
        // MIPS32 BE: jal 0x00401020 -> (0x0C00_0000 | (0x00401020 >> 2) & 0x03FF_FFFF)
        let jal = 0x0C10_0408u32.to_be_bytes();
        let mips = decode_instruction_ex(Arch::Mips32, 0x0040_1000, &jal, false, false);
        assert_eq!(mips.mnemonic, "jal");
        assert!(mips.is_call);
        assert_eq!(mips.branch_target, Some(0x0040_1020));

        // RISC-V64 LE: jal ra, +16 -> 0x0100_00EF
        let rv_jal = 0x0100_00EFu32.to_le_bytes();
        let rv = decode_instruction_ex(Arch::RiscV64, 0x2000, &rv_jal, true, false);
        assert_eq!(rv.mnemonic, "jal");
        assert!(rv.is_call);
        assert_eq!(rv.branch_target, Some(0x2010));

        // RISC-V64 LE conditional branch: beq a0, zero, +8 -> Capstone pseudo "beqz"
        let rv_beq = 0x0005_0463u32.to_le_bytes();
        let rvb = decode_instruction_ex(Arch::RiscV64, 0x2000, &rv_beq, true, false);
        assert_eq!(rvb.mnemonic, "beqz");
        assert!(rvb.is_cond_branch);
        assert_eq!(rvb.branch_target, Some(0x2008));
    }

    #[test]
    fn a64_mem_regs_read_write_and_writeback() {
        // Observed in libUE4.so:
        // 0x331ab78: ldr x8, [x8, x9, lsl #3]
        let dec = decode_instruction(Arch::AArch64, 0x331ab78, &0xf869_7908u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        assert_eq!(dec.a64_regs_read, (1u32 << 8) | (1u32 << 9));
        assert_eq!(dec.a64_regs_written, 1u32 << 8);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 8);
        assert_eq!(m.base, 8);
        assert_eq!(m.index, Some(9));
        assert_eq!(m.disp, 0);
        assert!(!m.is_write);
        assert_eq!(m.width_bytes, 8);
        assert!(!m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.extend, 0);
        assert_eq!(m.shift, 3);
        assert!(!m.is_fp);

        // 0x331ab1c: str x21, [sp, #-48]!  (pre-index writeback of SP)
        let dec = decode_instruction(Arch::AArch64, 0x331ab1c, &0xf81d_0ff5u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "str");
        assert_eq!(dec.a64_regs_read, (1u32 << 21) | (1u32 << 31));
        assert_eq!(dec.a64_regs_written, 1u32 << 31);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 21);
        assert_eq!(m.base, 31);
        assert_eq!(m.index, None);
        assert_eq!(m.disp, -48);
        assert!(m.is_write);
        assert!(m.writeback);
        assert!(m.pre_index);

        // 0x331aba4: ldr x21, [sp], #48  (post-index: effective address [sp])
        let dec = decode_instruction(Arch::AArch64, 0x331aba4, &0xf843_07f5u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        assert_eq!(dec.a64_regs_written, (1u32 << 21) | (1u32 << 31));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 21);
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 48);
        assert!(m.writeback);
        assert!(!m.pre_index);

        // 0x2e5bbb8: ldp x29, x30, [sp], #272  (post-index pair)
        let dec = decode_instruction(Arch::AArch64, 0x2e5bbb8, &0xa8d1_7bfdu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldp");
        assert_eq!(
            dec.a64_regs_written,
            (1u32 << 29) | (1u32 << 30) | (1u32 << 31)
        );
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 29);
        assert_eq!(m.reg2, Some(30));
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 272);
        assert!(m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.width_bytes, 8);
    }

    #[test]
    fn a64_mem_extend_shift_and_fp_width() {
        // 0x331aacc: ldr w9, [x10, w9, sxtw #2]
        let dec = decode_instruction(Arch::AArch64, 0x331aacc, &0xb869_d949u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 9);
        assert_eq!(m.base, 10);
        assert_eq!(m.index, Some(9));
        assert_eq!(m.extend, 1); // sxtw
        assert_eq!(m.shift, 2);
        assert_eq!(m.width_bytes, 4);
        assert!(!m.is_fp);

        // 0x331aac4: ldr w8, [x10, x8, lsl #2]  (plain lsl: no extend)
        let dec = decode_instruction(Arch::AArch64, 0x331aac4, &0xb868_7948u32.to_le_bytes());
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.base, 10);
        assert_eq!(m.index, Some(8));
        assert_eq!(m.extend, 0);
        assert_eq!(m.shift, 2);
        assert_eq!(m.width_bytes, 4);

        // 0x334d764: str s0, [sp, #16]  (FP scalar: width 4, not 8)
        let dec = decode_instruction(Arch::AArch64, 0x334d764, &0xbd00_13e0u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "str");
        assert_eq!(dec.a64_regs_read, 1u32 << 31);
        assert_eq!(dec.a64_regs_written, 0);
        let m = dec.mem_op.expect("mem_op");
        assert!(m.is_write);
        assert_eq!(m.width_bytes, 4);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));
        assert_eq!(m.reg, 31); // not a GPR: `reg` keeps its GPR meaning
        assert_eq!(m.base, 31);
        assert_eq!(m.disp, 16);

        // 0x2e6fdd0: ldr q7, [x9, #3984]  (128-bit FP load)
        let dec = decode_instruction(Arch::AArch64, 0x2e6fdd0, &0x3dc3_e527u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(7));
        assert_eq!(m.base, 9);
        assert_eq!(m.disp, 3984);

        // Synthetic: ldr q0, [x0]
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3dc0_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        // Synthetic: ldrb w0, [x0] — GPR byte load: width 1 even though the
        // destination register is 32-bit wide (mnemonic suffix wins).
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3940_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldrb");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 1);
        assert!(!m.is_fp);
        assert_eq!(m.reg, 0);

        // Synthetic: ldr b0, [x0] / ldr h0, [x0] — SIMD&FP narrow loads.
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x3d40_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 1);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        let dec = decode_instruction(Arch::AArch64, 0x1000, &0x7d40_0000u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldr");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 2);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));

        // Synthetic: ldp q0, q1, [x0]  (FP pair: reg2 is the FP index)
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xad40_0400u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "ldp");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 16);
        assert!(m.is_fp);
        assert_eq!(m.fp_reg, Some(0));
        assert_eq!(m.reg2, Some(1));
    }

    #[test]
    fn a64_adds_subs_cmn_imm_pairs() {
        // adds x0, x1, #3
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xb100_0c20u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "adds");
        assert_eq!(dec.add_imm_pair, Some((0, 1, 3)));

        // subs x0, x1, #5
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xf100_1420u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "subs");
        assert_eq!(dec.sub_imm_pair, Some((0, 1, 5)));

        // cmn x2, #7  -> cmp against -7 (ADDS xzr, x2, #7)
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xb100_1c5fu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "cmn");
        assert_eq!(dec.cmp_imm, Some((2, (-7i64) as u64)));

        // plain cmp still works: cmp x3, #9
        let dec = decode_instruction(Arch::AArch64, 0x1000, &0xf100_247fu32.to_le_bytes());
        assert_eq!(dec.mnemonic, "cmp");
        assert_eq!(dec.cmp_imm, Some((3, 9)));
    }

    #[test]
    fn arm_it_block_condition_preserved() {
        // Thumb: `it eq` (BF08) then `moveq r0, r1` (4608). Streamed, the
        // `it` itself is unconditional and the `mov` keeps cond EQ (0).
        let bytes: [u8; 4] = [0x08, 0xBF, 0x08, 0x46];
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "it");
        assert_eq!(got[0].1, None);
        assert_eq!(got[1].0, "moveq");
        assert_eq!(got[1].1, Some(0)); // EQ

        // `ite eq` (BF0A): first insn EQ, second the inverse NE (1).
        let bytes: [u8; 6] = [0x0A, 0xBF, 0x08, 0x46, 0x1A, 0x46];
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 3);
        assert_eq!(got[1], ("moveq".to_string(), Some(0)));
        assert_eq!(got[2], ("movne".to_string(), Some(1)));

        // The instruction after the block is unconditional again, and a
        // plain Thumb branch keeps the condition from its own encoding.
        let bytes: [u8; 6] = [0x08, 0xBF, 0x08, 0x46, 0x08, 0x46];
        let mut conds: Vec<Option<u8>> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &bytes, 0x1000, |d| {
            conds.push(d.cond);
            true
        });
        assert_eq!(conds, vec![None, Some(0), None]);

        // A lone `moveq` decoded on its own has no IT context: each
        // `decode_instruction_ex` call starts with a fresh IT state (and
        // Capstone's `d.cc()` does not reflect IT blocks in this build),
        // so it reports no condition — IT blocks are only tracked across
        // `scan_instructions`.
        let mov = decode_instruction_ex(Arch::Arm, 0x1002, &[0x08, 0x46], true, true);
        assert_eq!(mov.mnemonic, "mov");
        assert_eq!(mov.cond, None);

        // A32 conditions come from the encoding itself: `moveq r0, r1`.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0x01A0_0001u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "moveq");
        assert_eq!(dec.cond, Some(0));
        assert!(!dec.is_cond_branch);
        // `b.eq +8` is a conditional branch; plain `b +8` is not.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0x0A00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "beq");
        assert_eq!(dec.cond, Some(0));
        assert!(dec.is_cond_branch);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEA00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.cond, None);
        assert!(!dec.is_cond_branch);
    }

    #[test]
    fn arm_thumb_mode_toggle_branches() {
        // `bx Rm` (any register) can switch mode.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF1Eu32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "bx");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF12u32.to_le_bytes(),
            true,
            false,
        );
        assert!(dec.toggles_thumb);
        // `blx Rm` (register form — no immediate target).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE12F_FF32u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "blx");
        assert!(dec.toggles_thumb);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(2));
        // `pop {r4, pc}` (A32) and Thumb `pop {r3, pc}` (0xBD08).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE8BD_8010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(Arch::Arm, 0x1000, &[0x08, 0xBD], true, true);
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);
        // `ldm r0, {r1, pc}` also returns through PC.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE890_8002u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldm");
        assert!(dec.toggles_thumb);
        // `ldr pc, [r0]` and `mov pc, r0` write PC.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE590_F000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldr");
        assert!(dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1A0_F000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "mov");
        assert!(dec.toggles_thumb);
        // Direct immediate branches stay in the same mode (and still list
        // PC in `regs_write`, which is why the rule is not "writes PC").
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEA00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert!(!dec.toggles_thumb);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xEB00_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert!(!dec.toggles_thumb);
    }

    #[test]
    fn arm_add_pc_imm_form() {
        // `add r1, pc, #8` -> arm_add_pc, NOT add_imm_pair.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE28F_1008u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "add");
        assert_eq!(dec.arm_add_pc, Some((1, 1)));
        assert_eq!(dec.add_imm_pair, None);
        // Plain `add r1, r2, #8` stays an add-immediate pair.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE282_1008u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.add_imm_pair, Some((1, 2, 8)));
        assert_eq!(dec.arm_add_pc, None);
        // `add r1, pc, r2` (register form) is still arm_add_pc.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE08F_1002u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.arm_add_pc, Some((1, 2)));
    }

    #[test]
    fn arm_mem_op_widths_and_writeback() {
        // `ldrb`/`strb` = 1, `ldrh`/`strh` = 2 (was hardcoded 4).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE5D1_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrb");
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 1);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1D1_00B0u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrh");
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 2);
        // `ldrd`/`strd` = 8 with the second register in `reg2`.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1C2_00D0u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldrd");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 8);
        assert_eq!(m.reg, 0);
        assert_eq!(m.reg2, Some(1));
        assert_eq!(m.base, 2);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE1C2_00F8u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "strd");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.width_bytes, 8);
        assert_eq!(m.reg2, Some(1));
        assert_eq!(m.disp, 8);
        assert!(m.is_write);
        // Writeback: pre-index keeps the Mem displacement, post-index
        // reports the trailing immediate as the writeback amount.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE5B1_0004u32.to_le_bytes(),
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert!(m.writeback);
        assert!(m.pre_index);
        assert_eq!(m.disp, 4);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE491_0004u32.to_le_bytes(),
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert!(m.writeback);
        assert!(!m.pre_index);
        assert_eq!(m.disp, 4);
        // `ldm`/`stm` (no Mem operand in Capstone): 4 bytes per register,
        // first two listed registers in reg/reg2.
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE890_0006u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "ldm");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.reg2, m.base, m.width_bytes), (1, Some(2), 0, 4));
        assert!(!m.is_write);
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE880_0006u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "stm");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.reg2, m.base, m.width_bytes), (1, Some(2), 0, 4));
        assert!(m.is_write);
        // `push`/`pop` are deliberately left without mem_op (stack
        // addressing, not `[base]`).
        let dec = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE92D_4010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "push");
        assert_eq!(dec.mem_op, None);
    }

    #[test]
    fn x86_mem_indirect_and_cmp() {
        // `call qword ptr [rax]`: indirect via the Mem base (was None).
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0xFF, 0x10], true, false);
        assert_eq!(dec.mnemonic, "call");
        assert!(dec.is_call);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(0));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.width_bytes), (31, 0, 8));
        assert!(!m.is_write);
        // `cmp dword ptr [rbp-0x10], 5`: cmp_imm rooted at rbp (was None).
        let dec =
            decode_instruction_ex(Arch::X86_64, 0x1000, &[0x83, 0x7D, 0xF0, 0x05], true, false);
        assert_eq!(dec.mnemonic, "cmp");
        assert_eq!(dec.cmp_imm, Some((5, 5)));
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.base, m.disp, m.width_bytes), (5, -16, 4));
        assert!(!m.is_write);
        // Scaled index: `mov rax, [rbx+rcx*4+0x10]`.
        let dec = decode_instruction_ex(
            Arch::X86_64,
            0x1000,
            &[0x48, 0x8B, 0x44, 0x8B, 0x10],
            true,
            false,
        );
        let m = dec.mem_op.expect("mem_op");
        assert_eq!(m.reg, 0);
        assert_eq!(m.base, 3);
        assert_eq!(m.index, Some(1));
        assert_eq!(m.shift, 2); // scale 4
        assert_eq!(m.disp, 0x10);
        assert_eq!(m.width_bytes, 8);
        assert_eq!(dec.x86_regs_read, (1u32 << 3) | (1u32 << 1));
        assert_eq!(dec.x86_regs_written, 1u32 << 0);
        // Store: `mov [rax], rcx`.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x48, 0x89, 0x08], true, false);
        let m = dec.mem_op.expect("mem_op");
        assert!(m.is_write);
        assert_eq!(m.reg, 1);
        assert_eq!(m.base, 0);
        assert_eq!(m.width_bytes, 8);
        // Register masks: `mov rax, rbx` reads rbx, writes rax.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x48, 0x89, 0xD8], true, false);
        assert_eq!(dec.x86_regs_written, 1u32 << 0);
        assert_eq!(dec.x86_regs_read, 1u32 << 3);
        // `cmp eax, 5` still works through the detail path.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0x83, 0xF8, 0x05], true, false);
        assert_eq!(dec.cmp_imm, Some((0, 5)));
        // `call rax` clobbers the System V caller-saved registers.
        let dec = decode_instruction_ex(Arch::X86_64, 0x1000, &[0xFF, 0xD0], true, false);
        assert!(dec.is_call);
        assert_eq!(dec.indirect_reg, Some(0));
        assert_eq!(dec.x86_regs_written & 0x0FC7, 0x0FC7);
        assert_eq!(dec.x86_regs_read & 1, 1);
    }

    #[test]
    fn addr_mask_clears_address_immediates() {
        // `bl` imm26: bytes 0..2 cleared, byte 3 keeps only the opcode bits.
        let bl = decode_instruction(Arch::AArch64, 0x1000, &0x9400_0001u32.to_le_bytes());
        assert_eq!(bl.mnemonic, "bl");
        assert_eq!(bl.addr_mask[0], 0x00);
        assert_eq!(bl.addr_mask[1], 0x00);
        assert_eq!(bl.addr_mask[2], 0x00);
        assert_eq!(bl.addr_mask[3], 0xFC);
        // `adrp x0, page`: immlo/immhi cleared, opcode kept.
        let adrp = decode_instruction(Arch::AArch64, 0x1000, &0x9000_0000u32.to_le_bytes());
        assert_eq!(adrp.mnemonic, "adrp");
        assert_eq!(adrp.addr_mask[0], 0x1F);
        assert_eq!(adrp.addr_mask[1], 0x00);
        assert_eq!(adrp.addr_mask[2], 0x00);
        assert_eq!(adrp.addr_mask[3], 0x9F);
        // `nop`: nothing masked.
        let nop = decode_instruction(Arch::AArch64, 0x1000, &0xD503_201Fu32.to_le_bytes());
        assert_eq!(nop.addr_mask[0], 0xFF);
        assert_eq!(nop.addr_mask[3], 0xFF);
        // A32 `bl`: imm24 cleared.
        let bl32 = decode_instruction(Arch::Arm, 0x1000, &0xEB00_0001u32.to_le_bytes());
        assert_eq!(bl32.addr_mask[0], 0x00);
        assert_eq!(bl32.addr_mask[1], 0x00);
        assert_eq!(bl32.addr_mask[2], 0x00);
        assert_eq!(bl32.addr_mask[3], 0xFF);
        // Thumb `b`: imm11 cleared.
        let bt = decode_instruction_ex(Arch::Arm, 0x1000, &0xE001u16.to_le_bytes(), true, true);
        assert_eq!(bt.addr_mask[0], 0x00);
        assert_eq!(bt.addr_mask[1], 0xF8);
    }

    #[test]
    fn decode_failure_flagged() {
        // Garbage AArch64 bytes fall back to `.inst` and are marked.
        let bad = decode_instruction_ex(
            Arch::AArch64,
            0x2000,
            &0x0001_0000u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(bad.mnemonic, ".inst");
        assert!(bad.decode_failed);
        assert!(!bad.is_call && !bad.is_jump && !bad.is_ret);
        // `Arch::Unknown` has no engine: same fallback, also marked.
        let unk = decode_instruction_ex(
            Arch::Unknown(0x9999),
            0x2000,
            &[0x00, 0x00, 0x00, 0x00],
            true,
            false,
        );
        assert_eq!(unk.mnemonic, ".inst");
        assert!(unk.decode_failed);
        // A valid instruction is not marked.
        let dec = decode_instruction(Arch::AArch64, 0x1004, &0x9400_0003u32.to_le_bytes());
        assert_eq!(dec.mnemonic, "bl");
        assert!(!dec.decode_failed);
        // A deliberate data item is not a failure.
        let item = DecodedInsn::data_item(0x2000, &[0x00, 0x00, 0x00, 0x00], true, 4);
        assert_eq!(item.mnemonic, ".word");
        assert!(!item.decode_failed);
    }

    #[test]
    fn riscv_mem_mov_and_jalr() {
        // `lw a0, 8(a1)`: mem_op from the Mem operand.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0085_A503u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "lw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        assert!(!m.is_write);
        // `sw a0, 8(a1)`: store form.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x00A5_A423u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "sw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        assert!(m.is_write);
        // `lb` is a 1-byte load.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_8503u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mem_op.expect("mem_op").width_bytes, 1);
        // Compressed `c.lw a0, 8(a1)` (0x4588).
        let dec = decode_instruction_ex(Arch::RiscV64, 0x2000, &[0x88, 0x45], true, false);
        assert_eq!(dec.mnemonic, "c.lw");
        let m = dec.mem_op.expect("mem_op");
        assert_eq!((m.reg, m.base, m.disp, m.width_bytes), (10, 11, 8, 4));
        // `mv a0, a1` and `li a0, 5` (addi alias / addi rd, zero, imm).
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_8513u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "mv");
        assert_eq!(dec.mov_pair, Some((10, 11)));
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0050_0513u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mov_imm, Some((10, 5)));
        // `jalr ra, 0(a1)`: indirect call through a1.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0005_80E7u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(dec.mnemonic, "jalr");
        assert!(dec.is_call);
        assert!(dec.is_indirect_branch);
        assert_eq!(dec.indirect_reg, Some(11));
        // `ret` (jalr x0, 0(ra)) is a return, not an indirect call.
        let dec = decode_instruction_ex(
            Arch::RiscV64,
            0x2000,
            &0x0000_8067u32.to_le_bytes(),
            true,
            false,
        );
        assert!(dec.is_ret);
        assert!(!dec.is_indirect_branch);
    }

    #[test]
    fn fixture_arm32_it_block_pop_and_add_pc() {
        // From libUE4_32bit.so (ELF 32-bit ARM, SHA256
        // 83005440…): real Thumb IT block, real `pop {…, pc}`, real
        // `add rd, pc, #imm` — VAs verified against
        // arm-linux-gnueabihf-objdump first.
        let path = "/home/hatch/workspace/fixtures/libUE4_32bit.so";
        let fixture = std::fs::read(path)
            .ok()
            .and_then(|data| Some((crate::binary::elf::ElfBinary::parse(&data).ok()?, data)));
        let bytes_or_default = |va: u64, expected: &[u8]| -> Vec<u8> {
            if let Some((elf, data)) = &fixture {
                let off = elf.va_to_offset(va).expect("va in file");
                let actual = &data[off..off + expected.len()];
                assert_eq!(actual, expected);
            }
            expected.to_vec()
        };

        // 0x49564cc: `it ne` (bf18) + `movne r4, #1` (2401).
        let seq = bytes_or_default(0x49564CC, &[0x18, 0xBF, 0x01, 0x24]);
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &seq, 0x49564CC, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("it".to_string(), None));
        assert_eq!(got[1], ("movne".to_string(), Some(1))); // NE
                                                            // 0x4957cf6: `it ge` (bfa8) + `movge.w r5, #1024` (f44f 6580).
        let seq = bytes_or_default(0x4957CF6, &[0xA8, 0xBF, 0x4F, 0xF4, 0x80, 0x65]);
        let mut got: Vec<(String, Option<u8>)> = Vec::new();
        scan_instructions(Arch::Arm, true, true, &seq, 0x4957CF6, |d| {
            got.push((d.mnemonic.clone(), d.cond));
            true
        });
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("it".to_string(), None));
        assert_eq!(got[1], ("movge.w".to_string(), Some(10))); // GE

        // 0x23e517c: `pop {r4, r5, r6, r7, r8, r9, sl, fp, pc}`.
        let pop = bytes_or_default(0x23E517C, &[0xF0, 0x8F, 0xBD, 0xE8]);
        let dec = decode_instruction_ex(Arch::Arm, 0x23E517C, &pop, true, false);
        assert_eq!(dec.mnemonic, "pop");
        assert!(dec.toggles_thumb);

        // 0x2592d38: `add r1, pc, #8` (switch-table base).
        let add = bytes_or_default(0x2592D38, &[0x08, 0x10, 0x8F, 0xE2]);
        let dec = decode_instruction_ex(Arch::Arm, 0x2592D38, &add, true, false);
        assert_eq!(dec.mnemonic, "add");
        assert_eq!(dec.arm_add_pc, Some((1, 1)));
        assert_eq!(dec.add_imm_pair, None);
    }

    #[test]
    fn capstone_decodes_arm_x86_and_ppc_handwritten_sequences() {
        // ARM32 A32: push {r4, lr}; bl +0x10 (from 0x1004 -> 0x1004 + 8 + 4 = 0x1010); bx lr
        let a32_push = decode_instruction_ex(
            Arch::Arm,
            0x1000,
            &0xE92D_4010u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_push.mnemonic, "push");
        assert_eq!(a32_push.len, 4);

        let a32_bl = decode_instruction_ex(
            Arch::Arm,
            0x1004,
            &0xEB00_0001u32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_bl.mnemonic, "bl");
        assert!(a32_bl.is_call);
        assert_eq!(a32_bl.branch_target, Some(0x1010));

        let a32_bx = decode_instruction_ex(
            Arch::Arm,
            0x1008,
            &0xE12F_FF1Eu32.to_le_bytes(),
            true,
            false,
        );
        assert_eq!(a32_bx.mnemonic, "bx");

        // Thumb-2: push {r4, lr} (0xB510) + b.w +0x10
        let t_push = decode_instruction_ex(Arch::Arm, 0x1000, &0xB510u16.to_le_bytes(), true, true);
        assert_eq!(t_push.mnemonic, "push");
        assert_eq!(t_push.len, 2);

        // x86 (32-bit): push ebp (55); call +5 from 0x1000 (e8 05 00 00 00 -> 0x100A); ret (c3)
        let x86_push = decode_instruction_ex(Arch::X86, 0x1000, &[0x55], true, false);
        assert_eq!(x86_push.mnemonic, "push");
        assert_eq!(x86_push.len, 1);

        let x86_call = decode_instruction_ex(
            Arch::X86,
            0x1000,
            &[0xE8, 0x05, 0x00, 0x00, 0x00],
            true,
            false,
        );
        assert_eq!(x86_call.mnemonic, "call");
        assert!(x86_call.is_call);
        assert_eq!(x86_call.len, 5);
        assert_eq!(x86_call.branch_target, Some(0x100A));

        let x86_ret = decode_instruction_ex(Arch::X86, 0x1005, &[0xC3], true, false);
        assert_eq!(x86_ret.mnemonic, "ret");
        assert!(x86_ret.is_ret);

        // PowerPC64 BE: mflr r0 (0x7C0802A6); bl 0x1010 (0x48000011 at 0x1000); blr (0x4E800020)
        let ppc_mflr = decode_instruction_ex(
            Arch::Ppc64,
            0x1000,
            &0x7C08_02A6u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_mflr.mnemonic, "mflr");

        let ppc_bl = decode_instruction_ex(
            Arch::Ppc64,
            0x1000,
            &0x4800_0011u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_bl.mnemonic, "bl");
        assert!(ppc_bl.is_call);
        assert_eq!(ppc_bl.branch_target, Some(0x1010));

        let ppc_blr = decode_instruction_ex(
            Arch::Ppc64,
            0x1004,
            &0x4E80_0020u32.to_be_bytes(),
            false,
            false,
        );
        assert_eq!(ppc_blr.mnemonic, "blr");
        assert!(ppc_blr.is_ret);
    }
}
