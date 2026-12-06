//! Multi-architecture instruction decoder powered by Capstone.

use crate::binary::elf::Arch;
use capstone::arch::arm::{ArmCC, ArmInsn, ArmOperandType, ArmReg};
use capstone::arch::arm64::{Arm64CC, Arm64Insn, Arm64OperandType, Arm64Reg, Arm64Shift};
use capstone::arch::bpf::{BpfInsn, BpfInsnGroup, BpfOperand};
use capstone::arch::m68k::{M68kInsn, M68kOperand};
use capstone::arch::mips::{MipsInsn, MipsOperand};
use capstone::arch::ppc::{PpcBc, PpcInsn, PpcOperand};
use capstone::arch::riscv::{RiscVInsn, RiscVOperand};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemOpSummary {
    pub reg: u8,
    pub base: u8,
    pub index: Option<u8>,
    pub disp: i64,
    pub is_write: bool,
    pub width_bytes: u8,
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
    pub literal_va: Option<u64>,
    pub arm_regs_written: u16,
    pub arm_ldr_pc: Option<(u8, u64)>,
    pub arm_add_pc: Option<(u8, u8)>,
    pub arm_movw: Option<(u8, u16)>,
    pub arm_movt: Option<(u8, u16)>,
}

impl DecodedInsn {
    pub fn raw_hex(&self) -> String {
        let mut s = String::with_capacity(self.len as usize * 3);
        for i in 0..self.len as usize {
            if i > 0 {
                s.push(' ');
            }
            let _ = write!(&mut s, "{:02X}", self.raw[i]);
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
            literal_va: None,
            arm_regs_written: 0,
            arm_ldr_pc: None,
            arm_add_pc: None,
            arm_movw: None,
            arm_movt: None,
        }
    }

    pub fn data_item(va: u64, bytes: &[u8], is_le: bool, max_bytes: usize) -> Self {
        let avail = bytes.len().min(max_bytes);
        let step = if avail >= 4 && (va % 4) == 0 {
            4
        } else if avail >= 2 && (va % 2) == 0 {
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
            literal_va: None,
            arm_regs_written: 0,
            arm_ldr_pc: None,
            arm_add_pc: None,
            arm_movw: None,
            arm_movt: None,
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

fn format_raw_directive(slice: &[u8], is_le: bool, is_code_fallback: bool) -> (&'static str, String) {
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
    let endian = if key.is_le { Endian::Little } else { Endian::Big };
    let res = match key.arch {
        Arch::AArch64 => Capstone::new_raw(CsArch::ARM64, CsMode::Arm, NO_EXTRA_MODE, Some(endian)),
        Arch::Arm => {
            let mode = if key.thumb { CsMode::Thumb } else { CsMode::Arm };
            Capstone::new_raw(CsArch::ARM, mode, [ExtraMode::V8].into_iter(), Some(endian))
        }
        Arch::X86 => Capstone::new_raw(CsArch::X86, CsMode::Mode32, NO_EXTRA_MODE, Some(Endian::Little)),
        Arch::X86_64 => {
            Capstone::new_raw(CsArch::X86, CsMode::Mode64, NO_EXTRA_MODE, Some(Endian::Little))
        }
        Arch::Mips32 => Capstone::new_raw(CsArch::MIPS, CsMode::Mips32, NO_EXTRA_MODE, Some(endian)),
        Arch::Mips64 => Capstone::new_raw(CsArch::MIPS, CsMode::Mips64, NO_EXTRA_MODE, Some(endian)),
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
        Arch::Sparc => {
            Capstone::new_raw(CsArch::SPARC, CsMode::Default, NO_EXTRA_MODE, Some(Endian::Big))
        }
        Arch::Sparc64 => {
            Capstone::new_raw(CsArch::SPARC, CsMode::V9, NO_EXTRA_MODE, Some(Endian::Big))
        }
        Arch::SystemZ => {
            Capstone::new_raw(CsArch::SYSZ, CsMode::Default, NO_EXTRA_MODE, Some(Endian::Big))
        }
        Arch::SuperH => Capstone::new_raw(CsArch::SH, CsMode::Sh4a, NO_EXTRA_MODE, Some(endian)),
        Arch::M68k => {
            Capstone::new_raw(CsArch::M68K, CsMode::M68k040, NO_EXTRA_MODE, Some(Endian::Big))
        }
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
        if !map.contains_key(&key) {
            map.insert(key, build_capstone(key).map(Rc::new));
        }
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
            let step = arch_fallback_step(arch, thumb).min(bytes.len() - off).max(1);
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
            w == 0x7C08_02A6
                || (w & 0xFFFF_8000) == 0x9421_8000
                || (w & 0xFFFF_8003) == 0xF821_8001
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
        extract_decoded(cs, arch, insn, thumb)
    })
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
        loop {
            while let Some(insn) = iter.next() {
                let dec = extract_decoded(cs, arch, &insn, thumb);
                if !on_insn(&dec) {
                    return;
                }
            }
            let off = (iter.addr().saturating_sub(start_va)) as usize;
            if off >= bytes.len() {
                break;
            }
            let step = arch_fallback_step(arch, thumb).min(bytes.len() - off).max(1);
            let next_off = off + step;
            if next_off >= bytes.len() {
                break;
            }
            iter.reset(&bytes[next_off..], start_va.wrapping_add(next_off as u64));
        }
    });
}

fn extract_decoded(cs: &Capstone, arch: Arch, insn: &capstone::Insn<'_>, thumb: bool) -> DecodedInsn {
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
        literal_va: None,
        arm_regs_written: 0,
        arm_ldr_pc: None,
        arm_add_pc: None,
        arm_movw: None,
        arm_movt: None,
    };

    let Ok(detail) = cs.insn_detail(insn) else {
        return out;
    };
    let groups = detail.groups();
    out.is_call = groups.iter().any(|g| g.0 == InsnGroupType::CS_GRP_CALL as u8);
    out.is_ret = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_RET as u8 || g.0 == InsnGroupType::CS_GRP_IRET as u8);
    let is_jump = groups.iter().any(|g| g.0 == InsnGroupType::CS_GRP_JUMP as u8);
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
            let ops: Vec<capstone::arch::arm64::Arm64Operand> = d.operands().collect();
            for op in &ops {
                if op.access.map(|a| a.is_writable()).unwrap_or(false) {
                    if let Arm64OperandType::Reg(r) = op.op_type {
                        if let Some(idx) = a64_gpr_index(r) {
                            if idx < 32 {
                                written_mask |= 1u32 << idx;
                            }
                        }
                    }
                }
                if op.access.map(|a| a.is_readable()).unwrap_or(false) {
                    if let Arm64OperandType::Reg(r) = op.op_type {
                        if let Some(idx) = a64_gpr_index(r) {
                            if idx < 32 {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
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
            } else if id == Arm64Insn::ARM64_INS_ADD as u32 && ops.len() >= 3 {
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
                }
            } else if out.mnemonic == "sub" && ops.len() >= 3 {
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
                        if let (Some(rd_i), Some(rn_i)) = (a64_gpr_index(*rd), a64_gpr_index(*rn)) {
                            out.mov_pair = Some((rd_i, rn_i));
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
            } else if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let (Arm64OperandType::Reg(rn), Arm64OperandType::Imm(v)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rn_i) = a64_gpr_index(*rn) {
                        out.cmp_imm = Some((rn_i, *v as u64));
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
                        let reg_i = ops
                            .first()
                            .and_then(|o| match o.op_type {
                                Arm64OperandType::Reg(r) => a64_gpr_index(r),
                                _ => None,
                            })
                            .unwrap_or(31);
                        let idx_i = if m.index().0 != 0 {
                            a64_gpr_index(m.index())
                        } else {
                            None
                        };
                        let is_write = out.mnemonic.starts_with("st");
                        let width_bytes = a64_mem_width(&out.mnemonic, ops.first());
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            base,
                            index: idx_i,
                            disp: m.disp() as i64,
                            is_write,
                            width_bytes,
                        });
                    }
                    break;
                }
            }
            if out.literal_va.is_none()
                && out.mnemonic.starts_with("ldr")
                && ops.len() == 2
            {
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
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r2)) {
                                out.arm_add_pc = Some((d_i, s_i));
                            }
                        } else if r2.0 == pc {
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r1)) {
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
                            out.add_imm_pair = Some((d_i, s_i, *v as i64));
                        }
                    }
                }
            }
            for op in &ops {
                if let ArmOperandType::Mem(m) = op.op_type {
                    if m.base().0 == ArmReg::ARM_REG_PC as u16 && m.index().0 == 0 && out.literal_va.is_none() {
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
                        let idx_i = if m.index().0 != 0 { arm_gpr_index(m.index()) } else { None };
                        let is_write = out.mnemonic.starts_with("st");
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            base,
                            index: idx_i,
                            disp: m.disp() as i64,
                            is_write,
                            width_bytes: 4,
                        });
                    }
                    break;
                }
            }
        }
        ArchDetail::X86Detail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != X86Insn::X86_INS_JMP as u32;
            }
            let ops: Vec<capstone::arch::x86::X86Operand> = d.operands().collect();
            for op in &ops {
                match op.op_type {
                    X86OperandType::Imm(v) if is_branch && out.branch_target.is_none() => {
                        out.branch_target = Some(if arch == Arch::X86 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                    X86OperandType::Mem(m)
                        if m.base().0 == X86Reg::X86_REG_RIP as u16
                            && m.index().0 == 0
                            && out.literal_va.is_none() =>
                    {
                        out.literal_va =
                            Some(va.wrapping_add(len as u64).wrapping_add_signed(m.disp()));
                    }
                    _ => {}
                }
            }
            if is_branch && out.branch_target.is_none() && !out.is_ret {
                out.is_indirect_branch = true;
                out.indirect_reg = x86_first_reg_index(&out.operands);
            }
            if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let X86OperandType::Imm(v) = ops[1].op_type {
                    if let Some(rn_i) = x86_first_reg_index(&out.operands) {
                        out.cmp_imm = Some((rn_i, v as u64));
                    }
                }
            } else if matches!(out.mnemonic.as_str(), "mov" | "lea") && ops.len() >= 2 {
                if let Some(rd_i) = x86_first_reg_index(&out.operands) {
                    match ops[1].op_type {
                        X86OperandType::Imm(v) => out.mov_imm = Some((rd_i, v as u64)),
                        X86OperandType::Mem(_) if out.mnemonic == "lea" && out.literal_va.is_some() => {
                            out.mov_imm = out.literal_va.map(|va_v| (rd_i, va_v));
                        }
                        _ => {}
                    }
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
        }
        ArchDetail::SparcDetail(d) => {
            if !out.is_call {
                out.is_call = id == SparcInsn::SPARC_INS_CALL as u32
                    || id == SparcInsn::SPARC_INS_JMPL as u32;
            }
            if !out.is_ret {
                out.is_ret = id == SparcInsn::SPARC_INS_RET as u32
                    || id == SparcInsn::SPARC_INS_RETL as u32;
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
                out.is_call = id == M68kInsn::M68K_INS_BSR as u32
                    || id == M68kInsn::M68K_INS_JSR as u32;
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
            let bpf_jump = groups.iter().any(|g| g.0 == BpfInsnGroup::BPF_GRP_JUMP as u8);
            out.is_call = groups.iter().any(|g| g.0 == BpfInsnGroup::BPF_GRP_CALL as u8);
            out.is_ret = groups.iter().any(|g| g.0 == BpfInsnGroup::BPF_GRP_RETURN as u8);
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

    out
}

fn a64_mem_width(
    mnem: &str,
    first_op: Option<&capstone::arch::arm64::Arm64Operand>,
) -> u8 {
    if mnem.ends_with('b') {
        1
    } else if mnem.ends_with('h') {
        2
    } else if mnem == "ldrsw" {
        4
    } else if let Some(op) = first_op {
        if let Arm64OperandType::Reg(r) = op.op_type {
            let rv = r.0 as u32;
            if (Arm64Reg::ARM64_REG_W0..=Arm64Reg::ARM64_REG_W30).contains(&rv) {
                return 4;
            }
        }
        8
    } else {
        8
    }
}

fn x86_first_reg_index(operands: &str) -> Option<u8> {
    let tok = operands.split(',').next()?.trim();
    match tok {
        "rax" | "eax" => Some(0),
        "rcx" | "ecx" => Some(1),
        "rdx" | "edx" => Some(2),
        "rbx" | "ebx" => Some(3),
        "rsp" | "esp" => Some(4),
        "rbp" | "ebp" => Some(5),
        "rsi" | "esi" => Some(6),
        "rdi" | "edi" => Some(7),
        "r8" | "r8d" => Some(8),
        "r9" | "r9d" => Some(9),
        "r10" | "r10d" => Some(10),
        "r11" | "r11d" => Some(11),
        "r12" | "r12d" => Some(12),
        "r13" | "r13d" => Some(13),
        "r14" | "r14d" => Some(14),
        "r15" | "r15d" => Some(15),
        _ => None,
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

        // Unallocated AArch64 opcode (0x00010000) falls back to 4-byte .inst cleanly.
        let bad = decode_instruction_ex(Arch::AArch64, 0x2000, &0x0001_0000u32.to_le_bytes(), true, false);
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
    fn capstone_decodes_arm_x86_and_ppc_handwritten_sequences() {
        // ARM32 A32: push {r4, lr}; bl +0x10 (from 0x1004 -> 0x1004 + 8 + 4 = 0x1010); bx lr
        let a32_push = decode_instruction_ex(Arch::Arm, 0x1000, &0xE92D_4010u32.to_le_bytes(), true, false);
        assert_eq!(a32_push.mnemonic, "push");
        assert_eq!(a32_push.len, 4);

        let a32_bl = decode_instruction_ex(Arch::Arm, 0x1004, &0xEB00_0001u32.to_le_bytes(), true, false);
        assert_eq!(a32_bl.mnemonic, "bl");
        assert!(a32_bl.is_call);
        assert_eq!(a32_bl.branch_target, Some(0x1010));

        let a32_bx = decode_instruction_ex(Arch::Arm, 0x1008, &0xE12F_FF1Eu32.to_le_bytes(), true, false);
        assert_eq!(a32_bx.mnemonic, "bx");

        // Thumb-2: push {r4, lr} (0xB510) + b.w +0x10
        let t_push = decode_instruction_ex(Arch::Arm, 0x1000, &0xB510u16.to_le_bytes(), true, true);
        assert_eq!(t_push.mnemonic, "push");
        assert_eq!(t_push.len, 2);

        // x86 (32-bit): push ebp (55); call +5 from 0x1000 (e8 05 00 00 00 -> 0x100A); ret (c3)
        let x86_push = decode_instruction_ex(Arch::X86, 0x1000, &[0x55], true, false);
        assert_eq!(x86_push.mnemonic, "push");
        assert_eq!(x86_push.len, 1);

        let x86_call = decode_instruction_ex(Arch::X86, 0x1000, &[0xE8, 0x05, 0x00, 0x00, 0x00], true, false);
        assert_eq!(x86_call.mnemonic, "call");
        assert!(x86_call.is_call);
        assert_eq!(x86_call.len, 5);
        assert_eq!(x86_call.branch_target, Some(0x100A));

        let x86_ret = decode_instruction_ex(Arch::X86, 0x1005, &[0xC3], true, false);
        assert_eq!(x86_ret.mnemonic, "ret");
        assert!(x86_ret.is_ret);

        // PowerPC64 BE: mflr r0 (0x7C0802A6); bl 0x1010 (0x48000011 at 0x1000); blr (0x4E800020)
        let ppc_mflr = decode_instruction_ex(Arch::Ppc64, 0x1000, &0x7C08_02A6u32.to_be_bytes(), false, false);
        assert_eq!(ppc_mflr.mnemonic, "mflr");

        let ppc_bl = decode_instruction_ex(Arch::Ppc64, 0x1000, &0x4800_0011u32.to_be_bytes(), false, false);
        assert_eq!(ppc_bl.mnemonic, "bl");
        assert!(ppc_bl.is_call);
        assert_eq!(ppc_bl.branch_target, Some(0x1010));

        let ppc_blr = decode_instruction_ex(Arch::Ppc64, 0x1004, &0x4E80_0020u32.to_be_bytes(), false, false);
        assert_eq!(ppc_blr.mnemonic, "blr");
        assert!(ppc_blr.is_ret);
    }
}
