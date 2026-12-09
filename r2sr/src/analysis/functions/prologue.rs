use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_a64_l3_chunk(
    slice: &[u8],
    reg_va: u64,
    text_va: u64,
    text_end_va: u64,
    is_le: bool,
    covered: &[(u64, u64)],
    call_bits: &[AtomicU64],
    pro_vas: &mut Vec<u64>,
    weak_pro_vas: &mut Vec<u64>,
) {
    for (idx, chunk) in slice.as_chunks::<4>().0.iter().enumerate() {
        let w = if is_le {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let va = reg_va.wrapping_add((idx * 4) as u64);

        // BL (0x25) and unconditional B (0x05) targets are call / tail-call
        // candidates (5,646 4-byte `b` thunks in libUE4).
        // B.cond only when its target lies outside every known function (a
        // branch inside a known function is control flow, not a call); the
        // covered-interval filter applied when the bits are harvested drops
        // in-function targets for all three kinds anyway.
        let mut target: Option<u64> = None;
        if (w >> 26) == 0x25 || (w >> 26) == 0x05 {
            let imm26 = (((w & 0x03FF_FFFF) as i32) << 6) >> 6;
            target = Some((va as i64).wrapping_add((imm26 as i64) * 4) as u64);
        } else if (w & 0xFF00_0010) == 0x5400_0000 {
            let imm19 = ((((w >> 5) & 0x7_FFFF) as i32) << 13) >> 13;
            let t = (va as i64).wrapping_add((imm19 as i64) * 4) as u64;
            if !is_inside_covered(covered, t) {
                target = Some(t);
            }
        }
        if let Some(target) = target {
            if target >= text_va && target < text_end_va {
                let delta = target - text_va;
                if (delta & 3) == 0 {
                    let bit_idx = (delta >> 2) as usize;
                    let word_idx = bit_idx >> 6;
                    if let Some(slot) = call_bits.get(word_idx) {
                        let mask = 1u64 << (bit_idx & 63);
                        if (slot.load(Ordering::Relaxed) & mask) == 0 {
                            slot.fetch_or(mask, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        // Check prologue shape (fast bitwise check first, before the binary
        // search on `covered`). Strong shapes are recorded directly; weak
        // shapes need corroboration — a following `stp`
        // within 1-2 instructions here, or being a BL/B target (promoted by
        // the caller from `weak_pro_vas` via `call_bits`). A bare `sub sp`
        // Is additionally corroborated by sitting on a
        // 16-byte boundary: real function entries are 16-byte aligned far
        // more often than a mid-function stack adjustment is.
        match prologue_class(w) {
            PrologueClass::Strong => {
                if !is_inside_covered(covered, va) {
                    pro_vas.push(va);
                }
            }
            PrologueClass::Weak => {
                if !is_inside_covered(covered, va) {
                    let corroborated = weak_prologue_corroborated(slice, idx, is_le)
                        || (is_bare_sub_sp_word(w) && va.is_multiple_of(16));
                    if corroborated {
                        pro_vas.push(va);
                    } else {
                        weak_pro_vas.push(va);
                    }
                }
            }
            PrologueClass::None => {}
        }
    }
}

/// Prologue-word classification for AArch64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrologueClass {
    None,
    /// `stp x29,x30,[sp,#-imm]!` or BTI/PAC words. (A bare `sub sp` is
    /// deliberately NOT strong: 53,891 `sub sp` words in `.text`, most
    /// of them mid-function stack adjustments.)
    Strong,
    /// Any other `stp [sp,#-imm]!` register pair, `str x30,[sp,#-imm]!`,
    /// or a bare `sub sp,sp,#imm`. Needs corroboration (a following `stp`
    /// within 1-2 instructions, being a BL/B target, or — for `sub sp`
    /// only — sitting on a 16-byte boundary).
    Weak,
}

pub(super) fn prologue_class(w: u32) -> PrologueClass {
    if is_a64_prologue_word(w) {
        return PrologueClass::Strong;
    }
    // Bare `sub sp,sp,#imm` : a stack adjustment on its own
    // is not a prologue — it is only a WEAK candidate, corroborated by a
    // following frame `stp`, a BL/B target, or 16-byte alignment.
    if is_bare_sub_sp_word(w) {
        return PrologueClass::Weak;
    }
    // Any-pair `stp [sp,#-imm]!`: STP 64-bit pre-index opcode with Rn == SP
    // (x31) and a negative immediate (the stack grows down). :
    // 0xa9be6ffc = `stp x28,x27,[sp,#-32]!` at 0x55AD394 in libUE4.
    if (w & 0xFFC0_0000) == 0xA980_0000 && (w >> 5) & 31 == 31 && (w & 0x0020_0000) != 0 {
        return PrologueClass::Weak;
    }
    // `str x30,[sp,#-imm]!`: STR 64-bit pre-index, Rn == SP, Rt == x30, and
    // a negative immediate. : 0xF81F0FFE in libUE4. (The mask
    // clears the imm9 field, so the comparison value has it cleared too.)
    if (w & 0xFFE0_03FF) == 0xF800_03FE && (w & 0x0010_0000) != 0 {
        return PrologueClass::Weak;
    }
    PrologueClass::None
}

/// Any 64-bit `stp` (pre-index, signed-offset, or post-index) with Rn == SP.
pub(super) fn is_a64_stp_sp_word(w: u32) -> bool {
    matches!(w & 0xFFC0_0000, 0xA980_0000 | 0xA900_0000 | 0xA8C0_0000) && (w >> 5) & 31 == 31
}

/// Corroboration for a weak prologue: another `stp` with SP as base within
/// the next 1-2 instructions (e.g. `stp x28,x30,[sp,#-32]!` followed by
/// `stp x29,x30,[sp,#16]`).
pub(super) fn weak_prologue_corroborated(slice: &[u8], idx: usize, is_le: bool) -> bool {
    for k in 1..=2usize {
        let off = (idx + k) * 4;
        if off + 4 > slice.len() {
            break;
        }
        let w = if is_le {
            u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
        } else {
            u32::from_be_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
        };
        if is_a64_stp_sp_word(w) {
            return true;
        }
    }
    false
}

/// True when the word(s) at `va` look like a function prologue. Used by
/// relocation seeding, where the data pointer itself is the
/// corroboration for a weak shape, so strong and weak shapes are both
/// accepted without a further look-ahead.
pub(super) fn has_prologue_at(data: &[u8], elf: &ElfBinary, va: u64) -> bool {
    let Some(off) = elf.va_to_offset(va) else {
        return false;
    };
    if elf.arch == Arch::AArch64 {
        let Ok(w) = read_u32(data, off, elf.is_le) else {
            return false;
        };
        prologue_class(w) != PrologueClass::None
    } else {
        data.get(off..off + 4)
            .map(|b| is_prologue_bytes(elf.arch, elf.is_le, false, b))
            .unwrap_or(false)
    }
}

#[inline]
pub(super) fn is_a64_prologue_word(w: u32) -> bool {
    (w & 0xFFC0_7FFF) == 0xA980_7BFD
        || w == 0xD503_233F
        || w == 0xD503_237F
        || w == 0xD503_245F
        || w == 0xD503_24DF
}

/// Bare `sub sp,sp,#imm` (64-bit SUB immediate, Rd == Rn == SP).
/// Classified `Weak`, never `Strong`.
#[inline]
pub(super) fn is_bare_sub_sp_word(w: u32) -> bool {
    (w & 0xFF80_03FF) == 0xD100_03FF
}

pub(super) fn insert_l3(extra: &mut HashMap<u64, FunctionEntry>, va: u64, source: FunctionSource) {
    match extra.get_mut(&va) {
        Some(existing) => {
            if source.priority() > existing.source.priority() {
                existing.source = source;
            }
        }
        None => {
            extra.insert(
                va,
                FunctionEntry {
                    va,
                    size: 0,
                    sym_idx: SYNTHETIC_SYM,
                    source,
                    is_named: false,
                },
            );
        }
    }
}

pub(super) fn build_covered_intervals(list: &[FunctionEntry]) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = list
        .iter()
        .filter(|f| f.size > 0 && f.source.priority() >= FunctionSource::Unwind.priority())
        .map(|f| (f.va, f.va.saturating_add(f.size)))
        .collect();
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

pub(super) fn is_inside_covered(covered: &[(u64, u64)], va: u64) -> bool {
    let idx = covered.partition_point(|&(s, _)| s <= va);
    if idx == 0 {
        return false;
    }
    let (s, e) = covered[idx - 1];
    va > s && va < e
}

pub(super) fn fast_arm_a32_bl(va: u64, w: u32) -> Option<u64> {
    let cond = w >> 28;
    if cond != 0xF && (w & 0x0F00_0000) == 0x0B00_0000 {
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        return Some((va as i64).wrapping_add(8 + (imm24 as i64) * 4) as u64);
    }
    if (w & 0xFE00_0000) == 0xFA00_0000 {
        let imm24 = (((w & 0x00FF_FFFF) as i32) << 8) >> 8;
        let h = ((w >> 24) & 1) as i64;
        return Some((va as i64).wrapping_add(8 + (imm24 as i64) * 4 + h * 2) as u64);
    }
    None
}

pub(super) fn is_potential_call_id(arch: Arch, insn_id: u32) -> bool {
    match arch {
        Arch::X86 | Arch::X86_64 => insn_id == capstone::arch::x86::X86Insn::X86_INS_CALL as u32,
        Arch::RiscV32 | Arch::RiscV64 => {
            insn_id == capstone::arch::riscv::RiscVInsn::RISCV_INS_JAL as u32
                || insn_id == capstone::arch::riscv::RiscVInsn::RISCV_INS_C_JAL as u32
        }
        Arch::Mips32 | Arch::Mips64 => {
            insn_id == capstone::arch::mips::MipsInsn::MIPS_INS_JAL as u32
                || insn_id == capstone::arch::mips::MipsInsn::MIPS_INS_BAL as u32
        }
        Arch::Ppc32 | Arch::Ppc64 => {
            insn_id == capstone::arch::ppc::PpcInsn::PPC_INS_BL as u32
                || insn_id == capstone::arch::ppc::PpcInsn::PPC_INS_BCL as u32
        }
        _ => false,
    }
}

pub fn find_containing_function(funcs: &[FunctionEntry], va: u64) -> Option<&FunctionEntry> {
    if funcs.is_empty() {
        return None;
    }
    let idx = funcs.partition_point(|f| f.va <= va);
    if idx == 0 {
        return None;
    }
    let f = &funcs[idx - 1];
    if f.va == va || (f.size > 0 && va < f.va.saturating_add(f.size)) {
        Some(f)
    } else {
        None
    }
}

