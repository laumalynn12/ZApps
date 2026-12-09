use super::*;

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
pub(super) fn apply_thumb_it_state(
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
