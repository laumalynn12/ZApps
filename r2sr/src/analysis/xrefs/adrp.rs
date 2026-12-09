use super::*;

/// Advances AArch64 ADRP page tracker with Capstone `ADD`/`MEM` extraction and register-clobber invalidation.
/// Also tracks `SUB` (ADRP+SUB), `MOV` register propagation (`adrp x8; mov x0,x8`),
/// and register-offset loads (`ldr x0,[xBase,xIdx,...]`, resolved weakly to the
/// table base = page + disp, since the index value is unknown).
pub fn step_adrp_state(
    adrp_pages: &mut [Option<(u64, usize)>; 32],
    idx: usize,
    dec: &DecodedInsn,
) -> Option<(u64, &'static str)> {
    let resolved = if let Some((_, rn, imm)) = dec.add_imm_pair {
        adrp_pages[(rn & 31) as usize]
            .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
            .map(|(page, _)| ((page as i64).wrapping_add(imm) as u64, "ADRP+ADD"))
    } else if let Some((_, rn, imm)) = dec.sub_imm_pair {
        adrp_pages[(rn & 31) as usize]
            .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
            .map(|(page, _)| ((page as i64).wrapping_sub(imm) as u64, "ADRP+SUB"))
    } else if let Some((rn, imm)) = dec.mem_base_imm {
        adrp_pages[(rn & 31) as usize]
            .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
            .map(|(page, _)| ((page as i64).wrapping_add(imm) as u64, "ADRP+LDR"))
    } else if let Some(m) = dec.mem_op {
        // Register-offset load/store (`mem_base_imm` is only set when the
        // index register is absent). The index value is unknown, so resolve
        // weakly to the table base. A post-index writeback amount is not part
        // of the effective address, so it is excluded.
        if m.index.is_some() {
            let eff_disp = if m.writeback && !m.pre_index {
                0
            } else {
                m.disp
            };
            adrp_pages[(m.base & 31) as usize]
                .filter(|(_, aidx)| idx.saturating_sub(*aidx) <= ADRP_WINDOW_INSNS)
                .map(|(page, _)| ((page as i64).wrapping_add(eff_disp) as u64, "ADRP+LDR-IDX"))
        } else {
            None
        }
    } else {
        None
    };

    let mut wmask = dec.a64_regs_written;
    while wmask != 0 {
        let bit = wmask.trailing_zeros() as usize;
        if bit < 32 {
            adrp_pages[bit] = None;
        }
        wmask &= wmask - 1;
    }

    // MOV propagation : `adrp x8, page; mov x0, x8` carries the
    // page to x0. Applied after clobber invalidation (the source is only
    // read by the move, so its entry survives) and keeping the original
    // ADRP index so the window still expires ADRP_WINDOW_INSNS after the
    // ADRP itself, not after the move.
    if let Some((rd, rs)) = dec.mov_pair {
        let (rd, rs) = ((rd & 31) as usize, (rs & 31) as usize);
        if rd != rs {
            adrp_pages[rd] = adrp_pages[rs];
        }
    }

    if let Some((rd, page)) = dec.adrp_reg {
        adrp_pages[(rd & 31) as usize] = Some((page, idx));
    }

    resolved
}

/// Resolves a GOT-indirection : when `dva` is a GOT slot, the
/// value the loader writes there is the real target. Prefers the relocation
/// addend (`RelocTable::relocated_value`, which is the only copy of the
/// target when the raw qword in `.data.rel.ro`/`.got` is 0 in a PIE), and
/// falls back to the raw file bytes for prelinked/non-PIE slots
/// (JUMP_SLOT/GLOB_DAT). Returns `None` when `dva` is not a resolvable slot.
pub(super) fn got_redirect(elf: &ElfBinary, data: &[u8], dva: u64) -> Option<u64> {
    if let Some(v) = elf.relocs(data).relocated_value(dva) {
        if v != dva {
            return Some(v);
        }
    }
    if let Some(off) = elf.va_to_offset(dva) {
        if let Ok(v) = read_u64(data, off, elf.is_le) {
            if v != 0 && v != dva {
                return Some(v);
            }
        }
    }
    None
}

/// True when `page` lies inside one of the GOT ranges (page-aligned
/// `[start, end)` VA ranges of `.got` / `.got.plt`).
pub(super) fn page_in_ranges(ranges: &[(u64, u64)], page: u64) -> bool {
    ranges.iter().any(|&(s, e)| page >= s && page < e)
}

/// Tracks ARM32 / Thumb PC-relative PIC sequences:
/// - `ldr rX, [pc, #off]` (pool value) -> `add rX, pc, rX` / `add rX, pc`
/// - `movw rX, #lo16; movt rX, #hi16` -> optional `add rX, pc, rX`
#[derive(Default)]
pub struct ArmPicState {
    vals: [Option<(u32, usize, &'static str)>; 16],
    movw_lo: [Option<(u16, usize)>; 16],
}

impl ArmPicState {
    pub fn new() -> Self {
        Self {
            vals: [None; 16],
            movw_lo: [None; 16],
        }
    }

    pub fn step(
        &mut self,
        data: &[u8],
        elf: &ElfBinary,
        thumb: bool,
        idx: usize,
        dec: &DecodedInsn,
    ) -> [Option<(u64, &'static str)>; 2] {
        let mut hits: [Option<(u64, &'static str)>; 2] = [None, None];

        if let Some((rd, pool_va)) = dec.arm_ldr_pc {
            if let Some(pool_off) = elf.va_to_offset(pool_va) {
                if let Ok(pool_val) = read_u32(data, pool_off, elf.is_le) {
                    if pool_val != 0 {
                        hits[0] = Some((pool_val as u64, "LDR [PC]"));
                    }
                    self.vals[(rd & 15) as usize] = Some((pool_val, idx, "PIC LDR+ADD PC"));
                }
            }
        } else if let Some((rd, lo)) = dec.arm_movw {
            self.movw_lo[(rd & 15) as usize] = Some((lo, idx));
        } else if let Some((rd, hi)) = dec.arm_movt {
            if let Some((lo, midx)) = self.movw_lo[(rd & 15) as usize] {
                if idx.saturating_sub(midx) <= 8 {
                    let full = ((hi as u32) << 16) | (lo as u32);
                    if full != 0 {
                        hits[0] = Some((full as u64, "MOVW+MOVT"));
                    }
                    self.vals[(rd & 15) as usize] = Some((full, idx, "PIC MOVW/T+ADD PC"));
                }
            }
        } else if let Some((rd, rs)) = dec.arm_add_pc {
            if let Some((offset_val, vidx, tag)) = self.vals[(rs & 15) as usize] {
                if idx.saturating_sub(vidx) <= 8 {
                    let pc_val = dec.va.wrapping_add(if thumb { 4 } else { 8 });
                    let pic_va =
                        (pc_val.wrapping_add_signed(offset_val as i32 as i64)) & 0xFFFF_FFFF;
                    hits[0] = Some((pic_va, tag));
                    let _ = rd;
                }
            }
        }

        // Invalidate overwritten ARM registers after evaluating current instruction.
        let mut wmask = dec.arm_regs_written;
        while wmask != 0 {
            let r = wmask.trailing_zeros() as usize;
            if r < 16 {
                let preserve_pool = dec
                    .arm_ldr_pc
                    .map(|(rd, _)| rd as usize == r)
                    .unwrap_or(false)
                    || dec
                        .arm_movt
                        .map(|(rd, _)| rd as usize == r)
                        .unwrap_or(false);
                if !preserve_pool {
                    self.vals[r] = None;
                }
                if !dec
                    .arm_movw
                    .map(|(rd, _)| rd as usize == r)
                    .unwrap_or(false)
                {
                    self.movw_lo[r] = None;
                }
            }
            wmask &= wmask - 1;
        }

        hits
    }
}
