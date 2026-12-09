use super::*;

pub(super) struct FlatInsn {
    pub(super) va: u64,
    pub(super) len: u8,
    pub(super) raw: [u8; 16],
    pub(super) mask: [u8; 16],
    pub(super) adrp_reg: Option<u8>,
    pub(super) add_rn: Option<u8>,
    pub(super) sub_rn: Option<u8>,
    pub(super) a64_written: u32,
    pub(super) arm_movw: Option<u8>,
    pub(super) arm_movt: Option<u8>,
}

pub(super) fn mask_bits(mask: &mut [u8; 16], total_bytes: usize, is_le: bool, ranges: &[(u8, u8)]) {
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

pub(super) fn apply_stateful_masks(flat: &mut [FlatInsn], arch: Arch, is_le: bool) {
    match arch {
        Arch::AArch64 => {
            let mut last_adrp: [Option<usize>; 32] = [None; 32];
            let mut last_movz: [Option<usize>; 32] = [None; 32];
            for i in 0..flat.len() {
                if is_le && (flat[i].len as usize) >= 4 {
                    let w = u32::from_le_bytes([
                        flat[i].raw[0],
                        flat[i].raw[1],
                        flat[i].raw[2],
                        flat[i].raw[3],
                    ]);
                    let opc = (w >> 29) & 0x3;
                    let rd = (w & 31) as usize;
                    if ((w >> 23) & 0x3F) == 0b100101 && opc >= 2 {
                        if opc == 2 {
                            last_movz[rd] = Some(i);
                        } else if let Some(pi) = last_movz[rd] {
                            if i - pi <= 6 {
                                mask_bits(&mut flat[pi].mask, 4, true, &[(5, 20)]);
                                mask_bits(&mut flat[i].mask, 4, true, &[(5, 20)]);
                            }
                            last_movz[rd] = None;
                        }
                    }
                }
                let pair_rn = flat[i].add_rn.or(flat[i].sub_rn);
                if let Some(rn) = pair_rn {
                    if let Some(pi) = last_adrp[(rn & 31) as usize] {
                        if i - pi <= 64 {
                            mask_bits(&mut flat[i].mask, flat[i].len as usize, is_le, &[(10, 21)]);
                        }
                    }
                }
                let mut written = flat[i].a64_written;
                while written != 0 {
                    let bit = written.trailing_zeros() as usize;
                    if bit < 32 {
                        last_adrp[bit] = None;
                    }
                    written &= written - 1;
                }
                if let Some(r) = flat[i].adrp_reg {
                    last_adrp[(r & 31) as usize] = Some(i);
                }
            }
        }
        Arch::Arm => {
            if !is_le {
                return;
            }
            let mut last_movw: [Option<usize>; 16] = [None; 16];
            for i in 0..flat.len() {
                if let Some(r) = flat[i].arm_movw {
                    last_movw[(r & 15) as usize] = Some(i);
                }
                if let Some(r) = flat[i].arm_movt {
                    if let Some(pi) = last_movw[(r & 15) as usize] {
                        if i - pi <= 6 {
                            let hw1 = u16::from_le_bytes([flat[i].raw[0], flat[i].raw[1]]);
                            let thumb2 = flat[i].len >= 4 && (hw1 >> 11) == 0b11110;
                            let masks: [u8; 4] = if thumb2 {
                                [0xF0, 0xFB, 0x00, 0x8F]
                            } else {
                                [0x00, 0xF0, 0xF0, 0xFF]
                            };
                            for k in 0..4 {
                                flat[pi].mask[k] &= masks[k];
                                flat[i].mask[k] &= masks[k];
                            }
                            last_movw[(r & 15) as usize] = None;
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

pub(super) fn ref_label(
    session: &AnalysisSession,
    name_map: &HashMap<u64, String>,
    target: u64,
) -> Option<String> {
    if let Some(entry) = session.lookup_string_pub(target) {
        let preview = entry.read_preview(&session.mmap, 48);
        if !preview.is_empty() {
            return Some(format!("str:{preview}"));
        }
    }
    if let Some(name) = name_map.get(&target) {
        return Some(name.clone());
    }
    session.lookup_symbol_pub(target).map(|c| c.into_owned())
}

