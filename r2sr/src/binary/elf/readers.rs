use super::*;

pub(super) struct RawSection {
    pub(super) sh_name: u32,
    pub(super) sh_type: u32,
    pub(super) flags: u64,
    pub(super) addr: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) link: u32,
    pub(super) entsize: u64,
}

pub(super) fn slice_range(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

pub(super) fn read_cstr(bytes: &[u8], off: usize) -> String {
    read_cstr_cow(bytes, off).into_owned()
}

#[inline]
pub(super) fn read_cstr_cow(bytes: &[u8], off: usize) -> Cow<'_, str> {
    if off >= bytes.len() {
        return Cow::Borrowed("");
    }
    let slice = &bytes[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end])
}

#[inline]
pub(super) fn field_u16<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u16 {
    let b = [ent[off], ent[off + 1]];
    if is_le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

#[inline]
pub(super) fn field_u32<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u32 {
    let b = [ent[off], ent[off + 1], ent[off + 2], ent[off + 3]];
    if is_le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

#[inline]
pub(super) fn field_u64<const N: usize>(ent: &[u8; N], off: usize, is_le: bool) -> u64 {
    let b = [
        ent[off],
        ent[off + 1],
        ent[off + 2],
        ent[off + 3],
        ent[off + 4],
        ent[off + 5],
        ent[off + 6],
        ent[off + 7],
    ];
    if is_le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn parse_symbol_chunk(
    sym_bytes: &[u8],
    str_bytes: &[u8],
    str_base_off: u64,
    start_idx: usize,
    end_idx: usize,
    entsize: usize,
    is_64: bool,
    is_le: bool,
    arch: Arch,
    is_dynsym: bool,
) -> (Vec<SymbolInfo>, Vec<ArmMapEntry>, Vec<u32>, Vec<u64>) {
    let chunk_len = end_idx.saturating_sub(start_idx);
    let mut syms = Vec::with_capacity(chunk_len);
    let mut arm_map = Vec::new();
    let mut dyn_offs = if is_dynsym {
        Vec::with_capacity(chunk_len)
    } else {
        Vec::new()
    };
    let mut dyn_vals = if is_dynsym {
        Vec::with_capacity(chunk_len)
    } else {
        Vec::new()
    };

    for idx in start_idx..end_idx {
        let base = idx * entsize;
        // One bounds check per entry: callers guarantee base + entsize is
        // inside sym_bytes and entsize covers every field read below, so
        // the fixed-size entry makes the field reads check-free.
        let (st_name, info, shndx, value, size) = if is_64 {
            let Some(ent) = sym_bytes
                .get(base..base + 24)
                .and_then(|s| <&[u8; 24]>::try_from(s).ok())
            else {
                continue;
            };
            (
                field_u32(ent, 0, is_le),
                ent[4],
                field_u16(ent, 6, is_le),
                field_u64(ent, 8, is_le),
                field_u64(ent, 16, is_le),
            )
        } else {
            let Some(ent) = sym_bytes
                .get(base..base + 16)
                .and_then(|s| <&[u8; 16]>::try_from(s).ok())
            else {
                continue;
            };
            (
                field_u32(ent, 0, is_le),
                ent[12],
                field_u16(ent, 14, is_le),
                field_u32(ent, 4, is_le) as u64,
                field_u32(ent, 8, is_le) as u64,
            )
        };

        let slice_off = st_name as usize;
        let tail: &[u8] = str_bytes.get(slice_off..).unwrap_or(&[]);
        let name_len = memchr::memchr(0, tail).unwrap_or(tail.len());
        if is_dynsym {
            dyn_offs.push(st_name);
            let rel_val = if arch == Arch::Arm && (info & 0x0F) == 2 {
                value & !1
            } else {
                value
            };
            dyn_vals.push(if shndx != 0 { rel_val } else { 0 });
        }
        if name_len == 0 {
            continue;
        }
        let raw_b = &tail[..name_len];
        if let Some(mode) = mapping_symbol_mode_bytes(arch, raw_b) {
            if shndx != 0 && value != 0 {
                arm_map.push(ArmMapEntry {
                    va: value & !1,
                    mode,
                    priority: 3,
                });
            }
            continue;
        }
        let sym_type = info & 0x0F;
        let bind = info >> 4;
        if sym_type == 3 || sym_type == 4 {
            continue;
        }

        let kind = if is_dynsym && shndx == 0 {
            SymbolKind::Import
        } else if bind == 0 {
            SymbolKind::Local
        } else {
            SymbolKind::Export
        };

        let norm_va = if arch == Arch::Arm && matches!(sym_type, 2 | 10) && shndx != 0 && value != 0
        {
            let mode = if (value & 1) != 0 {
                ArmMode::Thumb
            } else {
                ArmMode::Arm
            };
            arm_map.push(ArmMapEntry {
                va: value & !1,
                mode,
                priority: 2,
            });
            value & !1
        } else {
            value
        };

        syms.push(SymbolInfo {
            va: norm_va,
            size,
            name_off: str_base_off.saturating_add(slice_off as u64),
            name_len: name_len as u32,
            sym_type,
            bind,
            kind,
        });
    }

    (syms, arm_map, dyn_offs, dyn_vals)
}

#[inline]
pub(super) fn mapping_symbol_mode_bytes(arch: Arch, name: &[u8]) -> Option<ArmMode> {
    if name.first().copied() != Some(b'$') {
        return None;
    }
    let second = name.get(1).copied()?;
    if matches!(name.get(2), Some(&b) if b != b'.') {
        return None;
    }
    match (arch, second) {
        (Arch::Arm, b'a') => Some(ArmMode::Arm),
        (Arch::Arm, b't') => Some(ArmMode::Thumb),
        (Arch::Arm | Arch::AArch64, b'd') => Some(ArmMode::Data),
        (Arch::AArch64, b'x') => Some(ArmMode::Arm),
        _ => None,
    }
}

pub fn read_u16(data: &[u8], off: usize, is_le: bool) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "Offset overflow (u16)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u16)".to_string())?;
    Ok(if is_le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

pub fn read_u32(data: &[u8], off: usize, is_le: bool) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "Offset overflow (u32)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u32)".to_string())?;
    Ok(if is_le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

pub fn read_u64(data: &[u8], off: usize, is_le: bool) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "Offset overflow (u64)".to_string())?;
    let b = data
        .get(off..end)
        .ok_or_else(|| "Unexpected EOF (u64)".to_string())?;
    Ok(if is_le {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

pub(super) fn read_sleb128(bytes: &[u8], pos: usize) -> Option<(i64, usize)> {
    read_sleb128_bounded(bytes, pos, bytes.len())
}

pub(super) fn read_sleb128_bounded(bytes: &[u8], mut pos: usize, end: usize) -> Option<(i64, usize)> {
    let mut val = 0i64;
    let mut shift = 0u32;
    while pos < end {
        let b = bytes[pos];
        pos += 1;
        if shift < 63 {
            val |= ((b & 0x7F) as i64) << shift;
        }
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                val |= !0i64 << shift;
            }
            return Some((val, pos));
        }
        if shift > 70 {
            return None;
        }
    }
    None
}

pub(super) fn decode_a64_adrp(pc: u64, w: u32, expected_rd: u32) -> Option<u64> {
    if (w & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    if (w & 0x1F) != expected_rd {
        return None;
    }
    let immlo = ((w >> 29) & 0x3) as i64;
    let immhi = ((w >> 5) & 0x7_FFFF) as i64;
    let mut imm = (immhi << 2) | immlo;
    if (imm & (1 << 20)) != 0 {
        imm |= !((1 << 21) - 1);
    }
    let page = (pc & !0xFFF) as i64;
    Some((page.wrapping_add(imm << 12)) as u64)
}

pub(super) fn decode_a64_ldr_uimm64(w: u32, expected_rn: u32) -> Option<u64> {
    // LDR Xt, [Xn, #pimm] (64-bit unsigned offset: bits 31..22 = 1111100101)
    if (w & 0xFFC0_0000) != 0xF940_0000 {
        return None;
    }
    let rn = (w >> 5) & 0x1F;
    if rn != expected_rn {
        return None;
    }
    let imm12 = ((w >> 10) & 0xFFF) as u64;
    Some(imm12 * 8)
}

pub(super) fn decode_arm32_add_pc_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE28F_C000 {
        return None;
    }
    Some(expand_arm_imm12(w & 0xFFF) as u64)
}

pub(super) fn decode_arm32_add_ip_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE28C_C000 {
        return None;
    }
    Some(expand_arm_imm12(w & 0xFFF) as u64)
}

pub(super) fn decode_arm32_ldr_pc_ip(w: u32) -> Option<u64> {
    if (w & 0xFFFF_F000) != 0xE5BC_F000 && (w & 0xFFFF_F000) != 0xE59C_F000 {
        return None;
    }
    Some((w & 0xFFF) as u64)
}

pub(super) fn expand_arm_imm12(imm12: u32) -> u32 {
    let rot = ((imm12 >> 8) & 0xF) * 2;
    (imm12 & 0xFF).rotate_right(rot)
}

pub(super) fn decode_prel31(entry_va: u64, word: u32) -> Option<u64> {
    if word == 0 {
        return None;
    }
    let signed = ((word as i32) << 1) >> 1;
    Some((entry_va as i64).wrapping_add(signed as i64) as u64)
}

pub(super) fn looks_like_thumb(data: &[u8], elf: &ElfBinary, va: u64) -> bool {
    let Some(mut pos) = elf.va_to_offset(va) else {
        return false;
    };
    let mut cur = va;
    for _ in 0..24 {
        let Some(slice) = data.get(pos..) else {
            return false;
        };
        if crate::arch::is_prologue_bytes(Arch::Arm, elf.is_le, true, slice) {
            return true;
        }
        let dec = crate::arch::decode_instruction_ex(Arch::Arm, cur, slice, elf.is_le, true);
        if dec.decode_failed || dec.len == 0 {
            return false;
        }
        pos += dec.len as usize;
        cur = cur.saturating_add(dec.len as u64);
    }
    false
}
