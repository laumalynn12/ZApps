use super::*;

pub(super) fn exidx_entry_vas(bytes: &[u8], base_va: u64, is_le: bool) -> Vec<u64> {
    let mut out = Vec::with_capacity(bytes.len() / 8);
    let mut off = 0usize;
    while off + 8 <= bytes.len() {
        let w0 = read_u32(bytes, off, is_le).unwrap_or(0);
        if let Some(va) = decode_prel31(base_va + off as u64, w0) {
            out.push(va);
        }
        off += 8;
    }
    out
}

pub(super) fn parse_cie_fde_encoding(bytes: &[u8], start: usize, end: usize) -> Option<u8> {
    if start >= end {
        return None;
    }
    let version = bytes[start];
    let mut pos = start + 1;
    let aug_start = pos;
    while pos < end && bytes[pos] != 0 {
        pos += 1;
    }
    let aug = std::str::from_utf8(bytes.get(aug_start..pos)?).ok()?;
    pos += 1;
    // Skip extended version fields & code/data alignment factor + return address reg.
    if version >= 4 {
        pos = pos.checked_add(2)?;
    }
    pos = skip_uleb128(bytes, pos, end)?;
    pos = skip_uleb128(bytes, pos, end)?;
    if version == 1 {
        pos = pos.checked_add(1)?;
    } else {
        pos = skip_uleb128(bytes, pos, end)?;
    }
    if !aug.starts_with('z') {
        return Some(0x00);
    }
    let (_, next_pos) = read_uleb128(bytes, pos, end)?;
    pos = next_pos;
    for ch in aug[1..].bytes() {
        match ch {
            b'L' => pos = pos.checked_add(1)?,
            b'P' => {
                let penc = *bytes.get(pos)?;
                pos = skip_eh_value(bytes, pos + 1, end, penc)?;
            }
            b'R' => return bytes.get(pos).copied(),
            _ => {}
        }
    }
    None
}

/// Apply the DW_EH_PE application bits (0x70) to a raw encoded value.
/// `field_va` is the VA of the encoded field itself (pcrel base), `sec_va`
/// the VA of the containing section (datarel base), `text_base` the
/// text-segment base (textrel), `func_base` the enclosing function's
/// address (funcrel; 0 when unknown, e.g. while decoding an FDE's own
/// initial_location, whose value is what funcrel would be relative to).
pub(super) fn apply_eh_application(
    raw: i64,
    field_va: u64,
    sec_va: u64,
    text_base: u64,
    func_base: u64,
    enc: u8,
) -> Option<u64> {
    match enc & 0x70 {
        0x00 => Some(raw as u64),
        0x10 => Some((field_va as i64).wrapping_add(raw) as u64),
        0x20 => Some((text_base as i64).wrapping_add(raw) as u64),
        0x30 => Some((sec_va as i64).wrapping_add(raw) as u64),
        0x40 => Some((func_base as i64).wrapping_add(raw) as u64),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_eh_ptr_pair(
    bytes: &[u8],
    pos: usize,
    sec_va: u64,
    enc: u8,
    is_64: bool,
    is_le: bool,
    text_base: u64,
    func_base: u64,
    deref: &dyn Fn(u64) -> Option<u64>,
) -> Option<(u64, u64)> {
    let base_va = sec_va + pos as u64;
    let (raw_start, val_size) = read_eh_raw(bytes, pos, enc, is_64, is_le)?;
    let size_pos = pos + val_size;
    // FDE address range always uses absolute encoding width matching lower 4 bits.
    let (range_val, _) = read_eh_raw(bytes, size_pos, enc & 0x0F, is_64, is_le)?;
    let mut start_va = apply_eh_application(raw_start, base_va, sec_va, text_base, func_base, enc)?;
    // DW_EH_PE_indirect (0x80): the computed value is a pointer to the
    // real value. That cannot be resolved from section bytes alone;
    // here the whole file is reachable through `deref`.
    if enc & 0x80 != 0 {
        start_va = deref(start_va)?;
    }
    Some((start_va, range_val.max(0) as u64))
}

pub(super) fn read_eh_raw(
    bytes: &[u8],
    pos: usize,
    enc: u8,
    is_64: bool,
    is_le: bool,
) -> Option<(i64, usize)> {
    read_eh_raw_enc(bytes, pos, enc, is_64, is_le)
}

pub(super) fn eh_enc_size(enc: u8, is_64: bool) -> usize {
    match enc & 0x0F {
        0x00 => {
            if is_64 {
                8
            } else {
                4
            }
        }
        0x02 | 0x0A => 2,
        0x03 | 0x0B => 4,
        0x04 | 0x0C => 8,
        _ => 0,
    }
}

pub(super) fn read_eh_raw_enc(
    bytes: &[u8],
    pos: usize,
    enc: u8,
    is_64: bool,
    is_le: bool,
) -> Option<(i64, usize)> {
    let fmt = enc & 0x0F;
    let actual = if fmt == 0x00 {
        if is_64 {
            0x0C
        } else {
            0x0B
        }
    } else {
        fmt
    };
    match actual {
        0x01 => {
            let (v, next) = read_uleb128(bytes, pos, bytes.len())?;
            Some((v as i64, next - pos))
        }
        0x09 => {
            let (v, next) = read_sleb128(bytes, pos)?;
            Some((v, next - pos))
        }
        0x02 | 0x0A => Some((read_u16(bytes, pos, is_le).ok()? as i16 as i64, 2)),
        0x03 => Some((read_u32(bytes, pos, is_le).ok()? as i64, 4)),
        0x0B => Some((read_u32(bytes, pos, is_le).ok()? as i32 as i64, 4)),
        0x04 | 0x0C => Some((read_u64(bytes, pos, is_le).ok()? as i64, 8)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decode_eh_hdr_val(
    bytes: &[u8],
    pos: usize,
    hdr_va: u64,
    enc: u8,
    is_64: bool,
    is_le: bool,
    text_base: u64,
    deref: &dyn Fn(u64) -> Option<u64>,
) -> Option<u64> {
    let (raw, _) = read_eh_raw_enc(bytes, pos, enc, is_64, is_le)?;
    let mut v = apply_eh_application(raw, hdr_va + pos as u64, hdr_va, text_base, 0, enc)?;
    if enc & 0x80 != 0 {
        v = deref(v)?;
    }
    Some(v)
}

