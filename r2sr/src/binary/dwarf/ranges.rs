use super::*;

pub(super) fn parse_debug_ranges(buf: &[u8], offset: u64, addr_size: usize, le: bool) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let start = match usize::try_from(offset) {
        Ok(v) => v,
        Err(_) => return out,
    };
    let Some(slice) = buf.get(start..) else {
        return out;
    };
    let mut r = Reader::new(slice, le);
    let mut base = 0u64;
    let max = if addr_size >= 8 {
        u64::MAX
    } else {
        (1u64 << (addr_size * 8)) - 1
    };
    while r.remaining() >= addr_size.saturating_mul(2) {
        let Ok(begin) = r.uint(addr_size) else { break };
        let Ok(end) = r.uint(addr_size) else { break };
        if begin == 0 && end == 0 {
            break;
        }
        if begin == max {
            base = end;
            continue;
        }
        out.push((base.wrapping_add(begin), base.wrapping_add(end)));
    }
    out
}

pub(super) fn rnglist_offset_in_contribution(
    buf: &[u8],
    header_start: usize,
    idx: u64,
    le: bool,
) -> Option<usize> {
    let mut r = Reader::new(buf.get(header_start..)?, le);
    let first = r.u32().ok()?;
    let dwarf64 = first == 0xffff_ffff;
    if dwarf64 {
        r.u64().ok()?;
    }
    let _version = r.u16().ok()?;
    let _addr_size = r.u8().ok()?;
    let _seg = r.u8().ok()?;
    let count = r.u32().ok()? as u64;
    if idx >= count {
        return None;
    }
    let esz = if dwarf64 { 8 } else { 4 };
    r.take((idx as usize).checked_mul(esz)?).ok()?;
    let v = r.uint(esz).ok()?;
    header_start.checked_add(usize::try_from(v).ok()?)
}

pub(super) fn rnglist_offset(
    secs: &DwarfSections,
    le: bool,
    dwarf64: bool,
    base: usize,
    idx: u64,
) -> Option<usize> {
    let header_size = if dwarf64 { 20 } else { 12 };
    if let Some(hs) = base.checked_sub(header_size) {
        if let Some(off) = rnglist_offset_in_contribution(secs.rnglists, hs, idx, le) {
            return Some(off);
        }
    }
    rnglist_offset_in_contribution(secs.rnglists, 0, idx, le)
}

pub(super) fn parse_rnglist_at(
    secs: &DwarfSections,
    offset: usize,
    addr_size: usize,
    le: bool,
    addr_base: usize,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(slice) = secs.rnglists.get(offset..) else {
        return out;
    };
    let mut r = Reader::new(slice, le);
    let mut base: u64 = 0;
    let resolve_x = |idx: u64| -> Option<u64> {
        let byte_off = (addr_base as u64).saturating_add(idx.saturating_mul(addr_size as u64));
        read_at(secs.addr, byte_off, addr_size, le)
    };
    while r.remaining() > 0 {
        let Ok(code) = r.u8() else { break };
        match code {
            0 => break,
            1 => {
                let Ok(a) = r.uint(addr_size) else { break };
                base = a;
            }
            2 => {
                let Ok(idx) = r.uleb() else { break };
                base = resolve_x(idx).unwrap_or(0);
            }
            3 => {
                let Ok(s) = r.uleb() else { break };
                let Ok(e) = r.uleb() else { break };
                if let (Some(sa), Some(ea)) = (resolve_x(s), resolve_x(e)) {
                    out.push((sa, ea));
                }
            }
            4 => {
                let Ok(s) = r.uleb() else { break };
                let Ok(len) = r.uleb() else { break };
                if let Some(sa) = resolve_x(s) {
                    out.push((sa, sa.wrapping_add(len)));
                }
            }
            5 => {
                let Ok(o1) = r.uleb() else { break };
                let Ok(o2) = r.uleb() else { break };
                out.push((base.wrapping_add(o1), base.wrapping_add(o2)));
            }
            6 => {
                let Ok(s) = r.uint(addr_size) else { break };
                let Ok(e) = r.uint(addr_size) else { break };
                out.push((s, e));
            }
            7 => {
                let Ok(s) = r.uint(addr_size) else { break };
                let Ok(len) = r.uleb() else { break };
                out.push((s, s.wrapping_add(len)));
            }
            _ => break,
        }
    }
    out
}

pub(super) fn resolve_ranges(
    secs: &DwarfSections,
    le: bool,
    dwarf64: bool,
    version: u16,
    addr_size: usize,
    form: u16,
    val: &Val,
    rnglists_base: usize,
    addr_base: usize,
) -> Vec<(u64, u64)> {
    match (form, val) {
        (0x17, Val::SecOff(off)) => {
            let off = usize::try_from(*off).unwrap_or(usize::MAX);
            if version >= 5 {
                parse_rnglist_at(secs, off, addr_size, le, addr_base)
            } else {
                parse_debug_ranges(secs.ranges, off as u64, addr_size, le)
            }
        }
        (0x23, Val::Data(idx)) => {
            match rnglist_offset(secs, le, dwarf64, rnglists_base, *idx) {
                Some(off) => parse_rnglist_at(secs, off, addr_size, le, addr_base),
                None => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, Copy)]
