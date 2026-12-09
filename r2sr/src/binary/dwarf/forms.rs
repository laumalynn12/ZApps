use super::*;

#[derive(Debug, Clone)]
pub(super) enum Val {
    Addr(u64),
    Data(u64),
    Str(String),
    SecOff(u64),
    Other,
}

pub(super) struct FormCtx<'a> {
    pub(super) secs: &'a DwarfSections,
    pub(super) le: bool,
    pub(super) dwarf64: bool,
    pub(super) addr_size: usize,
    pub(super) version: u16,
    pub(super) addr_base: usize,
    pub(super) str_offsets_base: usize,
}

impl<'a> FormCtx<'a> {
    pub(super) fn resolve_str(&self, tab: &[u8], off: u64) -> String {
        let start = match usize::try_from(off) {
            Ok(v) => v,
            Err(_) => return String::new(),
        };
        match tab.get(start..) {
            Some(s) => {
                let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                String::from_utf8_lossy(&s[..end]).into_owned()
            }
            None => String::new(),
        }
    }

    pub(super) fn resolve_strx(&self, idx: u64) -> String {
        let esz: u64 = if self.dwarf64 { 8 } else { 4 };
        let byte_off = (self.str_offsets_base as u64).saturating_add(idx.saturating_mul(esz));
        match read_at(&self.secs.str_offsets, byte_off, esz as usize, self.le) {
            Some(off) => self.resolve_str(&self.secs.str_tab, off),
            None => String::new(),
        }
    }

    pub(super) fn resolve_addrx(&self, idx: u64) -> Result<u64, String> {
        let byte_off = (self.addr_base as u64)
            .saturating_add(idx.saturating_mul(self.addr_size as u64));
        read_at(&self.secs.addr, byte_off, self.addr_size, self.le)
            .ok_or_else(|| "addrx oob".to_string())
    }
}

pub(super) fn read_form(
    r: &mut Reader,
    form: u16,
    implicit: Option<i64>,
    ctx: &FormCtx,
) -> Result<(u16, Val), String> {
    let v = match form {
        0x01 => Val::Addr(r.uint(ctx.addr_size)?),
        0x03 => {
            let n = r.u16()? as usize;
            r.take(n)?;
            Val::Other
        }
        0x04 => {
            let n = r.u32()? as usize;
            r.take(n)?;
            Val::Other
        }
        0x05 => Val::Data(r.u16()? as u64),
        0x06 => Val::Data(r.u32()? as u64),
        0x07 => Val::Data(r.u64()?),
        0x08 => Val::Str(r.cstr()?),
        0x09 => {
            let n = r.uleb()? as usize;
            r.take(n)?;
            Val::Other
        }
        0x0a => {
            let n = r.u8()? as usize;
            r.take(n)?;
            Val::Other
        }
        0x0b | 0x0c => Val::Data(r.u8()? as u64),
        0x0d => Val::Data(r.sleb()? as u64),
        0x0e => {
            let off = read_offset(r, ctx.dwarf64)?;
            Val::Str(ctx.resolve_str(&ctx.secs.str_tab, off))
        }
        0x0f => Val::Data(r.uleb()?),
        0x10 => {
            let n = if ctx.version == 2 {
                ctx.addr_size
            } else if ctx.dwarf64 {
                8
            } else {
                4
            };
            Val::Data(r.uint(n)?)
        }
        0x11 => Val::Data(r.u8()? as u64),
        0x12 => Val::Data(r.u16()? as u64),
        0x13 => Val::Data(r.u32()? as u64),
        0x14 => Val::Data(r.u64()?),
        0x15 => Val::Data(r.uleb()?),
        0x16 => {
            let f2 = r.uleb()? as u16;
            return read_form(r, f2, None, ctx);
        }
        0x17 => Val::SecOff(read_offset(r, ctx.dwarf64)?),
        0x18 => {
            let n = r.uleb()? as usize;
            r.take(n)?;
            Val::Other
        }
        0x19 => Val::Data(1),
        0x1a => {
            let idx = r.uleb()?;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x1b => {
            let idx = r.uleb()?;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x1c => {
            r.u32()?;
            Val::Other
        }
        0x1d => {
            let _ = read_offset(r, ctx.dwarf64)?;
            Val::Other
        }
        0x1e => {
            r.take(16)?;
            Val::Other
        }
        0x1f => {
            let off = read_offset(r, ctx.dwarf64)?;
            Val::Str(ctx.resolve_str(&ctx.secs.line_str, off))
        }
        0x20 => {
            r.take(8)?;
            Val::Other
        }
        0x21 => Val::Data(implicit.unwrap_or(0) as u64),
        0x22 | 0x23 => Val::Data(r.uleb()?),
        0x24 => {
            r.u64()?;
            Val::Other
        }
        0x25 => {
            let idx = r.u8()? as u64;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x26 => {
            let idx = r.u16()? as u64;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x27 => {
            let idx = r.uint(3)?;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x28 => {
            let idx = r.u32()? as u64;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x29 => {
            let idx = r.u8()? as u64;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x2a => {
            let idx = r.u16()? as u64;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x2b => {
            let idx = r.uint(3)?;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x2c => {
            let idx = r.u32()? as u64;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x1f01 => {
            let idx = r.uleb()?;
            Val::Addr(ctx.resolve_addrx(idx)?)
        }
        0x1f02 => {
            let idx = r.uleb()?;
            Val::Str(ctx.resolve_strx(idx))
        }
        0x1f20 | 0x1f21 => {
            let _ = read_offset(r, ctx.dwarf64)?;
            Val::Other
        }
        _ => return Err(format!("unsupported DWARF form {form:#x}")),
    };
    Ok((form, v))
}

#[derive(Clone)]
pub(super) struct AbbrevDecl {
    pub(super) tag: u16,
    pub(super) has_children: bool,
    pub(super) attrs: Vec<(u16, u16, Option<i64>)>,
}

pub(super) fn parse_abbrev_table(
    buf: &[u8],
    offset: usize,
    le: bool,
) -> Result<HashMap<u64, AbbrevDecl>, String> {
    let slice = buf.get(offset..).ok_or("abbrev offset oob")?;
    let mut r = Reader::new(slice, le);
    let mut map = HashMap::new();
    loop {
        let code = r.uleb()?;
        if code == 0 {
            break;
        }
        let tag = r.uleb()? as u16;
        let has_children = r.u8()? != 0;
        let mut attrs = Vec::new();
        loop {
            let attr = r.uleb()? as u16;
            let form = r.uleb()? as u16;
            if attr == 0 && form == 0 {
                break;
            }
            let implicit = if form == 0x21 {
                Some(r.sleb()?)
            } else {
                None
            };
            attrs.push((attr, form, implicit));
        }
        map.insert(
            code,
            AbbrevDecl {
                tag,
                has_children,
                attrs,
            },
        );
    }
    Ok(map)
}

