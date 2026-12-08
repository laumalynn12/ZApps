//! DWARF v2-v5 parser: compile units, subprograms (name, address range,
//! declaration file:line) and line programs (address -> source file/line/col).
//!
//! Compressed sections (.zdebug_*, SHF_COMPRESSED) are not decompressed.
//! Parsing is total on malformed input: every read is bounds-checked and a
//! failing compile unit is skipped instead of aborting the whole parse.

use crate::binary::elf::ElfBinary;
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct CuInfo {
    pub name: String,
    pub comp_dir: String,
    pub producer: String,
    pub version: u16,
}

#[derive(Debug, Clone)]
pub struct DwarfFunction {
    pub name: String,
    pub va: u64,
    pub end: u64,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Copy)]
struct LineRow {
    addr: u64,
    file_idx: u32,
    line: u32,
    col: u32,
    end_seq: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DwarfInfo {
    pub has_dwarf: bool,
    pub cus: Vec<CuInfo>,
    pub functions: Vec<DwarfFunction>,
    pub files: Vec<String>,
    rows: Vec<LineRow>,
}

impl DwarfInfo {
    pub fn parse(data: &[u8], elf: &ElfBinary) -> Self {
        let secs = DwarfSections::from_elf(data, elf);
        Self::parse_sections(&secs, elf.is_le)
    }

    pub(crate) fn parse_sections(secs: &DwarfSections, le: bool) -> Self {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_inner(secs, le)))
            .unwrap_or_default()
    }

    // "Line row" excludes end_sequence terminators, matching
    // `llvm-dwarfdump --debug-line` data rows and `readelf --debug-dump=decodedline`.
    pub fn line_row_count(&self) -> usize {
        self.rows.iter().filter(|r| !r.end_seq).count()
    }

    pub fn first_rows(&self, n: usize) -> Vec<(u64, String, u32, u32, bool)> {
        self.rows
            .iter()
            .take(n)
            .map(|r| {
                (
                    r.addr,
                    self.files
                        .get(r.file_idx as usize)
                        .cloned()
                        .unwrap_or_default(),
                    r.line,
                    r.col,
                    r.end_seq,
                )
            })
            .collect()
    }

    pub fn line_for(&self, va: u64) -> Option<(&str, u32, u32)> {
        let idx = self.rows.partition_point(|r| r.addr <= va);
        if idx == 0 {
            return None;
        }
        let row = &self.rows[idx - 1];
        if row.end_seq {
            return None;
        }
        let file = self.files.get(row.file_idx as usize)?;
        Some((file.as_str(), row.line, row.col))
    }

    pub fn function_at(&self, va: u64) -> Option<&DwarfFunction> {
        let idx = self.functions.partition_point(|f| f.va <= va);
        if idx == 0 {
            return None;
        }
        let f = &self.functions[idx - 1];
        if va < f.end || (f.end == f.va && va == f.va) {
            Some(f)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
pub struct DwarfSections<'a> {
    pub info: &'a [u8],
    pub abbrev: &'a [u8],
    pub str_tab: &'a [u8],
    pub line_str: &'a [u8],
    pub str_offsets: &'a [u8],
    pub line: &'a [u8],
    pub ranges: &'a [u8],
    pub rnglists: &'a [u8],
    pub addr: &'a [u8],
}

impl<'a> DwarfSections<'a> {
    pub fn from_elf(data: &'a [u8], elf: &ElfBinary) -> Self {
        fn sec<'x>(data: &'x [u8], elf: &ElfBinary, name: &str) -> &'x [u8] {
            elf.sections
                .iter()
                .find(|s| s.name == name)
                .map(|s| {
                    let start = s.offset as usize;
                    let end = start.saturating_add(s.size as usize).min(data.len());
                    if start < end {
                        &data[start..end]
                    } else {
                        &[]
                    }
                })
                .unwrap_or(&[])
        }
        Self {
            info: sec(data, elf, ".debug_info"),
            abbrev: sec(data, elf, ".debug_abbrev"),
            str_tab: sec(data, elf, ".debug_str"),
            line_str: sec(data, elf, ".debug_line_str"),
            str_offsets: sec(data, elf, ".debug_str_offsets"),
            line: sec(data, elf, ".debug_line"),
            ranges: sec(data, elf, ".debug_ranges"),
            rnglists: sec(data, elf, ".debug_rnglists"),
            addr: sec(data, elf, ".debug_addr"),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    le: bool,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], le: bool) -> Self {
        Self { buf, pos: 0, le }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("dwarf overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("dwarf eof")?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn uint(&mut self, n: usize) -> Result<u64, String> {
        let b = self.take(n)?;
        let mut v = 0u64;
        if self.le {
            for (i, &x) in b.iter().enumerate() {
                v |= (x as u64) << (i * 8);
            }
        } else {
            for &x in b {
                v = (v << 8) | x as u64;
            }
        }
        Ok(v)
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(self.uint(2)? as u16)
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(self.uint(4)? as u32)
    }

    fn u64(&mut self) -> Result<u64, String> {
        self.uint(8)
    }

    fn uleb(&mut self) -> Result<u64, String> {
        let mut v = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 64 {
                return Err("uleb overflow".into());
            }
            v |= ((byte & 0x7f) as u64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        Ok(v)
    }

    fn sleb(&mut self) -> Result<i64, String> {
        let mut v: i64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 64 {
                return Err("sleb overflow".into());
            }
            v |= ((byte & 0x7f) as i64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                break;
            }
        }
        Ok(v)
    }

    fn cstr(&mut self) -> Result<String, String> {
        let start = self.pos;
        match self.buf[start..].iter().position(|&b| b == 0) {
            Some(off) => {
                let s = String::from_utf8_lossy(&self.buf[start..start + off]).into_owned();
                self.pos = start + off + 1;
                Ok(s)
            }
            None => Err("dwarf cstr eof".into()),
        }
    }
}

fn read_at(buf: &[u8], off: u64, n: usize, le: bool) -> Option<u64> {
    let start = usize::try_from(off).ok()?;
    let b = buf.get(start..start.checked_add(n)?)?;
    let mut v = 0u64;
    if le {
        for (i, &x) in b.iter().enumerate() {
            v |= (x as u64) << (i * 8);
        }
    } else {
        for &x in b {
            v = (v << 8) | x as u64;
        }
    }
    Some(v)
}

fn read_offset(r: &mut Reader, dwarf64: bool) -> Result<u64, String> {
    if dwarf64 {
        r.u64()
    } else {
        Ok(r.u32()? as u64)
    }
}

fn default_bases(dwarf64: bool) -> (usize, usize) {
    if dwarf64 {
        (16, 16)
    } else {
        (8, 8)
    }
}

#[derive(Debug, Clone)]
enum Val {
    Addr(u64),
    Data(u64),
    Str(String),
    SecOff(u64),
    Other,
}

struct FormCtx<'a> {
    secs: &'a DwarfSections<'a>,
    le: bool,
    dwarf64: bool,
    addr_size: usize,
    version: u16,
    addr_base: usize,
    str_offsets_base: usize,
}

impl<'a> FormCtx<'a> {
    fn resolve_str(&self, tab: &[u8], off: u64) -> String {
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

    fn resolve_strx(&self, idx: u64) -> String {
        let esz: u64 = if self.dwarf64 { 8 } else { 4 };
        let byte_off = (self.str_offsets_base as u64).saturating_add(idx.saturating_mul(esz));
        match read_at(self.secs.str_offsets, byte_off, esz as usize, self.le) {
            Some(off) => self.resolve_str(self.secs.str_tab, off),
            None => String::new(),
        }
    }

    fn resolve_addrx(&self, idx: u64) -> Result<u64, String> {
        let byte_off = (self.addr_base as u64)
            .saturating_add(idx.saturating_mul(self.addr_size as u64));
        read_at(self.secs.addr, byte_off, self.addr_size, self.le)
            .ok_or_else(|| "addrx oob".to_string())
    }
}

fn read_form(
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
            Val::Str(ctx.resolve_str(ctx.secs.str_tab, off))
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
            Val::Str(ctx.resolve_str(ctx.secs.line_str, off))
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
struct AbbrevDecl {
    tag: u16,
    has_children: bool,
    attrs: Vec<(u16, u16, Option<i64>)>,
}

fn parse_abbrev_table(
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

const AT_NAME: u16 = 0x03;
const AT_LOW_PC: u16 = 0x11;
const AT_HIGH_PC: u16 = 0x12;
const AT_STMT_LIST: u16 = 0x10;
const AT_COMP_DIR: u16 = 0x1b;
const AT_PRODUCER: u16 = 0x25;
const AT_DECL_LINE: u16 = 0x3b;
const AT_DECL_FILE: u16 = 0x3a;
const AT_ABSTRACT_ORIGIN: u16 = 0x31;
const AT_SPECIFICATION: u16 = 0x47;
const AT_ENTRY_PC: u16 = 0x52;
const AT_RANGES: u16 = 0x55;
const AT_LINKAGE_NAME: u16 = 0x6e;
const AT_STR_OFFSETS_BASE: u16 = 0x72;
const AT_ADDR_BASE: u16 = 0x73;
const AT_RNGLISTS_BASE: u16 = 0x74;

const TAG_SUBPROGRAM: u16 = 0x2e;
const TAG_NAMESPACE: u16 = 0x39;
const TAG_CLASS_TYPE: u16 = 0x02;
const TAG_STRUCTURE_TYPE: u16 = 0x13;
const TAG_UNION_TYPE: u16 = 0x17;

type Attrs = Vec<(u16, u16, Val)>;

fn get_attr<'x>(attrs: &'x Attrs, code: u16) -> Option<&'x Val> {
    attrs.iter().find(|(a, _, _)| *a == code).map(|(_, _, v)| v)
}

fn get_form_attr<'x>(attrs: &'x Attrs, code: u16) -> Option<(u16, &'x Val)> {
    attrs
        .iter()
        .find(|(a, _, _)| *a == code)
        .map(|(_, f, v)| (*f, v))
}

fn attr_str(attrs: &Attrs, code: u16) -> Option<String> {
    match get_attr(attrs, code) {
        Some(Val::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn attr_addr(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::Addr(a)) => Some(*a),
        _ => None,
    }
}

fn attr_data(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::Data(d)) => Some(*d),
        Some(Val::Addr(a)) => Some(*a),
        _ => None,
    }
}

fn attr_secoff(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::SecOff(o)) => Some(*o),
        Some(Val::Data(d)) => Some(*d),
        _ => None,
    }
}

struct RawDie {
    // Absolute offset in .debug_info.
    offset: u64,
    tag: u16,
    parent: Option<usize>,
    attrs: Attrs,
}

fn ref_target_offset(form: u16, val: &Val, cu_offset: u64) -> Option<u64> {
    let v = match val {
        Val::Data(d) => *d,
        Val::Addr(a) => *a,
        _ => return None,
    };
    // DW_FORM_ref_addr (0x10) is absolute; ref1/2/4/8/udata are CU-relative.
    if form == 0x10 {
        Some(v)
    } else {
        Some(cu_offset.saturating_add(v))
    }
}

/// Resolve one attribute for a DIE: the DIE's own value wins, otherwise
/// follow DW_AT_specification then DW_AT_abstract_origin recursively.
/// Returns the value and the index of the DIE that provided it.
fn resolve_die_attr(
    dies: &[RawDie],
    by_offset: &HashMap<u64, usize>,
    start: usize,
    code: u16,
    cu_offset: u64,
) -> Option<(Val, usize)> {
    let mut idx = start;
    let mut seen = std::collections::HashSet::new();
    loop {
        if !seen.insert(idx) {
            return None;
        }
        let die = &dies[idx];
        if let Some(v) = get_attr(&die.attrs, code) {
            return Some((v.clone(), idx));
        }
        let mut next = None;
        for link in [AT_SPECIFICATION, AT_ABSTRACT_ORIGIN] {
            if let Some((form, val)) = get_form_attr(&die.attrs, link) {
                if let Some(off) = ref_target_offset(form, val, cu_offset) {
                    if let Some(&t) = by_offset.get(&off) {
                        next = Some(t);
                        break;
                    }
                }
            }
        }
        idx = next?;
    }
}

fn qualified_name(
    dies: &[RawDie],
    by_offset: &HashMap<u64, usize>,
    source_idx: usize,
    own: &str,
    cu_offset: u64,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = dies[source_idx].parent;
    let mut seen = std::collections::HashSet::new();
    while let Some(pi) = cur {
        if !seen.insert(pi) {
            break;
        }
        let d = &dies[pi];
        if matches!(
            d.tag,
            TAG_NAMESPACE | TAG_CLASS_TYPE | TAG_STRUCTURE_TYPE | TAG_UNION_TYPE
        ) {
            if let Some((Val::Str(s), _)) = resolve_die_attr(dies, by_offset, pi, AT_NAME, cu_offset)
            {
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
        cur = d.parent;
    }
    parts.reverse();
    parts.push(own.to_string());
    parts.join("::")
}

fn parse_debug_ranges(buf: &[u8], offset: u64, addr_size: usize, le: bool) -> Vec<(u64, u64)> {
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

fn rnglist_offset_in_contribution(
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

fn rnglist_offset(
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

fn parse_rnglist_at(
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

fn resolve_ranges(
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
struct RawLineRow {
    addr: u64,
    // 0-based index into the owning LineTable.files.
    file_idx: u32,
    line: u32,
    col: u32,
    end_seq: bool,
}

#[derive(Debug, Clone, Default)]
struct LineTable {
    files: Vec<String>,
    rows: Vec<RawLineRow>,
}

fn join_path(path: &str, dir: &str, comp_dir: &str) -> String {
    if path.starts_with('/') {
        return path.to_string();
    }
    let base = if dir.is_empty() || dir == "." {
        comp_dir.to_string()
    } else if dir.starts_with('/') {
        dir.to_string()
    } else if comp_dir.is_empty() {
        dir.to_string()
    } else {
        format!("{comp_dir}/{dir}")
    };
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        format!("/{path}")
    } else {
        format!("{base}/{path}")
    }
}

fn parse_line_program(
    secs: &DwarfSections,
    offset: u64,
    le: bool,
    comp_dir: &str,
    cu_addr_size: usize,
) -> Result<LineTable, String> {
    let start = usize::try_from(offset).map_err(|_| "line offset".to_string())?;
    let buf = secs.line.get(start..).ok_or("line offset oob")?;
    let mut r = Reader::new(buf, le);
    let first = r.u32()?;
    let (dwarf64, unit_total) = if first == 0xffff_ffff {
        let len = r.u64()?;
        (true, 12usize.saturating_add(len as usize))
    } else {
        (false, 4usize.saturating_add(first as usize))
    };
    let version = r.u16()?;
    let mut addr_size = cu_addr_size.max(1);
    let mut min_len: u64 = 1;
    let mut default_is_stmt = true;
    let mut line_base: i64 = -5;
    let mut line_range: u64 = 14;
    let mut opcode_base: u64 = 13;
    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();

    if version >= 5 {
        addr_size = (r.u8()? as usize).max(1);
        let _seg = r.u8()?;
        let _header_length = read_offset(&mut r, dwarf64)?;
        min_len = r.u8()? as u64;
        let _max_ops = r.u8()?;
        default_is_stmt = r.u8()? != 0;
        line_base = r.u8()? as i8 as i64;
        line_range = r.u8()? as u64;
        opcode_base = r.u8()? as u64;
        r.take(opcode_base.saturating_sub(1) as usize)?;
        let (addr_base, str_base) = default_bases(dwarf64);
        let ctx = FormCtx {
            secs,
            le,
            dwarf64,
            addr_size,
            version,
            addr_base,
            str_offsets_base: str_base,
        };
        let read_formats = |r: &mut Reader| -> Result<Vec<(u16, u16, Option<i64>)>, String> {
            let count = r.uleb()? as usize;
            let mut fmts = Vec::with_capacity(count);
            for _ in 0..count {
                let ct = r.uleb()? as u16;
                let f = r.uleb()? as u16;
                let imp = if f == 0x21 {
                    Some(r.sleb()?)
                } else {
                    None
                };
                fmts.push((ct, f, imp));
            }
            Ok(fmts)
        };
        let dir_fmts = read_formats(&mut r)?;
        let dir_count = r.uleb()? as usize;
        for _ in 0..dir_count {
            let mut path = String::new();
            for (ct, f, imp) in &dir_fmts {
                let (_, v) = read_form(&mut r, *f, *imp, &ctx)?;
                if *ct == 0x01 {
                    if let Val::Str(s) = v {
                        path = s;
                    }
                }
            }
            dirs.push(path);
        }
        let file_fmts = read_formats(&mut r)?;
        let file_count = r.uleb()? as usize;
        for _ in 0..file_count {
            let mut path = String::new();
            let mut dir_idx: u64 = 0;
            for (ct, f, imp) in &file_fmts {
                let (_, v) = read_form(&mut r, *f, *imp, &ctx)?;
                match (*ct, &v) {
                    (0x01, Val::Str(s)) => path = s.clone(),
                    (0x02, Val::Data(d)) => dir_idx = *d,
                    (0x02, Val::Addr(a)) => dir_idx = *a,
                    _ => {}
                }
            }
            let dir = dirs.get(dir_idx as usize).map(|s| s.as_str()).unwrap_or("");
            files.push(join_path(&path, dir, comp_dir));
        }
    } else {
        let _header_length = read_offset(&mut r, dwarf64)?;
        min_len = r.u8()? as u64;
        if version >= 4 {
            let _max_ops = r.u8()?;
        }
        default_is_stmt = r.u8()? != 0;
        line_base = r.u8()? as i8 as i64;
        line_range = r.u8()? as u64;
        opcode_base = r.u8()? as u64;
        r.take(opcode_base.saturating_sub(1) as usize)?;
        loop {
            let d = r.cstr()?;
            if d.is_empty() {
                break;
            }
            dirs.push(d);
        }
        loop {
            let name = r.cstr()?;
            if name.is_empty() {
                break;
            }
            let di = r.uleb()?;
            let _mtime = r.uleb()?;
            let _size = r.uleb()?;
            let dir = dirs.get(di as usize).map(|s| s.as_str()).unwrap_or("");
            files.push(join_path(&name, dir, comp_dir));
        }
    }

    let range = if line_range == 0 { 1 } else { line_range };
    let mut table = LineTable {
        files,
        rows: Vec::new(),
    };
    let mut addr: u64 = 0;
    // DWARF5 file indexes are 0-based; earlier versions are 1-based.
    let initial_file: u32 = if version >= 5 { 0 } else { 1 };
    let mut file: u32 = initial_file;
    let mut line: i64 = 1;
    let mut col: u32 = 0;
    let mut is_stmt = default_is_stmt;

    while r.pos < unit_total && r.remaining() > 0 {
        let op = r.u8()?;
        if op == 0 {
            let ext_len = r.uleb()? as usize;
            let ext_start = r.pos;
            let sub = r.u8()?;
            match sub {
                1 => {
                    table.rows.push(RawLineRow {
                        addr,
                        file_idx: if version >= 5 { file } else { file.saturating_sub(1) },
                        line: line.max(0) as u32,
                        col,
                        end_seq: true,
                    });
                    addr = 0;
                    file = initial_file;
                    line = 1;
                    col = 0;
                    is_stmt = default_is_stmt;
                }
                2 => {
                    addr = r.uint(addr_size)?;
                }
                3 => {
                    let name = r.cstr()?;
                    let _di = r.uleb()?;
                    let _mt = r.uleb()?;
                    let _sz = r.uleb()?;
                    table.files.push(join_path(&name, comp_dir, comp_dir));
                }
                4 => {
                    let _disc = r.uleb()?;
                }
                _ => {}
            }
            let want = ext_start.saturating_add(ext_len.saturating_sub(1));
            if r.pos < want {
                r.take(want - r.pos)?;
            }
        } else if (op as u64) < opcode_base {
            match op {
                1 => {
                    // DW_LNS_copy appends a row but does not reset the column register.
                    table.rows.push(RawLineRow {
                        addr,
                        file_idx: if version >= 5 { file } else { file.saturating_sub(1) },
                        line: line.max(0) as u32,
                        col,
                        end_seq: false,
                    });
                }
                2 => {
                    let adv = r.uleb()?;
                    addr = addr.wrapping_add(adv.wrapping_mul(min_len));
                }
                3 => {
                    let d = r.sleb()?;
                    line = line.saturating_add(d);
                }
                4 => {
                    file = r.uleb()? as u32;
                }
                5 => {
                    col = r.uleb()? as u32;
                }
                6 => is_stmt = !is_stmt,
                // 7=set_basic_block, 10=set_prologue_end, 11=set_epilogue_begin: no operands.
                7 | 10 | 11 => {}
                8 => {
                    // DW_LNS_const_add_pc: advance by the maximum special-opcode
                    // advance ((255 - opcode_base) / line_range) * min_len, then copy.
                    let adv = (255u64.saturating_sub(opcode_base) / range).wrapping_mul(min_len);
                    addr = addr.wrapping_add(adv);
                    table.rows.push(RawLineRow {
                        addr,
                        file_idx: if version >= 5 { file } else { file.saturating_sub(1) },
                        line: line.max(0) as u32,
                        col,
                        end_seq: false,
                    });
                }
                9 => {
                    // DW_LNS_fixed_advance_pc: uhalf operand, advance, then copy.
                    let off = r.u16()? as u64;
                    addr = addr.wrapping_add(off);
                    table.rows.push(RawLineRow {
                        addr,
                        file_idx: if version >= 5 { file } else { file.saturating_sub(1) },
                        line: line.max(0) as u32,
                        col,
                        end_seq: false,
                    });
                }
                12 => {
                    let _isa = r.uleb()?;
                }
                _ => {}
            }
            let _ = is_stmt;
        } else {
            let adj = op as u64 - opcode_base;
            let op_advance = adj / range;
            let line_advance = line_base + (adj % range) as i64;
            addr = addr.wrapping_add(op_advance.wrapping_mul(min_len));
            line = line.saturating_add(line_advance);
            table.rows.push(RawLineRow {
                addr,
                file_idx: if version >= 5 { file } else { file.saturating_sub(1) },
                line: line.max(0) as u32,
                col,
                end_seq: false,
            });
        }
    }
    Ok(table)
}

type AbbrevCache = HashMap<u64, HashMap<u64, AbbrevDecl>>;

fn parse_one_cu(
    secs: &DwarfSections,
    le: bool,
    abbrev_cache: &mut AbbrevCache,
    cu_buf: &[u8],
    cu_offset: u64,
) -> Result<(CuInfo, Vec<DwarfFunction>, Option<LineTable>), String> {
    let mut r = Reader::new(cu_buf, le);
    let first = r.u32()?;
    let dwarf64 = if first == 0xffff_ffff {
        r.u64()?;
        true
    } else {
        false
    };
    let version = r.u16()?;
    let (addr_size_raw, abbrev_offset) = if version >= 5 {
        let _unit_type = r.u8()?;
        let asz = r.u8()? as usize;
        let ao = read_offset(&mut r, dwarf64)?;
        (asz, ao)
    } else {
        let ao = read_offset(&mut r, dwarf64)?;
        let asz = r.u8()? as usize;
        (asz, ao)
    };
    let addr_size = if addr_size_raw == 0 { 8 } else { addr_size_raw };
    let abbrev_off_usize = usize::try_from(abbrev_offset).unwrap_or(usize::MAX);
    let abbrev = abbrev_cache
        .entry(abbrev_offset)
        .or_insert_with(|| {
            parse_abbrev_table(secs.abbrev, abbrev_off_usize, le).unwrap_or_default()
        })
        .clone();

    let (def_addr_base, def_str_base) = default_bases(dwarf64);
    let mut ctx = FormCtx {
        secs,
        le,
        dwarf64,
        addr_size,
        version,
        addr_base: def_addr_base,
        str_offsets_base: def_str_base,
    };
    let mut rnglists_base: usize = if dwarf64 { 20 } else { 12 };
    let mut cu = CuInfo {
        version,
        ..CuInfo::default()
    };
    let mut stmt_list: Option<u64> = None;
    let mut dies: Vec<RawDie> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();

    while r.remaining() > 0 {
        let die_offset = cu_offset + r.pos as u64;
        let code = r.uleb()?;
        if code == 0 {
            stack.pop();
            continue;
        }
        let Some(decl) = abbrev.get(&code) else {
            return Err("unknown abbrev code".into());
        };
        let mut attrs: Attrs = Vec::with_capacity(decl.attrs.len());
        for (attr, form, implicit) in &decl.attrs {
            let (eff_form, val) = read_form(&mut r, *form, *implicit, &ctx)?;
            attrs.push((*attr, eff_form, val));
        }
        let is_first = dies.is_empty();
        let die_idx = dies.len();
        dies.push(RawDie {
            offset: die_offset,
            tag: decl.tag,
            parent: stack.last().copied(),
            attrs: attrs.clone(),
        });
        if decl.has_children {
            stack.push(die_idx);
        }
        if is_first {
            if let Some(s) = attr_str(&attrs, AT_NAME) {
                cu.name = s;
            }
            if let Some(s) = attr_str(&attrs, AT_COMP_DIR) {
                cu.comp_dir = s;
            }
            if let Some(s) = attr_str(&attrs, AT_PRODUCER) {
                cu.producer = s;
            }
            stmt_list = attr_secoff(&attrs, AT_STMT_LIST);
            if let Some(v) = attr_secoff(&attrs, AT_ADDR_BASE) {
                ctx.addr_base = usize::try_from(v).unwrap_or(usize::MAX);
            }
            if let Some(v) = attr_secoff(&attrs, AT_STR_OFFSETS_BASE) {
                ctx.str_offsets_base = usize::try_from(v).unwrap_or(usize::MAX);
            }
            if let Some(v) = attr_secoff(&attrs, AT_RNGLISTS_BASE) {
                rnglists_base = usize::try_from(v).unwrap_or(usize::MAX);
            }
        }
    }

    let line_table = stmt_list.and_then(|off| {
        parse_line_program(secs, off, le, &cu.comp_dir, addr_size).ok()
    });
    // Second pass: concrete subprograms only. Name/location may live solely
    // on the DW_AT_specification/abstract-origin target DIE (in-class methods),
    // while the address range comes from the concrete DIE itself.
    let by_offset: HashMap<u64, usize> = dies
        .iter()
        .enumerate()
        .map(|(i, d)| (d.offset, i))
        .collect();
    let resolve_data = |idx: usize, code: u16| -> u64 {
        match resolve_die_attr(&dies, &by_offset, idx, code, cu_offset) {
            Some((Val::Data(d), _)) => d,
            Some((Val::Addr(a), _)) => a,
            _ => 0,
        }
    };
    let mut functions: Vec<DwarfFunction> = Vec::new();
    for (idx, die) in dies.iter().enumerate() {
        if die.tag != TAG_SUBPROGRAM {
            continue;
        }
        let attrs = &die.attrs;
        let mut va = attr_addr(attrs, AT_ENTRY_PC).or_else(|| attr_addr(attrs, AT_LOW_PC));
        let mut end: Option<u64> = None;
        match get_attr(attrs, AT_HIGH_PC) {
            Some(Val::Addr(a)) => end = Some(*a),
            Some(Val::Data(d)) => {
                if let Some(v) = va {
                    end = Some(v.wrapping_add(*d));
                }
            }
            _ => {}
        }
        let ranges = match get_form_attr(attrs, AT_RANGES) {
            Some((form, val)) => resolve_ranges(
                secs,
                le,
                dwarf64,
                version,
                addr_size,
                form,
                val,
                rnglists_base,
                ctx.addr_base,
            ),
            None => Vec::new(),
        };
        if va.is_none() {
            va = ranges.first().map(|r| r.0);
        }
        if end.is_none() {
            end = ranges.last().map(|r| r.1);
        }
        // Pure declarations have no address and are not concrete functions.
        let Some(start_va) = va else { continue };
        let end_va = end.unwrap_or(start_va);

        let named = resolve_die_attr(&dies, &by_offset, idx, AT_NAME, cu_offset)
            .and_then(|(v, src)| match v {
                Val::Str(s) => Some((s, src)),
                _ => None,
            });
        let (raw_name, src_idx, qualify) = match named {
            Some((s, src)) => (s, src, true),
            None => match resolve_die_attr(&dies, &by_offset, idx, AT_LINKAGE_NAME, cu_offset) {
                Some((Val::Str(s), src)) => (s, src, false),
                _ => (String::new(), idx, false),
            },
        };
        let name = if raw_name.is_empty() {
            format!("sub_{start_va:x}")
        } else if qualify {
            qualified_name(&dies, &by_offset, src_idx, &raw_name, cu_offset)
        } else {
            raw_name
        };

        let decl_file_raw = resolve_data(idx, AT_DECL_FILE);
        let decl_line = resolve_data(idx, AT_DECL_LINE) as u32;
        let file = match &line_table {
            Some(lt) => {
                // DW_AT_decl_file is 0-based in DWARF5, 1-based before it.
                let file_idx = if version >= 5 {
                    Some(decl_file_raw as usize)
                } else if decl_file_raw >= 1 {
                    Some((decl_file_raw - 1) as usize)
                } else {
                    None
                };
                file_idx
                    .and_then(|i| lt.files.get(i))
                    .cloned()
                    .unwrap_or_default()
            }
            None => String::new(),
        };
        functions.push(DwarfFunction {
            name,
            va: start_va,
            end: end_va,
            file,
            line: decl_line,
        });
    }
    Ok((cu, functions, line_table))
}

fn parse_inner(secs: &DwarfSections, le: bool) -> DwarfInfo {
    let mut info = DwarfInfo::default();
    if secs.info.is_empty() {
        return info;
    }
    info.has_dwarf = true;
    let mut abbrev_cache: AbbrevCache = HashMap::new();
    let mut file_intern: HashMap<String, u32> = HashMap::new();
    let mut pos = 0usize;
    while pos < secs.info.len() {
        let slice = &secs.info[pos..];
        let mut probe = Reader::new(slice, le);
        let first = match probe.u32() {
            Ok(v) => v,
            Err(_) => break,
        };
        let (dwarf64, unit_len) = if first == 0xffff_ffff {
            match probe.u64() {
                Ok(v) => (true, v),
                Err(_) => break,
            }
        } else {
            (false, first as u64)
        };
        if unit_len == 0 {
            break;
        }
        let header_size: usize = if dwarf64 { 12 } else { 4 };
        let cu_total = header_size.saturating_add(unit_len as usize);
        let cu_end = pos.saturating_add(cu_total).min(secs.info.len());
        let cu_buf = &secs.info[pos..cu_end];
        if let Ok((cu, functions, line_table)) =
            parse_one_cu(secs, le, &mut abbrev_cache, cu_buf, pos as u64)
        {
            if let Some(lt) = &line_table {
                for row in &lt.rows {
                    let Some(path) = lt.files.get(row.file_idx as usize) else {
                        continue;
                    };
                    let gidx = *file_intern.entry(path.clone()).or_insert_with(|| {
                        let idx = info.files.len() as u32;
                        info.files.push(path.clone());
                        idx
                    });
                    info.rows.push(LineRow {
                        addr: row.addr,
                        file_idx: gidx,
                        line: row.line,
                        col: row.col,
                        end_seq: row.end_seq,
                    });
                }
            }
            info.cus.push(cu);
            info.functions.extend(functions);
        }
        if cu_total == 0 {
            break;
        }
        pos = pos.saturating_add(cu_total);
    }
    info.functions
        .sort_by(|a, b| a.va.cmp(&b.va).then_with(|| a.name.cmp(&b.name)));
    info.functions.dedup_by(|a, b| a.va == b.va && a.name == b.name);
    info.rows.sort_by_key(|r| r.addr);
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_v4() -> (DwarfSections<'static>, Vec<u8>, Vec<u8>, Vec<u8>) {
        // .debug_abbrev: CU(1) + subprogram(2)
        let mut abbrev: Vec<u8> = Vec::new();
        abbrev.extend_from_slice(&[1, 0x11, 1]); // code 1, CU tag, children
        for (a, f) in [(0x03u8, 0x08u8), (0x1b, 0x08), (0x10, 0x17), (0x25, 0x08)] {
            abbrev.extend_from_slice(&[a, f]);
        }
        abbrev.extend_from_slice(&[0, 0]);
        abbrev.extend_from_slice(&[2, 0x2e, 0]); // code 2, subprogram, no children
        for (a, f) in [
            (0x03u8, 0x08u8),
            (0x11, 0x01),
            (0x12, 0x06),
            (0x3a, 0x0b),
            (0x3b, 0x0b),
        ] {
            abbrev.extend_from_slice(&[a, f]);
        }
        abbrev.extend_from_slice(&[0, 0, 0]);

        // .debug_line v4: one file test.c in /tmp/fix, row at 0x1000 line 7.
        let mut line_body: Vec<u8> = Vec::new();
        // header after unit_length(4)+version(2): header_length(4) placeholder patched later
        let mut lp: Vec<u8> = Vec::new();
        lp.extend_from_slice(&4u16.to_le_bytes()); // version
        let header_len_pos = lp.len();
        lp.extend_from_slice(&0u32.to_le_bytes());
        lp.extend_from_slice(&[1, 1, 1, (-5i8) as u8, 14, 13]); // v4: min,max_ops,default,base,range,opcode_base
        lp.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // std lens
        lp.extend_from_slice(b"/tmp/fix\0\0");
        lp.extend_from_slice(b"test.c\0");
        lp.extend_from_slice(&[0, 0, 0, 0]); // dir_idx=0, mtime=0, size=0, empty-name terminator
        let header_length = (lp.len() - header_len_pos - 4) as u32;
        lp[header_len_pos..header_len_pos + 4].copy_from_slice(&header_length.to_le_bytes());
        // program: set_address 0x1000, advance_line +6, copy, end_sequence
        lp.extend_from_slice(&[0, 9, 2]);
        lp.extend_from_slice(&0x1000u64.to_le_bytes());
        lp.extend_from_slice(&[3, 6, 1]);
        lp.extend_from_slice(&[2, 4, 0, 1, 1]); // advance_pc 4, then end_sequence at 0x1004
        let total_len = (lp.len() + 4) as u32;
        line_body.extend_from_slice(&total_len.to_le_bytes());
        line_body.extend_from_slice(&lp);
        // File entry above uses directory index 0 (= /tmp/fix).

        // .debug_info: one CU, CU DIE + one subprogram DIE + null
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&4u16.to_le_bytes()); // version 4
        body.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
        body.push(8); // addr size
        body.push(1); // CU code
        body.extend_from_slice(b"test.c\0");
        body.extend_from_slice(b"/tmp/fix\0");
        body.extend_from_slice(&0u32.to_le_bytes()); // stmt_list
        body.extend_from_slice(b"synthetic gcc\0");
        body.push(2); // subprogram code
        body.extend_from_slice(b"helper\0");
        body.extend_from_slice(&0x1000u64.to_le_bytes());
        body.extend_from_slice(&0x20u32.to_le_bytes());
        body.push(1); // decl_file
        body.push(7); // decl_line
        body.push(0); // null DIE
        let mut info_bytes: Vec<u8> = Vec::new();
        info_bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info_bytes.extend_from_slice(&body);

        let secs = DwarfSections {
            info: Box::leak(info_bytes.clone().into_boxed_slice()),
            abbrev: Box::leak(abbrev.clone().into_boxed_slice()),
            str_tab: &[],
            line_str: &[],
            str_offsets: &[],
            line: Box::leak(line_body.clone().into_boxed_slice()),
            ranges: &[],
            rnglists: &[],
            addr: &[],
        };
        (secs, info_bytes, abbrev, line_body)
    }

    #[test]
    fn parses_synthetic_v4_cu_function_and_line() {
        let (secs, _, _, _) = synthetic_v4();
        let info = DwarfInfo::parse_sections(&secs, true);
        assert!(info.has_dwarf);
        assert_eq!(info.cus.len(), 1);
        assert_eq!(info.cus[0].name, "test.c");
        assert_eq!(info.cus[0].comp_dir, "/tmp/fix");
        assert_eq!(info.functions.len(), 1);
        let f = &info.functions[0];
        assert_eq!(f.name, "helper");
        assert_eq!(f.va, 0x1000);
        assert_eq!(f.end, 0x1020);
        assert_eq!(f.line, 7);
        let (file, line, _col) = info.line_for(0x1000).expect("line row at 0x1000");
        assert!(file.ends_with("test.c"), "file={file}");
        assert_eq!(line, 7);
        assert!(info.line_for(0x5000).is_none());
        let at = info.function_at(0x1010).expect("containing function");
        assert_eq!(at.name, "helper");
    }

    #[test]
    fn empty_sections_mean_no_dwarf() {
        let secs = DwarfSections {
            info: &[],
            abbrev: &[],
            str_tab: &[],
            line_str: &[],
            str_offsets: &[],
            line: &[],
            ranges: &[],
            rnglists: &[],
            addr: &[],
        };
        let info = DwarfInfo::parse_sections(&secs, true);
        assert!(!info.has_dwarf);
        assert!(info.functions.is_empty());
        assert!(info.line_for(0x1000).is_none());
    }
}
