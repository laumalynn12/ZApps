use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct RawLineRow {
    pub(super) addr: u64,
    // 0-based index into the owning LineTable.files.
    pub(super) file_idx: u32,
    pub(super) line: u32,
    pub(super) col: u32,
    pub(super) end_seq: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct LineTable {
    pub(super) files: Vec<String>,
    pub(super) rows: Vec<RawLineRow>,
}

pub(super) fn join_path(path: &str, dir: &str, comp_dir: &str) -> String {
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

pub(super) fn parse_line_program(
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

