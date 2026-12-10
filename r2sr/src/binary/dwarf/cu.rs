use super::*;

pub(super) type AbbrevCache = HashMap<u64, HashMap<u64, AbbrevDecl>>;

pub(super) fn parse_one_cu(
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
            parse_abbrev_table(&secs.abbrev, abbrev_off_usize, le).unwrap_or_default()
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
            if let Some(s) = attr_str(&attrs, AT_DWO_NAME)
                .or_else(|| attr_str(&attrs, AT_GNU_DWO_NAME))
            {
                cu.dwo_name = s;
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

pub(super) fn parse_inner(secs: &DwarfSections, le: bool) -> DwarfInfo {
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

