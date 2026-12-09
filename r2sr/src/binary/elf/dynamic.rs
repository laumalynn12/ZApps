use super::*;

#[inline]
pub(super) fn is_got_import_reloc(arch: Arch, r_type: u32) -> bool {
    match arch {
        Arch::AArch64 => matches!(r_type, 257 | 1025 | 1026),
        Arch::Arm => matches!(r_type, 2 | 21 | 22),
        Arch::X86_64 => matches!(r_type, 1 | 6 | 7),
        Arch::X86 => matches!(r_type, 1 | 6 | 7),
        Arch::RiscV32 | Arch::RiscV64 => matches!(r_type, 1 | 2 | 5),
        Arch::Ppc32 | Arch::Ppc64 => matches!(r_type, 1 | 20 | 21 | 38),
        _ => false,
    }
}

pub(super) fn va_to_off_segments(
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    file_len: usize,
    va: u64,
) -> Option<usize> {
    for seg in segments {
        if seg.p_type == PT_LOAD && va >= seg.vaddr {
            let delta = va - seg.vaddr;
            if delta < seg.filesz {
                let idx = usize::try_from(seg.offset.checked_add(delta)?).ok()?;
                if idx < file_len {
                    return Some(idx);
                }
            }
        }
    }
    for sec in sections {
        if sec.sh_type != 8
            && sec.addr > 0
            && va >= sec.addr
            && va < sec.addr.saturating_add(sec.size)
        {
            let idx = usize::try_from(sec.offset.checked_add(va - sec.addr)?).ok()?;
            if idx < file_len {
                return Some(idx);
            }
        }
    }
    None
}

pub(super) fn parse_dynamic_segment(
    data: &[u8],
    segments: &[SegmentInfo],
    is_64: bool,
    is_le: bool,
) -> Option<DynamicInfo> {
    let seg = segments.iter().find(|s| s.p_type == PT_DYNAMIC)?;
    let start = usize::try_from(seg.offset).ok()?;
    let bytes = slice_range(data, start as u64, seg.filesz)?;
    let step = if is_64 { 16usize } else { 8usize };
    let mut di = DynamicInfo::default();
    let max_entries = (bytes.len() / step).min(512);
    for i in 0..max_entries {
        let off = i * step;
        let (tag, val) = if is_64 {
            (
                read_u64(bytes, off, is_le).unwrap_or(0),
                read_u64(bytes, off + 8, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(bytes, off, is_le).unwrap_or(0) as u64,
                read_u32(bytes, off + 4, is_le).unwrap_or(0) as u64,
            )
        };
        match tag {
            0 => break,                              // DT_NULL
            2 => di.pltrelsz = val,                  // DT_PLTRELSZ
            3 => di.pltgot_va = val,                 // DT_PLTGOT
            4 => di.hash_va = val,                   // DT_HASH
            5 => di.strtab_va = val,                 // DT_STRTAB
            6 => di.symtab_va = val,                 // DT_SYMTAB
            7 => di.rela_va = val,                   // DT_RELA
            8 => di.relasz = val,                    // DT_RELASZ
            9 => di.relaent = val,                   // DT_RELAENT
            10 => di.strsz = val,                    // DT_STRSZ
            11 => di.syment = val,                   // DT_SYMENT
            12 => di.init_va = val,                  // DT_INIT
            17 => di.rel_va = val,                   // DT_REL
            18 => di.relsz = val,                    // DT_RELSZ
            19 => di.relent = val,                   // DT_RELENT
            20 => di.pltrel_is_rela = val == 7,      // DT_PLTREL (7 == DT_RELA)
            23 => di.jmprel_va = val,                // DT_JMPREL
            25 => di.init_array_va = val,            // DT_INIT_ARRAY
            27 => di.init_arraysz = val,             // DT_INIT_ARRAYSZ
            35 => di.relrsz = val,                   // DT_RELRSZ
            36 => di.relr_va = val,                  // DT_RELR
            0x6FFF_FEF5 => di.gnu_hash_va = val,     // DT_GNU_HASH
            0x7000_0003 => di.pac_plt = val != 0,    // DT_AARCH64_PAC_PLT
            0x6000_000F => di.android_rel_va = val,  // DT_ANDROID_REL
            0x6000_0010 => di.android_relsz = val,   // DT_ANDROID_RELSZ
            0x6000_0011 => di.android_rela_va = val, // DT_ANDROID_RELA
            0x6000_0012 => di.android_relasz = val,  // DT_ANDROID_RELASZ
            _ => {}
        }
    }
    Some(di)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn estimate_dynsym_count(
    data: &[u8],
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    di: &DynamicInfo,
    sym_off: usize,
    str_off: usize,
    entsize: usize,
    is_64: bool,
    is_le: bool,
) -> usize {
    if di.hash_va != 0 {
        if let Some(hoff) = va_to_off_segments(segments, sections, data.len(), di.hash_va) {
            if let Ok(nchain) = read_u32(data, hoff + 4, is_le) {
                let n = (nchain as usize).min(data.len().saturating_sub(sym_off) / entsize);
                if n > 0 {
                    return n;
                }
            }
        }
    }
    if di.gnu_hash_va != 0 {
        if let Some(goff) = va_to_off_segments(segments, sections, data.len(), di.gnu_hash_va) {
            if let (Ok(nbuckets), Ok(symoffset), Ok(bloom_size)) = (
                read_u32(data, goff, is_le),
                read_u32(data, goff + 4, is_le),
                read_u32(data, goff + 8, is_le),
            ) {
                let word_sz = if is_64 { 8usize } else { 4usize };
                let buckets_off = goff
                    .saturating_add(16)
                    .saturating_add((bloom_size as usize).saturating_mul(word_sz));
                let chains_off = buckets_off.saturating_add((nbuckets as usize).saturating_mul(4));
                let mut max_idx = symoffset;
                for i in 0..(nbuckets as usize).min(262_144) {
                    let b = read_u32(data, buckets_off + i * 4, is_le).unwrap_or(0);
                    if b > max_idx {
                        max_idx = b;
                    }
                }
                if max_idx >= symoffset && chains_off < data.len() {
                    let mut idx = max_idx;
                    while idx >= symoffset {
                        let c_off = chains_off
                            .saturating_add(((idx - symoffset) as usize).saturating_mul(4));
                        if c_off + 4 > data.len() {
                            break;
                        }
                        let w = read_u32(data, c_off, is_le).unwrap_or(1);
                        idx = idx.saturating_add(1);
                        if (w & 1) != 0 {
                            break;
                        }
                    }
                    let n = (idx as usize).min(data.len().saturating_sub(sym_off) / entsize);
                    if n > 0 {
                        return n;
                    }
                }
            }
        }
    }
    if str_off > sym_off {
        return ((str_off - sym_off) / entsize).min(250_000);
    }
    0
}

pub(super) fn collect_init_functions(
    data: &[u8],
    segments: &[SegmentInfo],
    sections: &[SectionInfo],
    dyn_info: Option<&DynamicInfo>,
    arch: Arch,
    is_64: bool,
    is_le: bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    let push_va = |v: u64, dst: &mut Vec<u64>| {
        if v == 0 || v == u64::MAX || (!is_64 && v == u32::MAX as u64) {
            return;
        }
        let norm = if arch == Arch::Arm { v & !1 } else { v };
        if va_to_off_segments(segments, sections, data.len(), norm).is_some() {
            dst.push(norm);
        }
    };

    if let Some(init_sec) = sections.iter().find(|s| s.name == ".init" && s.addr != 0) {
        push_va(init_sec.addr, &mut out);
    } else if let Some(di) = dyn_info {
        if di.init_va != 0 {
            push_va(di.init_va, &mut out);
        }
    }

    let ptr_sz = if is_64 { 8usize } else { 4usize };
    let mut saw_sec_array = false;
    for sec in sections {
        if sec.name == ".init_array"
            || sec.name == ".preinit_array"
            || sec.sh_type == 14
            || sec.sh_type == 16
        {
            saw_sec_array = true;
            if let Some(bytes) = slice_range(data, sec.offset, sec.size) {
                for off in (0..bytes.len().saturating_sub(ptr_sz - 1))
                    .step_by(ptr_sz)
                    .take(4096)
                {
                    let v = if is_64 {
                        read_u64(bytes, off, is_le).unwrap_or(0)
                    } else {
                        read_u32(bytes, off, is_le).unwrap_or(0) as u64
                    };
                    push_va(v, &mut out);
                }
            }
        }
    }
    if !saw_sec_array {
        if let Some(di) = dyn_info {
            if di.init_array_va != 0 && di.init_arraysz > 0 {
                if let Some(off) =
                    va_to_off_segments(segments, sections, data.len(), di.init_array_va)
                {
                    let len = usize::try_from(di.init_arraysz)
                        .unwrap_or(0)
                        .min(data.len().saturating_sub(off));
                    let bytes = &data[off..off + len];
                    for p in (0..bytes.len().saturating_sub(ptr_sz - 1))
                        .step_by(ptr_sz)
                        .take(4096)
                    {
                        let v = if is_64 {
                            read_u64(bytes, p, is_le).unwrap_or(0)
                        } else {
                            read_u32(bytes, p, is_le).unwrap_or(0) as u64
                        };
                        push_va(v, &mut out);
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub(super) fn skip_eh_value(bytes: &[u8], pos: usize, end: usize, enc: u8) -> Option<usize> {
    let sz = match enc & 0x0F {
        // Variable-length encodings: scan to the terminator byte.
        0x01 => return read_uleb128(bytes, pos, end).map(|(_, p)| p),
        0x09 => return read_sleb128_bounded(bytes, pos, end).map(|(_, p)| p),
        0x02 | 0x0A => 2,
        0x03 | 0x0B => 4,
        0x04 | 0x0C => 8,
        _ => return None,
    };
    let next = pos.checked_add(sz)?;
    if next <= end {
        Some(next)
    } else {
        None
    }
}

pub(super) fn skip_uleb128(bytes: &[u8], pos: usize, end: usize) -> Option<usize> {
    read_uleb128(bytes, pos, end).map(|(_, p)| p)
}

pub(super) fn read_uleb128(bytes: &[u8], mut pos: usize, end: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while pos < end {
        let b = bytes[pos];
        pos += 1;
        val |= ((b & 0x7F) as u64) << shift.min(56);
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}
