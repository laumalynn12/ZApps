use super::*;

pub(super) const MIN_STRING_CHARS: usize = 4;

/// Initial capacity for a string buffer scanning `bytes` bytes: about
/// one string per 128 bytes on typical data, capped to bound
/// over-allocation on sparse inputs.
pub(super) fn initial_strings_capacity(bytes: usize) -> usize {
    (bytes / 128).min(262_144)
}

pub fn scan_strings(data: &[u8], elf: &ElfBinary) -> Vec<StringEntry> {
    let target_sections = string_sections(data, elf);

    let total_bytes: usize = target_sections.iter().map(|&(_, _, s, e)| e - s).sum();
    let mut results = Vec::with_capacity(initial_strings_capacity(total_bytes));
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(SCAN_THREADS);
    if threads > 1 && total_bytes >= PARALLEL_SCAN_MIN_BYTES {
        if let Some(par) = scan_strings_parallel(data, &target_sections, threads) {
            results = par;
            results.sort_unstable_by_key(|s| s.va);
            return results;
        }
        // No safe split point (or a worker panicked): fall through to the
        // single-threaded scan, which always yields the same entries.
    }

    for (sec_idx, base_va, start, end) in target_sections {
        scan_ascii_range(data, sec_idx, base_va, start, start, end, &mut results);
    }
    results.sort_unstable_by_key(|s| s.va);
    results
}

/// Sections (or LOAD segments for sectionless files) to scan for strings,
/// as `(section_idx, base_va, file_start, file_end)`.
pub(super) fn string_sections(data: &[u8], elf: &ElfBinary) -> Vec<(u16, u64, usize, usize)> {
    if !elf.sections.is_empty() {
        elf.sections
            .iter()
            .enumerate()
            .filter(|(_, s)| is_string_section(&s.name, s.sh_type, s.flags))
            .filter_map(|(idx, s)| {
                let start = usize::try_from(s.offset).ok()?;
                let len = usize::try_from(s.size).ok()?;
                let end = start.checked_add(len)?.min(data.len());
                if end > start {
                    Some((idx as u16, s.addr, start, end))
                } else {
                    None
                }
            })
            .collect()
    } else {
        // Sectionless stripped ELF fallback: non-exec LOAD first, or readable LOAD if merged (e.g. GNU ld).
        let mut non_exec: Vec<(u16, u64, usize, usize)> = elf
            .segments
            .iter()
            .enumerate()
            .filter(|(_, seg)| seg.p_type == 1 && (seg.flags & 1) == 0 && seg.filesz > 0)
            .filter_map(|(idx, seg)| {
                let start = usize::try_from(seg.offset).ok()?;
                let len = usize::try_from(seg.filesz).ok()?;
                let end = start.checked_add(len)?.min(data.len());
                (end > start).then_some((idx as u16, seg.vaddr, start, end))
            })
            .collect();
        if non_exec.is_empty() {
            non_exec = elf
                .segments
                .iter()
                .enumerate()
                .filter(|(_, seg)| seg.p_type == 1 && (seg.flags & 4) != 0 && seg.filesz > 0)
                .filter_map(|(idx, seg)| {
                    let start = usize::try_from(seg.offset).ok()?;
                    let len = usize::try_from(seg.filesz).ok()?;
                    let end = start.checked_add(len)?.min(data.len());
                    (end > start).then_some((idx as u16, seg.vaddr, start, end))
                })
                .collect();
        }
        non_exec
    }
}

/// Maximum threads used by the parallel string scan.
pub(super) const SCAN_THREADS: usize = 2;
/// Minimum total scannable bytes before splitting the scan across threads.
/// Small inputs (all unit tests, small `.so` files) always take the
/// single-threaded path, so their results are bit-identical by construction.
pub(super) const PARALLEL_SCAN_MIN_BYTES: usize = 1 << 20;

/// One chunk of one section to scan on one thread: `[start, end)` inside
/// the section starting at `sec_start` (used for VA math). Both bounds are
/// safe boundaries.
pub(super) struct ScanChunk {
    sec_idx: u16,
    base_va: u64,
    sec_start: usize,
    start: usize,
    end: usize,
}

/// Parallel string scan: splits each section into chunks at safe
/// boundaries and scans them on scoped threads, then concatenates. The
/// result is exactly the single-threaded scan's result, because a safe
/// boundary is never crossed by any emitted string (see
/// `find_safe_boundary`) and the scanner carries no state between
/// strings, so a chunk scanned standalone from its start bound behaves
/// exactly like the single-threaded scanner arriving there. Returns
/// `None` when no section could be split (caller falls back) or a worker
/// panicked (caller re-scans single-threaded).
pub(super) fn scan_strings_parallel(
    data: &[u8],
    sections: &[(u16, u64, usize, usize)],
    threads: usize,
) -> Option<Vec<StringEntry>> {
    let total: usize = sections.iter().map(|&(_, _, s, e)| e - s).sum();
    let target = total / threads;
    let mut chunks: Vec<ScanChunk> = Vec::new();
    for &(sec_idx, base_va, sec_start, sec_end) in sections {
        let len = sec_end - sec_start;
        if len == 0 {
            continue;
        }
        let n = len.div_ceil(target).max(1).min(threads);
        if n == 1 {
            chunks.push(ScanChunk {
                sec_idx,
                base_va,
                sec_start,
                start: sec_start,
                end: sec_end,
            });
            continue;
        }
        let mut start = sec_start;
        for i in 1..n {
            let ideal = sec_start + len * i / n;
            match find_safe_boundary(data, sec_start, ideal, sec_end) {
                Some(b) if b > start && b < sec_end => {
                    chunks.push(ScanChunk {
                        sec_idx,
                        base_va,
                        sec_start,
                        start,
                        end: b,
                    });
                    start = b;
                }
                // No safe split point ahead: keep the rest whole.
                _ => break,
            }
        }
        chunks.push(ScanChunk {
            sec_idx,
            base_va,
            sec_start,
            start,
            end: sec_end,
        });
    }
    if chunks.len() <= 1 {
        return None;
    }
    let mut results: Vec<StringEntry> = Vec::with_capacity(initial_strings_capacity(total));
    let mut ok = true;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(chunks.len());
        for ch in &chunks {
            handles.push(scope.spawn(move || {
                let mut out = Vec::with_capacity(initial_strings_capacity(ch.end - ch.start));
                scan_ascii_range(
                    data,
                    ch.sec_idx,
                    ch.base_va,
                    ch.sec_start,
                    ch.start,
                    ch.end,
                    &mut out,
                );
                out
            }));
        }
        for h in handles {
            match h.join() {
                Ok(mut v) => results.append(&mut v),
                Err(_) => ok = false,
            }
        }
    });
    if ok {
        Some(results)
    } else {
        None
    }
}

/// Finds a chunk boundary at or after `ideal`: the end `c` of a run of at
/// least 4 NUL bytes `[a, c)` inside the section. No emitted string can
/// cross such a boundary:
/// - ASCII strings contain no NUL bytes, so none crosses even 1 NUL.
/// - UTF-16/FString content is made of non-zero units; any unit sequence
///   crossing a run of >= 4 NULs must include a unit fully inside the run
///   (among the positions `{a, a+1, a+2}` one matches any unit alignment),
///   and that unit is `00 00`, which ends the run — so no UTF-16 run or
///   FString content crosses the run either, and no UTF-16 run can start
///   inside it (its first unit would be `00 00`).
/// - The only remaining straddlers are FStrings whose 4-byte length
///   prefix starts in the last 3 bytes of the run or the byte just before
///   it (`{a-1, c-3, c-2, c-1}`): any other start either has an all-NUL
///   prefix (`n = 0`, rejected) or its content must cross the run
///   (impossible, above). Those four positions are checked explicitly;
///   if any holds a valid FString, the boundary is rejected and the
///   search continues at the next NUL run.
///
/// Returns `None` when no safe boundary exists before `sec_end` (search
/// is capped at 1 MiB past `ideal` so a NUL-free section stays cheap).
pub(super) fn find_safe_boundary(
    data: &[u8],
    sec_start: usize,
    ideal: usize,
    sec_end: usize,
) -> Option<usize> {
    let mut i = ideal.max(sec_start);
    let limit = sec_end.min(i.saturating_add(1 << 20));
    while i + 4 <= limit {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 && data[i + 3] == 0 {
            let mut c = i + 4;
            while c < sec_end && data[c] == 0 {
                c += 1;
            }
            let mut a = i;
            while a > sec_start && data[a - 1] == 0 {
                a -= 1;
            }
            let mut safe = true;
            if a > sec_start && scan_fstring(data, a - 1, sec_end).is_some() {
                safe = false;
            }
            if safe {
                for s in [
                    c.saturating_sub(3),
                    c.saturating_sub(2),
                    c.saturating_sub(1),
                ] {
                    if s >= sec_start && scan_fstring(data, s, sec_end).is_some() {
                        safe = false;
                        break;
                    }
                }
            }
            if safe {
                return Some(c);
            }
            i = c;
        } else {
            i += 1;
        }
    }
    None
}

pub(super) fn is_string_section(name: &str, sh_type: u32, flags: u64) -> bool {
    let is_alloc = (flags & 0x2) != 0;
    let is_exec = (flags & 0x4) != 0;
    if is_exec || !is_alloc {
        return false;
    }
    // Writable sections hold pointers/zeros, not string literals
    // (`.data.rel.ro` alone is 5.8 MB of pointers/zeros, `.got`
    // 0.46 MB). Only scan a writable section when it is explicitly a
    // string table (SHF_STRINGS).
    let is_write = (flags & 0x1) != 0;
    let is_strings = (flags & 0x20) != 0;
    if is_write && !is_strings {
        return false;
    }
    // Exclude STRTAB (3:.dynstr/.strtab), NOBITS (8), SYMTAB/DYNSYM (2/11),
    // REL/RELA/RELR (9/4/19), HASH/DYNAMIC/NOTE (5/6/7/0x6..).
    if matches!(
        sh_type,
        2 | 3
            | 4
            | 5
            | 6
            | 7
            | 8
            | 9
            | 11
            | 19
            | 0x6000_0001
            | 0x6000_0002
            | 0x6FFF_FFF6
            | 0x6FFF_FFEF
    ) {
        return false;
    }
    // `.eh_frame_hdr` is covered by the `.eh_frame` prefix below;
    // `.gcc_except_table` holds binary LSDA data, not strings.
    !name.starts_with(".eh_frame")
        && !name.starts_with(".note")
        && !name.starts_with(".ARM.ex")
        && name != ".gcc_except_table"
}
