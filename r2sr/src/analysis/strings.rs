//! Compact memory-efficient string scanner for ELF data sections.

use crate::binary::elf::ElfBinary;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

impl StringEncoding {
    pub fn label(self) -> &'static str {
        match self {
            StringEncoding::Ascii => "ASCII",
            StringEncoding::Utf16Le => "UTF-16",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringEntry {
    pub va: u64,
    pub file_offset: u32,
    /// Byte length of the string data (was `u16`, so any
    /// string over 65,535 bytes silently truncated; `u32` covers every
    /// realistically scannable section).
    pub byte_len: u32,
    pub encoding: StringEncoding,
    pub section_idx: u16,
}

impl StringEntry {
    pub fn read_preview(&self, data: &[u8], max_chars: usize) -> String {
        let start = self.file_offset as usize;
        let end = start.saturating_add(self.byte_len as usize).min(data.len());
        if start >= end {
            return String::new();
        }
        let slice = &data[start..end];
        let raw = match self.encoding {
            StringEncoding::Ascii => String::from_utf8_lossy(slice).into_owned(),
            StringEncoding::Utf16Le => {
                let mut units = Vec::with_capacity(slice.len() / 2);
                let mut i = 0;
                while i + 1 < slice.len() {
                    units.push(u16::from_le_bytes([slice[i], slice[i + 1]]));
                    i += 2;
                }
                String::from_utf16_lossy(&units)
            }
        };
        let sanitized: String = raw
            .chars()
            .take(max_chars)
            .map(|c| match c {
                '\n' => ' ',
                '\r' => ' ',
                '\t' => ' ',
                other => other,
            })
            .collect();
        sanitized
    }
}

const MIN_STRING_CHARS: usize = 4;

/// Initial capacity for a string buffer scanning `bytes` bytes: about
/// one string per 128 bytes on typical data, capped to bound
/// over-allocation on sparse inputs.
fn initial_strings_capacity(bytes: usize) -> usize {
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
fn string_sections(data: &[u8], elf: &ElfBinary) -> Vec<(u16, u64, usize, usize)> {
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
const SCAN_THREADS: usize = 2;
/// Minimum total scannable bytes before splitting the scan across threads.
/// Small inputs (all unit tests, small `.so` files) always take the
/// single-threaded path, so their results are bit-identical by construction.
const PARALLEL_SCAN_MIN_BYTES: usize = 1 << 20;

/// One chunk of one section to scan on one thread: `[start, end)` inside
/// the section starting at `sec_start` (used for VA math). Both bounds are
/// safe boundaries.
struct ScanChunk {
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
fn scan_strings_parallel(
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
fn find_safe_boundary(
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

fn is_string_section(name: &str, sh_type: u32, flags: u64) -> bool {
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

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n'
}

/// Scans `[start, end)` for strings. `sec_start` is the file offset of the
/// start of the section being scanned (used for VA math); `start` may be a
/// chunk start inside the section (parallel scan), in which case entries
/// keep the section-relative VA they would have in a whole-section scan.
fn scan_ascii_range(
    data: &[u8],
    sec_idx: u16,
    base_va: u64,
    sec_start: usize,
    start: usize,
    end: usize,
    out: &mut Vec<StringEntry>,
) {
    let mut i = start;
    // Skip-ahead for failed UTF-16 runs (perf): after a run fails for lack
    // of a terminator, UTF-16 attempts at later positions
    // with the same byte parity up to the failure position would only
    // re-walk the same units and fail the same way, so they are skipped.
    // FString attempts and ASCII runs are never skipped — only the UTF-16
    // attempt is. `i` only moves forward, so a stale skip can never apply
    // to an earlier position.
    let mut u16_skip_until = 0usize;
    let mut u16_skip_parity = 0usize;
    while i < end {
        if !is_printable_ascii(data[i]) {
            // Try a UE4 length-prefixed FString, then a UTF-16LE run starting
            // here (UTF-16 detection must not depend on a
            // preceding 1-char ASCII run). The UTF-16 attempt is guarded to
            // first units with a zero high byte (an ASCII-range or Latin-1
            // lead character): without the guard, the NUL byte that separates
            // two ASCII strings would be misread as the low byte of a UTF-16
            // unit and the following ASCII string swallowed into a bogus
            // UTF-16 run. CJK-first strings are still found via FString.
            if let Some((str_start, byte_len, next_i)) = scan_fstring(data, i, end) {
                let delta = (str_start - sec_start) as u64;
                out.push(StringEntry {
                    va: base_va.wrapping_add(delta),
                    file_offset: u32::try_from(str_start).unwrap_or(u32::MAX),
                    byte_len: u32::try_from(byte_len).unwrap_or(u32::MAX),
                    encoding: StringEncoding::Utf16Le,
                    section_idx: sec_idx,
                });
                i = next_i;
                continue;
            }
            if i + 1 < end && data[i + 1] == 0 && !(i < u16_skip_until && i % 2 == u16_skip_parity)
            {
                let run = scan_utf16le_run(data, i, end);
                if let Some((u16_bytes, next_i)) = run.accepted {
                    let delta = (i - sec_start) as u64;
                    out.push(StringEntry {
                        va: base_va.wrapping_add(delta),
                        file_offset: u32::try_from(i).unwrap_or(u32::MAX),
                        byte_len: u32::try_from(u16_bytes).unwrap_or(u32::MAX),
                        encoding: StringEncoding::Utf16Le,
                        section_idx: sec_idx,
                    });
                    i = next_i;
                    continue;
                } else if run.no_terminator {
                    u16_skip_until = run.fail_pos;
                    u16_skip_parity = i % 2;
                }
            }
            i += 1;
            continue;
        }
        let run_start = i;
        while i < end && is_printable_ascii(data[i]) {
            i += 1;
        }
        let run_len = i - run_start;
        let null_terminated = i < end && data[i] == 0;
        // Off-by-one: a run that reaches the end of the
        // section is terminated by the section itself, just like a UTF-16
        // run; the old code only accepted an
        // unterminated run of >= 8 chars, so a 4-7 char ASCII string at
        // the very end of a section was silently dropped.
        let at_section_end = i >= end;
        if run_len >= MIN_STRING_CHARS && (null_terminated || at_section_end || run_len >= 8) {
            let delta = (run_start - sec_start) as u64;
            out.push(StringEntry {
                va: base_va.wrapping_add(delta),
                file_offset: u32::try_from(run_start).unwrap_or(u32::MAX),
                byte_len: u32::try_from(run_len).unwrap_or(u32::MAX),
                encoding: StringEncoding::Ascii,
                section_idx: sec_idx,
            });
            if null_terminated {
                i += 1;
            }
            continue;
        } else if run_len == 1 && run_start + 1 < end && data[run_start + 1] == 0 {
            // First unit of a UTF-16LE string (e.g. `H\0\xe9\0...`): try the
            // UTF-16 run regardless of the next byte's printability, so
            // non-ASCII characters inside the string are not missed.
            // Merge, investigated and deliberately NOT split:
            // a standalone 1-char ASCII string `"X\0"` directly before a
            // UTF-16 string is byte-identical to a UTF-16 string starting
            // with `X` (`"X\0"+"Boss"` vs UTF-16 `"XBoss"`), so no local
            // rule can separate them — and splitting whenever the tail is
            // a valid UTF-16 run would corrupt real strings. Measured on
            // the libUE4.so `.rodata`: 23,059 of the 23,336
            // all-ASCII UTF-16 runs are exactly this ambiguous shape, and
            // the samples are genuine UTF-16 strings (`"Unknown"`,
            // `"/UE4Game/..."`, `"APP_EVENT_..."`), not 1-char ASCII
            // strings. Absorption is therefore kept; the UTF-16 detection
            // itself is already independent of ASCII runs (non-printable
            // positions and FString prefixes try UTF-16 on their own).
            let run = if run_start < u16_skip_until && run_start % 2 == u16_skip_parity {
                U16Run {
                    accepted: None,
                    fail_pos: run_start,
                    no_terminator: false,
                }
            } else {
                scan_utf16le_run(data, run_start, end)
            };
            if let Some((u16_bytes, next_i)) = run.accepted {
                let delta = (run_start - sec_start) as u64;
                out.push(StringEntry {
                    va: base_va.wrapping_add(delta),
                    file_offset: u32::try_from(run_start).unwrap_or(u32::MAX),
                    byte_len: u32::try_from(u16_bytes).unwrap_or(u32::MAX),
                    encoding: StringEncoding::Utf16Le,
                    section_idx: sec_idx,
                });
                i = next_i;
                continue;
            } else if run.no_terminator {
                u16_skip_until = run.fail_pos;
                u16_skip_parity = run_start % 2;
            }
        }
        if null_terminated {
            i += 1;
        }
    }
}

/// True when a UTF-16 unit may appear inside a string: any BMP unit except
/// NUL and controls (the old scanner only accepted ASCII
/// units, so non-ASCII text was cut off or missed entirely). Surrogates,
/// 0xFFFE/0xFFFF and 0x007F are handled by the caller / ratio check.
fn is_utf16_text_unit(unit: u16) -> bool {
    unit != 0
        && (unit >= 0x20 || matches!(unit, 0x09 | 0x0A | 0x0D))
        && unit != 0x7F
        && unit != 0xFFFE
        && unit != 0xFFFF
}

/// Classifies the UTF-16 unit at byte offset `i`: `(bytes_consumed, printable)`.
/// A valid surrogate pair counts as one printable step of 4 bytes; a lone
/// surrogate consumes 2 bytes but is not printable. Returns `None` when the
/// unit ends the run (NUL, control, or truncated).
fn utf16_unit_step(data: &[u8], i: usize, end: usize) -> Option<(usize, bool)> {
    if i + 1 >= end {
        return None;
    }
    let unit = u16::from_le_bytes([data[i], data[i + 1]]);
    if !is_utf16_text_unit(unit) {
        return None;
    }
    if (0xD800..0xDC00).contains(&unit) {
        if i + 3 < end {
            let next = u16::from_le_bytes([data[i + 2], data[i + 3]]);
            if (0xDC00..0xE000).contains(&next) {
                return Some((4, true));
            }
        }
        return Some((2, false));
    }
    if (0xDC00..0xE000).contains(&unit) {
        return Some((2, false));
    }
    Some((2, true))
}

/// Outcome of a UTF-16 run attempt at `start`. `accepted` is
/// `Some((byte_len, next_i))` when the run is a string; on failure,
/// `fail_pos` is where the walk stopped and `no_terminator` is true only
/// when the walk failed solely for lack of a double-NUL (or end-of-section)
/// terminator after it — i.e. it had >= 4 units and >= 80% printable units
/// but the terminator was absent. The caller uses that case for a skip-ahead
/// A retry at a later position with the same byte
/// parity walks a suffix of the same units, stops at the same `fail_pos`
/// with the same absent terminator, and so also fails — attempting it only
/// re-walks the run. Retries with the opposite parity pair the bytes
/// differently and may succeed, so they are never skipped; failures for
/// too few units or a bad printable ratio are never skipped either, because
/// a suffix of such a run could pass those checks while the terminator
/// (present at `fail_pos` in those cases) lets it be accepted.
struct U16Run {
    accepted: Option<(usize, usize)>,
    fail_pos: usize,
    no_terminator: bool,
}

fn scan_utf16le_run(data: &[u8], start: usize, end: usize) -> U16Run {
    let mut i = start;
    let mut units = 0usize;
    let mut printable = 0usize;
    // Cap the run at u32::MAX bytes (the old u16::MAX cap
    // truncated any UTF-16 run over 64 KiB, matching the old u16 byte_len).
    while (i - start) < u32::MAX as usize {
        match utf16_unit_step(data, i, end) {
            Some((step, is_printable)) => {
                units += step / 2;
                if is_printable {
                    printable += step / 2;
                }
                i += step;
            }
            None => break,
        }
    }
    if units < MIN_STRING_CHARS {
        return U16Run {
            accepted: None,
            fail_pos: i,
            no_terminator: false,
        };
    }
    // Printable-ratio heuristic: at least 80% of the units must be printable
    // text (a lone-surrogate-heavy run is binary data, not a string).
    if printable * 5 < units * 4 {
        return U16Run {
            accepted: None,
            fail_pos: i,
            no_terminator: false,
        };
    }
    if i + 1 < end && data[i] == 0 && data[i + 1] == 0 {
        U16Run {
            accepted: Some((i - start, i + 2)),
            fail_pos: i,
            no_terminator: false,
        }
    } else if i + 1 >= end {
        // End-of-section termination : a string running up to
        // the end of the section needs no double-null terminator.
        U16Run {
            accepted: Some((i - start, i)),
            fail_pos: i,
            no_terminator: false,
        }
    } else {
        U16Run {
            accepted: None,
            fail_pos: i,
            no_terminator: true,
        }
    }
}

/// Tries to read a UE4 length-prefixed FString at `start`: an int32 char
/// count followed by that many UTF-16LE units. The count normally includes
/// the NUL terminator; a count without a terminator is also accepted.
/// Returns `(string_data_start, byte_len, next_i)` on success.
fn scan_fstring(data: &[u8], start: usize, end: usize) -> Option<(usize, usize, usize)> {
    if start + 4 > end {
        return None;
    }
    let n = i32::from_le_bytes([
        data[start],
        data[start + 1],
        data[start + 2],
        data[start + 3],
    ]);
    if !(2..=4096).contains(&n) {
        return None;
    }
    let n = n as usize;
    let str_start = start + 4;
    let str_end = str_start.checked_add(n * 2)?;
    if str_end > end {
        return None;
    }
    let mut units = 0usize;
    let mut printable = 0usize;
    let mut k = 0usize;
    let last_is_nul = u16::from_le_bytes([
        data[str_start + (n - 1) * 2],
        data[str_start + (n - 1) * 2 + 1],
    ]) == 0;
    let text_units = if last_is_nul { n - 1 } else { n };
    while k < text_units {
        match utf16_unit_step(data, str_start + k * 2, str_end) {
            Some((step, is_printable)) => {
                units += step / 2;
                if is_printable {
                    printable += step / 2;
                }
                k += step / 2;
            }
            None => return None,
        }
    }
    if units < MIN_STRING_CHARS || units != text_units {
        return None;
    }
    if printable * 5 < units * 4 {
        return None;
    }
    let byte_len = if last_is_nul { (n - 1) * 2 } else { n * 2 };
    Some((str_start, byte_len, str_end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn scans_ascii_and_utf16le_strings() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x00\x01\x02GodModeEnabled\x00\x00");
        // UTF-16LE "Boss"
        blob.extend_from_slice(b"B\x00o\x00s\x00s\x00\x00\x00");

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].read_preview(&blob, 64), "GodModeEnabled");
        assert_eq!(items[0].va, 0x5003);
        assert_eq!(items[1].read_preview(&blob, 64), "Boss");
        assert_eq!(items[1].encoding, StringEncoding::Utf16Le);
    }

    #[test]
    fn scans_utf16le_non_ascii_and_fstring() {
        // UTF-16 with a non-ASCII unit (é) must not be cut off,
        // and a UE4 int32 length-prefixed FString must be found.
        let mut blob = Vec::new();
        // UTF-16LE "Héllo" + double-null terminator.
        for u in [0x48u16, 0xE9, 0x6C, 0x6C, 0x6F, 0] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        blob.extend_from_slice(&[0u8; 2]);
        // FString: int32 length 5 ("Boss" + NUL) + UTF-16 units.
        blob.extend_from_slice(&5i32.to_le_bytes());
        for u in [0x42u16, 0x6F, 0x73, 0x73, 0] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        // UTF-16LE "End" + "!" at end of section (no terminator): too short
        // (< 4 chars), so it must not appear; instead check end-of-section
        // termination with a 4-char run below.
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].read_preview(&blob, 64), "Héllo");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].va, 0x5000);
        assert_eq!(items[1].read_preview(&blob, 64), "Boss");
        assert_eq!(items[1].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[1].va, 0x5012);
    }

    #[test]
    fn scans_utf16le_at_end_of_section_without_terminator() {
        // A UTF-16 run ending at the end of the section is a
        // valid string even without a double-null terminator.
        let mut blob = Vec::new();
        for u in [0x54u16, 0x61, 0x69, 0x6C] {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "Tail");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
    }

    #[test]
    fn does_not_scan_writable_data_sections() {
        // `.data.rel.ro` (pointers/zeros) must not be scanned,
        // while `.rodata` still is.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"VisibleString\x00");
        blob.extend_from_slice(b"SecretString\x00");
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![
                SectionInfo {
                    name: ".rodata".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x5000,
                    offset: 0,
                    size: 14,
                    entsize: 1,
                    link: 0,
                },
                SectionInfo {
                    name: ".data.rel.ro".to_string(),
                    sh_type: 1,
                    flags: 3,
                    addr: 0x6000,
                    offset: 14,
                    size: 13,
                    entsize: 1,
                    link: 0,
                },
            ],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "VisibleString");
        assert_eq!(items[0].va, 0x5000);
    }

    #[test]
    fn scans_long_strings_without_splitting_or_skipping_bytes() {
        let mut blob = b"\x00\x00".to_vec();
        blob.extend(std::iter::repeat_n(b'A', 700));
        blob.push(0);

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata.str1.1".to_string(),
                sh_type: 1,
                flags: 0x22, // SHF_ALLOC | SHF_STRINGS
                addr: 0x6000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 700);
        assert_eq!(items[0].va, 0x6002);
    }

    /// Single `.rodata` section at 0x5000 covering `blob`.
    fn rodata_elf(blob: &[u8]) -> ElfBinary {
        ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: blob.len(),
            relocs_by_target: Default::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        }
    }

    #[test]
    fn strings_over_64k_are_not_truncated() {
        // byte_len was u16, so strings over 65,535 bytes
        // truncated. Both an ASCII and a UTF-16 run over the old cap keep
        // their full length now.
        let mut ascii = vec![b'A'; 70_000];
        ascii.push(0);
        let elf = rodata_elf(&ascii);
        let items = scan_strings(&ascii, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 70_000);
        assert_eq!(items[0].read_preview(&ascii, 3), "AAA");

        let mut utf16 = Vec::with_capacity(80_004);
        for _ in 0..40_000 {
            utf16.extend_from_slice(&0x41u16.to_le_bytes());
        }
        utf16.extend_from_slice(&[0, 0, 0, 0]);
        let elf = rodata_elf(&utf16);
        let items = scan_strings(&utf16, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].byte_len, 80_000);
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].read_preview(&utf16, 5).chars().count(), 5);
    }

    #[test]
    fn short_ascii_string_at_section_end_without_nul_is_found() {
        // Off-by-one: a 4-7 char ASCII run reaching the end
        // of the section is terminated by the section itself (like a
        // UTF-16 run), so it must be reported, not dropped for lack of a
        // NUL terminator.
        let blob = b"Tail".to_vec();
        let elf = rodata_elf(&blob);
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "Tail");
        assert_eq!(items[0].encoding, StringEncoding::Ascii);
    }

    #[test]
    fn utf16_run_starting_with_ascii_char_is_one_string() {
        // Merge, documented decision: `"X\0"` followed by
        // UTF-16 `"Boss"` is byte-identical to UTF-16 `"XBoss"`, and on
        // the libUE4.so `.rodata` 23,059 of 23,336 all-ASCII
        // UTF-16 runs have exactly this shape — the samples are genuine
        // UTF-16 strings (`"Unknown"`, `"/UE4Game/..."`), so the run is
        // reported as one UTF-16 string rather than split.
        let mut blob = Vec::new();
        blob.extend_from_slice(b"X\x00B\x00o\x00s\x00s\x00\x00\x00");
        let elf = rodata_elf(&blob);
        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].read_preview(&blob, 64), "XBoss");
        assert_eq!(items[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(items[0].va, 0x5000);
    }

    #[test]
    fn parallel_scan_matches_single_threaded_on_fixture() {
        // The parallel scan splits sections at NUL-run boundaries; the
        // result must be bit-identical to the single-threaded scan on
        // the fixture (60,769 strings), or the split logic
        // is wrong. Forces the parallel path with 4 threads even on
        // single-CPU machines, and also checks the public entry point.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let sections = string_sections(&data, &elf);
        let mut single = Vec::new();
        for (sec_idx, base_va, start, end) in &sections {
            scan_ascii_range(&data, *sec_idx, *base_va, *start, *start, *end, &mut single);
        }
        single.sort_unstable_by_key(|s| s.va);
        let par = scan_strings_parallel(&data, &sections, 4)
            .expect("parallel scan must split the fixture");
        let mut par_sorted = par;
        par_sorted.sort_unstable_by_key(|s| s.va);
        assert_eq!(par_sorted.len(), single.len());
        assert_eq!(par_sorted, single);
        // Public entry point (parallel when threads allow) agrees too.
        let via_public = scan_strings(&data, &elf);
        assert_eq!(via_public.len(), single.len());
        assert_eq!(via_public, single);
    }
}
