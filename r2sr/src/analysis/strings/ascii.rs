use super::*;

pub(super) fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n'
}

/// Scans `[start, end)` for strings. `sec_start` is the file offset of the
/// start of the section being scanned (used for VA math); `start` may be a
/// chunk start inside the section (parallel scan), in which case entries
/// keep the section-relative VA they would have in a whole-section scan.
pub(super) fn scan_ascii_range(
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
