use super::*;

/// True when a UTF-16 unit may appear inside a string: any BMP unit except
/// NUL and controls (the old scanner only accepted ASCII units, so
/// non-ASCII text was cut off or missed entirely). Surrogates,
/// 0xFFFE/0xFFFF and 0x007F are handled by the caller / ratio check.
pub(super) fn is_utf16_text_unit(unit: u16) -> bool {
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
pub(super) fn utf16_unit_step(data: &[u8], i: usize, end: usize) -> Option<(usize, bool)> {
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
pub(super) struct U16Run {
    pub(super) accepted: Option<(usize, usize)>,
    pub(super) fail_pos: usize,
    pub(super) no_terminator: bool,
}

pub(super) fn scan_utf16le_run(data: &[u8], start: usize, end: usize) -> U16Run {
    let mut i = start;
    let mut units = 0usize;
    let mut printable = 0usize;
    let mut both_ascii = 0usize;
    // Cap the run at u32::MAX bytes (the old u16::MAX cap
    // truncated any UTF-16 run over 64 KiB, matching the old u16 byte_len).
    while (i - start) < u32::MAX as usize {
        match utf16_unit_step(data, i, end) {
            Some((step, is_printable)) => {
                units += step / 2;
                if is_printable {
                    printable += step / 2;
                }
                // Both bytes printable ASCII: the signature of plain
                // ASCII text misread at the wrong parity, not UTF-16.
                if (0x20..=0x7E).contains(&data[i]) && (0x20..=0x7E).contains(&data[i + 1]) {
                    both_ascii += 1;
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
    // Misaligned-ASCII guard: a run whose units are nearly all
    // printable-ASCII byte pairs is plain ASCII text read at the wrong
    // parity (genuine UTF-16 almost always has a zero or non-ASCII high
    // byte, or a non-printable low byte).
    if both_ascii * 5 > units * 4 {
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
pub(super) fn scan_fstring(data: &[u8], start: usize, end: usize) -> Option<(usize, usize, usize)> {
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
