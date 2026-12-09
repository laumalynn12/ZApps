use super::*;

#[inline]
pub(super) fn query_needs_demangle(needle: &[u8]) -> bool {
    needle.iter().any(|&b| {
        matches!(
            b,
            b':' | b'(' | b')' | b'<' | b'>' | b'*' | b'&' | b'~' | b',' | b' ' | b'[' | b']'
        )
    })
}

pub(super) fn longest_ident_token(needle: &[u8]) -> &[u8] {
    let mut best: &[u8] = &[];
    let mut start: Option<usize> = None;
    for (i, &b) in needle.iter().enumerate() {
        if b.is_ascii_alphanumeric() || b == b'_' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s > best.len() {
                best = &needle[s..i];
            }
        }
    }
    if let Some(s) = start {
        if needle.len() - s > best.len() {
            best = &needle[s..];
        }
    }
    if best.len() >= 3 {
        best
    } else {
        &[]
    }
}

#[inline]
pub(super) fn sub_va_contains_lower(va: u64, needle_lower: &[u8]) -> bool {
    let mut buf = [0u8; 22];
    buf[..4].copy_from_slice(b"sub_");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut v = va;
    let mut tmp = [0u8; 16];
    let mut len = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v != 0 {
            tmp[len] = HEX[(v & 0xF) as usize];
            len += 1;
            v >>= 4;
        }
    }
    for k in 0..len {
        buf[4 + k] = tmp[len - 1 - k];
    }
    contains_ascii_icase(&buf[..4 + len], needle_lower)
}

#[inline]
pub(super) fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let nlen = needle_lower.len();
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut j = 1usize;
            while j < nlen && haystack[i + j].to_ascii_lowercase() == needle_lower[j] {
                j += 1;
            }
            if j == nlen {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline]
pub(super) fn is_hex_query(needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let s = needle_lower.strip_prefix(b"0x").unwrap_or(needle_lower);
    !s.is_empty() && s.len() <= 16 && s.iter().all(|b| b.is_ascii_hexdigit())
}

#[inline]
pub(super) fn va_contains_hex_lower(va: u64, needle_lower: &[u8]) -> bool {
    let mut buf = [0u8; 20];
    buf[0] = b'0';
    buf[1] = b'x';
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut v = va;
    let mut tmp = [0u8; 16];
    let mut len = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v != 0 {
            tmp[len] = HEX[(v & 0xF) as usize];
            len += 1;
            v >>= 4;
        }
    }
    for k in 0..len {
        buf[2 + k] = tmp[len - 1 - k];
    }
    let hex_slice = &buf[..2 + len];
    contains_ascii_icase(hex_slice, needle_lower)
}

pub(super) fn sanitize(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}
