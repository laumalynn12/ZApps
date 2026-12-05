//! Boyer-Moore-Horspool search over byte slices.
//!
//! Two forms: a raw byte pattern, and a hex pattern with '?' wildcards
//! (tokens separated by spaces, e.g. "? 0x10 ? 0xE7").

/// All match offsets of `pattern` in `source`.
pub fn search_bytes(source: &[u8], pattern: &[u8]) -> Vec<usize> {
    let value_length = source.len();
    let pattern_length = pattern.len();
    if value_length == 0 || pattern_length == 0 || pattern_length > value_length {
        return Vec::new();
    }
    let mut bad = [pattern_length; 256];
    let last = pattern_length - 1;
    for i in 0..last {
        bad[pattern[i] as usize] = last - i;
    }
    let mut out = Vec::new();
    let mut index = 0usize;
    while index <= value_length - pattern_length {
        let mut i = last;
        loop {
            if source[index + i] != pattern[i] {
                break;
            }
            if i == 0 {
                out.push(index);
                break;
            }
            i -= 1;
        }
        index += bad[source[index + last] as usize];
    }
    out
}

/// Hex pattern search: tokens are hex bytes ("0x10", "10") or "?" wildcards.
pub fn search_hex(source: &[u8], pattern_str: &str) -> Vec<usize> {
    let tokens: Vec<Option<u8>> = pattern_str
        .split(' ')
        .map(|t| {
            if t == "?" {
                None
            } else {
                let t = t.strip_prefix("0x").unwrap_or(t);
                u8::from_str_radix(t, 16).ok()
            }
        })
        .collect();
    let value_length = source.len();
    let pattern_length = tokens.len();
    if value_length == 0 || pattern_length == 0 || pattern_length > value_length {
        return Vec::new();
    }
    let mut bad = [pattern_length; 256];
    let last = pattern_length - 1;
    for (i, tok) in tokens[..last].iter().enumerate() {
        if let Some(b) = tok {
            bad[*b as usize] = last - i;
        }
    }
    // A '?' matches any byte, so a skip must never jump over a position
    // where a wildcard would align: the rightmost wildcard before `last`
    // caps every skip at `last - w` (otherwise pattern "12 ? 56" would
    // miss the match at offset 1 in [00 12 34 56 ...]).
    if let Some(w) = (0..last).rev().find(|&i| tokens[i].is_none()) {
        let cap = last - w;
        for b in bad.iter_mut() {
            if *b > cap {
                *b = cap;
            }
        }
    }
    let check = |index: usize, i: usize| -> bool {
        match tokens[i] {
            Some(b) => source[index + i] == b,
            None => true,
        }
    };
    let mut out = Vec::new();
    let mut index = 0usize;
    while index <= value_length - pattern_length {
        let mut i = last;
        loop {
            if !check(index, i) {
                break;
            }
            if i == 0 {
                out.push(index);
                break;
            }
            i -= 1;
        }
        index += bad[source[index + last] as usize];
    }
    out
}
