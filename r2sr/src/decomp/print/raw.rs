use super::*;

pub(super) fn raw_prints_verbatim(s: &str) -> bool {
    is_numeric_literal(s) || is_fp_reg_name(s) || is_stack_addr_name(s) || is_valid_ident(s)
}

/// A bare C identifier (`stxr_status`, `tpidr_el0`, `cond_lt`):
/// printing it verbatim keeps conditions like `stxr_status != 0`
/// readable instead of masking the value with a comment and 0.
pub(super) fn is_valid_ident(s: &str) -> bool {
    // Bare or `::`-qualified identifiers (`stxr_status`,
    // `FCoreDelegates::OnPreExit`) print verbatim.
    s.split("::").all(|seg| {
        let mut chars = seg.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
            }
            _ => false,
        }
    })
}

pub(super) fn is_numeric_literal(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    // Decimal integer / float: [+-]? digits [. digits]? [(e|E) [+-]? digits]?
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        i += 1;
    }
    let mut digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        digits += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
    }
    if digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            i += 1;
        }
        let mut edigits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            edigits += 1;
        }
        if edigits == 0 {
            return false;
        }
    }
    i == b.len()
}

/// Whether an `Expr::Raw` string is the address of a stack slot
/// (`&stack_0x<hex>`): a genuine address-of expression, printed verbatim.
pub(super) fn is_stack_addr_name(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("&stack_0x") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn is_fp_reg_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b.len() > 3 {
        return false;
    }
    if !matches!(b[0], b's' | b'd' | b'q' | b'h' | b'b') {
        return false;
    }
    if !b[1..].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    s[1..].parse::<u8>().map(|n| n <= 31).unwrap_or(false)
}

/// Makes a `Raw` string safe to embed in a `/*... */` comment:
/// breaks the comment terminator and replaces control characters,
/// caps length.
pub(super) fn sanitize_raw_comment(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(128));
    for ch in s.chars().take(128) {
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out.replace("*/", "* /")
}
