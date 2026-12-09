use super::*;

pub fn parse_a64_reg(tok: &str) -> Option<u8> {
    parse_a64_reg_bits(tok).map(|(r, _)| r)
}

/// Parses an AArch64 register token and returns `(reg_index, width_bits)` (`32` or `64`).
pub fn parse_a64_reg_bits(tok: &str) -> Option<(u8, u8)> {
    let clean = tok
        .trim()
        .trim_end_matches(',')
        .trim_end_matches(']')
        .trim_end_matches('!')
        .to_ascii_lowercase();
    match clean.as_str() {
        "fp" | "x29" => Some((REG_FP, 64)),
        "w29" => Some((REG_FP, 32)),
        "lr" | "x30" => Some((REG_LR, 64)),
        "w30" => Some((REG_LR, 32)),
        "sp" => Some((REG_SP, 64)),
        "wsp" => Some((REG_SP, 32)),
        "xzr" => Some((REG_ZERO, 64)),
        "wzr" => Some((REG_ZERO, 32)),
        _ => {
            if let Some(rest) = clean.strip_prefix('x') {
                if let Ok(n) = rest.parse::<u8>() {
                    if n <= 30 {
                        return Some((n, 64));
                    }
                }
            } else if let Some(rest) = clean.strip_prefix('w') {
                if let Ok(n) = rest.parse::<u8>() {
                    if n <= 30 {
                        return Some((n, 32));
                    }
                }
            }
            None
        }
    }
}

/// Parses an AArch64 FP/SIMD register token and returns `(reg_index,
/// width_bits)`: `s` = 32, `d` = 64, `q` = 128, `h` = 16, `b` = 8.
/// GPR tokens (`x`/`w`/`sp`/…) return `None` — use `parse_a64_reg_bits`.
pub fn parse_a64_fp_reg(tok: &str) -> Option<(u8, u8)> {
    let clean = tok
        .trim()
        .trim_end_matches(',')
        .trim_end_matches(']')
        .trim_end_matches('!')
        .to_ascii_lowercase();
    let (prefix, bits) = match clean.chars().next()? {
        's' => ('s', 32u8),
        'd' => ('d', 64u8),
        'q' => ('q', 128u8),
        'h' => ('h', 16u8),
        'b' => ('b', 8u8),
        _ => return None,
    };
    let rest = clean.strip_prefix(prefix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = rest.parse().ok()?;
    if n <= 31 {
        Some((n, bits))
    } else {
        None
    }
}

/// Canonical name (`s0`/`d0`/`q0`/`h0`/`b0`) for an FP/SIMD register.
pub fn fp_reg_name(reg: u8, bits: u8) -> String {
    let prefix = match bits {
        32 => 's',
        64 => 'd',
        128 => 'q',
        16 => 'h',
        _ => 'b',
    };
    format!("{prefix}{reg}")
}

pub fn parse_imm_u64(tok: &str) -> Option<u64> {
    let t = tok
        .trim()
        .trim_start_matches('#')
        .trim_end_matches(']')
        .trim_end_matches('!')
        .trim();
    if let Some(neg) = t.strip_prefix('-') {
        let abs = parse_unsigned_literal(neg)?;
        return Some((-(abs as i64)) as u64);
    }
    parse_unsigned_literal(t)
}

fn parse_unsigned_literal(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Extracts optional receiver class identifier from `ClassName::Method` or `ClassName$$Method`.
pub fn extract_class_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let head = trimmed.split('(').next().unwrap_or(trimmed).trim();
    let no_ret = head.rsplit_once(' ').map(|(_, r)| r).unwrap_or(head);
    let cls = if let Some((c, _)) = no_ret.rsplit_once("::") {
        c
    } else if let Some((c, _)) = no_ret.rsplit_once("$$") {
        c
    } else {
        return None;
    };
    let cls_clean = cls.rsplit("::").next().unwrap_or(cls).trim();
    if !cls_clean.is_empty()
        && cls_clean.len() <= 48
        && cls_clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && cls_clean
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
    {
        Some(cls_clean.to_string())
    } else {
        None
    }
}

/// Sanitizes an ELF symbol or demangled name into a compact clickable identifier.
pub fn format_func_ident(raw: &str, fallback_va: u64) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return format!("sub_{fallback_va:x}");
    }
    let head = if let Some(idx) = trimmed.find('(') {
        let prefix = trimmed[..idx].trim();
        if prefix.is_empty() {
            trimmed
        } else {
            prefix
        }
    } else {
        trimmed
    };
    let head = head
        .strip_suffix("@plt")
        .or_else(|| head.strip_suffix("@got"))
        .unwrap_or(head);
    let last = head.rsplit_once(' ').map(|(_, r)| r).unwrap_or(head);
    let clean = last.replace("::", "_").replace("$$", "_");
    let mut out = String::with_capacity(clean.len().min(72));
    for ch in clean.chars().take(72) {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            out.push(ch);
        } else if ch == '.' || ch == '~' {
            out.push('_');
        }
    }
    if out.is_empty() {
        format!("sub_{fallback_va:x}")
    } else {
        out
    }
}
