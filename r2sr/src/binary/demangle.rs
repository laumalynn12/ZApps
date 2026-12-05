//! Built-in Itanium C++ ABI symbol demangler (written from scratch).

pub fn demangle_symbol(name: &str) -> String {
    if !name.starts_with("_Z") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut parser = Parser {
        buf: bytes,
        pos: 2,
        subs: Vec::new(),
        depth: 0,
    };
    parser.parse_encoding().unwrap_or_else(|| name.to_string())
}

struct Parser<'a> {
    buf: &'a [u8],
    pos: usize,
    subs: Vec<String>,
    depth: u8,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn read_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val: usize = 0;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            self.pos += 1;
            val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
        }
        if self.pos == start {
            None
        } else {
            Some(val)
        }
    }

    fn read_source_name(&mut self) -> Option<String> {
        let len = self.read_uint()?;
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let s = std::str::from_utf8(&self.buf[self.pos..end]).ok()?.to_string();
        self.pos = end;
        Some(s)
    }

    fn parse_encoding(&mut self) -> Option<String> {
        if self.depth > 16 {
            return None;
        }
        self.depth += 1;
        let out = self.parse_encoding_inner();
        self.depth -= 1;
        out
    }

    fn parse_encoding_inner(&mut self) -> Option<String> {
        if self.peek() == Some(b'T') {
            self.pos += 1;
            let prefix = match self.take()? {
                b'V' => "vtable for ",
                b'I' => "typeinfo for ",
                b'S' => "typeinfo name for ",
                b'T' => "VTT for ",
                b'h' => {
                    let _ = self.read_offset();
                    return self.parse_encoding().map(|n| format!("non-virtual thunk to {n}"));
                }
                b'v' => {
                    let _ = self.read_offset();
                    let _ = self.read_offset();
                    return self.parse_encoding().map(|n| format!("virtual thunk to {n}"));
                }
                _ => return None,
            };
            let ty = self.parse_type()?;
            return Some(format!("{prefix}{ty}"));
        }

        let (base_name, had_nested) = self.parse_name()?;
        // Skip optional ABI tags / local discriminator if nothing follows.
        if self.pos >= self.buf.len() {
            return Some(base_name);
        }
        if !had_nested && self.peek().map(|c| c == b'.').unwrap_or(false) {
            return Some(base_name);
        }

        let mut params = Vec::new();
        while self.pos < self.buf.len() {
            let b = self.peek()?;
            if b == b'.' || b == b'$' {
                break;
            }
            if let Some(p) = self.parse_type() {
                params.push(p);
            } else {
                break;
            }
            if params.len() > 24 {
                break;
            }
        }
        if params.is_empty() {
            Some(base_name)
        } else if params.len() == 1 && params[0] == "void" {
            Some(format!("{base_name}()"))
        } else {
            Some(format!("{base_name}({})", params.join(", ")))
        }
    }

    fn read_offset(&mut self) -> Option<()> {
        if self.peek() == Some(b'n') {
            self.pos += 1;
        }
        while let Some(b) = self.take() {
            if b == b'_' {
                return Some(());
            }
        }
        None
    }

    fn parse_name(&mut self) -> Option<(String, bool)> {
        match self.peek()? {
            b'N' => {
                let nested = self.parse_nested_name()?;
                Some((nested, true))
            }
            b'S' => {
                let prefix = self.parse_substitution()?;
                if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let tail = self.read_source_name()?;
                    Some((format!("{prefix}::{tail}"), false))
                } else {
                    Some((prefix, false))
                }
            }
            b'Z' => {
                self.pos += 1;
                let (enc, _) = self.parse_name().unwrap_or_else(|| ("local".to_string(), false));
                if self.peek() == Some(b'E') {
                    self.pos += 1;
                }
                let inner = self.read_source_name().unwrap_or_default();
                if inner.is_empty() {
                    Some((enc, false))
                } else {
                    Some((format!("{enc}::{inner}"), false))
                }
            }
            _ => {
                let name = self.read_source_name()?;
                self.subs.push(name.clone());
                Some((name, false))
            }
        }
    }

    fn parse_nested_name(&mut self) -> Option<String> {
        if self.take()? != b'N' {
            return None;
        }
        let mut is_const = false;
        while let Some(b) = self.peek() {
            match b {
                b'K' => {
                    is_const = true;
                    self.pos += 1;
                }
                b'r' | b'V' | b'R' | b'O' => self.pos += 1,
                _ => break,
            }
        }

        let mut parts: Vec<String> = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                break;
            }
            let piece = match b {
                b'C' => {
                    self.pos += 1;
                    let _ = self.take();
                    parts.last().map(|s| s.rsplit("::").next().unwrap_or(s).to_string())?
                }
                b'D' => {
                    self.pos += 1;
                    let _ = self.take();
                    parts
                        .last()
                        .map(|s| format!("~{}", s.rsplit("::").next().unwrap_or(s)))?
                }
                b'S' => self.parse_substitution()?,
                b'I' => {
                    let targs = self.parse_template_args()?;
                    if let Some(last) = parts.last_mut() {
                        last.push_str(&targs);
                        let joined = parts.join("::");
                        self.subs.push(joined);
                    }
                    continue;
                }
                _ if b.is_ascii_digit() => self.read_source_name()?,
                _ => break,
            };
            parts.push(piece);
            let full = parts.join("::");
            self.subs.push(full);
            if parts.len() > 20 {
                break;
            }
        }
        if parts.is_empty() {
            return None;
        }
        let mut res = parts.join("::");
        if is_const {
            res.push_str(" const");
        }
        Some(res)
    }

    fn parse_template_args(&mut self) -> Option<String> {
        if self.take()? != b'I' || self.depth > 16 {
            return None;
        }
        self.depth += 1;
        let mut args = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                break;
            }
            if b == b'X' {
                // Skip complex expression nodes gracefully.
                self.pos += 1;
                break;
            }
            if let Some(t) = self.parse_type() {
                args.push(t);
            } else {
                break;
            }
            if args.len() > 16 {
                break;
            }
        }
        self.depth -= 1;
        Some(format!("<{}>", args.join(", ")))
    }

    fn parse_substitution(&mut self) -> Option<String> {
        if self.take()? != b'S' {
            return None;
        }
        match self.peek()? {
            b't' => {
                self.pos += 1;
                Some("std".to_string())
            }
            b'a' => {
                self.pos += 1;
                Some("std::allocator".to_string())
            }
            b'b' => {
                self.pos += 1;
                Some("std::basic_string".to_string())
            }
            b's' => {
                self.pos += 1;
                Some("std::string".to_string())
            }
            b'i' => {
                self.pos += 1;
                Some("std::istream".to_string())
            }
            b'o' => {
                self.pos += 1;
                Some("std::ostream".to_string())
            }
            b'd' => {
                self.pos += 1;
                Some("std::iostream".to_string())
            }
            b'_' => {
                self.pos += 1;
                self.subs.first().cloned().or_else(|| Some("S_".to_string()))
            }
            _ => {
                let mut idx: usize = 0;
                while let Some(c) = self.take() {
                    if c == b'_' {
                        let sub_idx = idx + 1;
                        return self.subs.get(sub_idx).cloned().or_else(|| Some(format!("S{idx}_")));
                    }
                    let digit = match c {
                        b'0'..=b'9' => (c - b'0') as usize,
                        b'A'..=b'Z' => (c - b'A' + 10) as usize,
                        _ => return None,
                    };
                    idx = idx * 36 + digit;
                }
                None
            }
        }
    }

    fn parse_type(&mut self) -> Option<String> {
        if self.depth > 16 {
            return None;
        }
        self.depth += 1;
        let res = self.parse_type_inner();
        self.depth -= 1;
        res
    }

    fn parse_type_inner(&mut self) -> Option<String> {
        let ch = self.peek()?;
        let out = match ch {
            b'P' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}*");
                self.subs.push(formatted.clone());
                formatted
            }
            b'R' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}&");
                self.subs.push(formatted.clone());
                formatted
            }
            b'O' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}&&");
                self.subs.push(formatted.clone());
                formatted
            }
            b'K' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("const {inner}");
                self.subs.push(formatted.clone());
                formatted
            }
            b'V' | b'r' => {
                self.pos += 1;
                self.parse_type()?
            }
            b'v' => {
                self.pos += 1;
                "void".to_string()
            }
            b'b' => {
                self.pos += 1;
                "bool".to_string()
            }
            b'c' => {
                self.pos += 1;
                "char".to_string()
            }
            b'a' => {
                self.pos += 1;
                "signed char".to_string()
            }
            b'h' => {
                self.pos += 1;
                "unsigned char".to_string()
            }
            b's' => {
                self.pos += 1;
                "short".to_string()
            }
            b't' => {
                self.pos += 1;
                "unsigned short".to_string()
            }
            b'i' => {
                self.pos += 1;
                "int".to_string()
            }
            b'j' => {
                self.pos += 1;
                "unsigned int".to_string()
            }
            b'l' => {
                self.pos += 1;
                "long".to_string()
            }
            b'm' => {
                self.pos += 1;
                "unsigned long".to_string()
            }
            b'x' => {
                self.pos += 1;
                "long long".to_string()
            }
            b'y' => {
                self.pos += 1;
                "unsigned long long".to_string()
            }
            b'f' => {
                self.pos += 1;
                "float".to_string()
            }
            b'd' => {
                self.pos += 1;
                "double".to_string()
            }
            b'N' | b'S' => {
                let (n, _) = self.parse_name()?;
                n
            }
            _ if ch.is_ascii_digit() => {
                let s = self.read_source_name()?;
                self.subs.push(s.clone());
                s
            }
            _ => return None,
        };
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::demangle_symbol;

    #[test]
    fn demangles_nested_methods_and_builtins() {
        assert_eq!(
            demangle_symbol("_ZN6Player10TakeDamageEif"),
            "Player::TakeDamage(int, float)"
        );
        assert_eq!(
            demangle_symbol("_ZN4Game6Engine4InitEv"),
            "Game::Engine::Init()"
        );
        assert_eq!(
            demangle_symbol("_ZNK6Wallet7GetGoldEv"),
            "Wallet::GetGold const()"
        );
        assert_eq!(demangle_symbol("JNI_OnLoad"), "JNI_OnLoad");
    }
}
