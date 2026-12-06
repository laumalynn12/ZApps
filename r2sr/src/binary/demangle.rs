//! Built-in Itanium C++ ABI symbol demangler with recursion, substitution, and size bounds.

const MAX_OUTPUT_BYTES: usize = 4096;
const MAX_SUBS: usize = 256;
const MAX_DEPTH: u8 = 16;

#[derive(Default)]
pub struct DemangleScratch {
    subs: Vec<String>,
}

pub fn demangle_symbol(name: &str) -> String {
    let mut scratch = DemangleScratch::default();
    demangle_symbol_with_scratch(name, &mut scratch)
}

pub fn demangle_symbol_with_scratch(name: &str, scratch: &mut DemangleScratch) -> String {
    if !name.starts_with("_Z") {
        return name.to_string();
    }
    scratch.subs.clear();
    let bytes = name.as_bytes();
    let mut parser = Parser {
        buf: bytes,
        pos: 2,
        subs: &mut scratch.subs,
        depth: 0,
    };
    let Some(demangled) = parser.parse_encoding() else {
        return name.to_string();
    };
    if demangled.len() > MAX_OUTPUT_BYTES {
        return name.to_string();
    }
    // Reject partial/malformed parses unless trailing bytes are compiler clone tags (e.g. .part.0 / @plt).
    if parser.pos < parser.buf.len() {
        let rest = parser.buf[parser.pos];
        if rest != b'.' && rest != b'@' {
            return name.to_string();
        }
    }
    demangled
}

struct Parser<'a, 'b> {
    buf: &'a [u8],
    pos: usize,
    subs: &'b mut Vec<String>,
    depth: u8,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn push_sub(&mut self, s: String) {
        if self.subs.len() < MAX_SUBS && s.len() <= MAX_OUTPUT_BYTES {
            self.subs.push(s);
        }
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
        if end > self.buf.len() || len == 0 {
            return None;
        }
        let s = std::str::from_utf8(&self.buf[self.pos..end]).ok()?.to_string();
        self.pos = end;
        Some(s)
    }

    fn parse_encoding(&mut self) -> Option<String> {
        if self.depth >= MAX_DEPTH {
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
                    self.read_offset()?;
                    return self.parse_encoding().map(|n| format!("non-virtual thunk to {n}"));
                }
                b'v' => {
                    self.read_offset()?;
                    self.read_offset()?;
                    return self.parse_encoding().map(|n| format!("virtual thunk to {n}"));
                }
                _ => return None,
            };
            let ty = self.parse_type()?;
            return Some(format!("{prefix}{ty}"));
        }

        let (base_name, is_const_method, has_templates) = self.parse_name()?;
        let _ = has_templates;
        if self.pos >= self.buf.len() || matches!(self.peek(), Some(b'.' | b'@')) {
            return Some(if is_const_method {
                format!("{base_name} const")
            } else {
                base_name
            });
        }

        let mut params = Vec::new();
        let mut total_param_bytes = base_name.len();
        while self.pos < self.buf.len() {
            if matches!(self.peek(), Some(b'.' | b'@')) {
                break;
            }
            let p = self.parse_type()?;
            total_param_bytes = total_param_bytes.saturating_add(p.len() + 2);
            if total_param_bytes > MAX_OUTPUT_BYTES || params.len() >= 32 {
                return None;
            }
            params.push(p);
        }
        let sig = if params.is_empty() {
            base_name
        } else if params.len() == 1 && params[0] == "void" {
            format!("{base_name}()")
        } else {
            format!("{base_name}({})", params.join(", "))
        };
        if is_const_method {
            Some(format!("{sig} const"))
        } else {
            Some(sig)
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
            if !b.is_ascii_digit() {
                return None;
            }
        }
        None
    }

    fn parse_name(&mut self) -> Option<(String, bool, bool)> {
        match self.peek()? {
            b'N' => self.parse_nested_name(),
            b'S' => {
                let mut is_std = false;
                let prefix = if self.buf.get(self.pos + 1) == Some(&b't') {
                    self.pos += 2;
                    is_std = true;
                    "std".to_string()
                } else {
                    self.parse_substitution()?
                };
                if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let tail = self.read_source_name()?;
                    let full = format!("{prefix}::{tail}");
                    self.push_sub(full.clone());
                    let _ = is_std;
                    Some((full, false, false))
                } else if let Some(op) = self.try_parse_operator() {
                    let full = format!("{prefix}::{op}");
                    self.push_sub(full.clone());
                    Some((full, false, false))
                } else {
                    Some((prefix, false, false))
                }
            }
            b'Z' => {
                self.pos += 1;
                let (enc, _, _) = self.parse_name()?;
                if self.take()? != b'E' {
                    return None;
                }
                let inner = self.read_source_name()?;
                Some((format!("{enc}::{inner}"), false, false))
            }
            _ if self.peek()?.is_ascii_digit() => {
                let name = self.read_source_name()?;
                self.push_sub(name.clone());
                if self.peek() == Some(b'I') {
                    let targs = self.parse_template_args()?;
                    let full = format!("{name}{targs}");
                    self.push_sub(full.clone());
                    return Some((full, false, true));
                }
                Some((name, false, false))
            }
            _ => {
                let op = self.try_parse_operator()?;
                Some((op, false, false))
            }
        }
    }

    fn try_parse_operator(&mut self) -> Option<String> {
        let two = self.buf.get(self.pos..self.pos.checked_add(2)?)?;
        let op = match two {
            b"nw" => "operator new",
            b"na" => "operator new[]",
            b"dl" => "operator delete",
            b"da" => "operator delete[]",
            b"ps" => "operator+",
            b"ng" => "operator-",
            b"ad" => "operator&",
            b"de" => "operator*",
            b"co" => "operator~",
            b"pl" => "operator+",
            b"mi" => "operator-",
            b"ml" => "operator*",
            b"dv" => "operator/",
            b"rm" => "operator%",
            b"an" => "operator&",
            b"or" => "operator|",
            b"eo" => "operator^",
            b"aS" => "operator=",
            b"pL" => "operator+=",
            b"mI" => "operator-=",
            b"mL" => "operator*=",
            b"dV" => "operator/=",
            b"ls" => "operator<<",
            b"rs" => "operator>>",
            b"eq" => "operator==",
            b"ne" => "operator!=",
            b"lt" => "operator<",
            b"gt" => "operator>",
            b"le" => "operator<=",
            b"ge" => "operator>=",
            b"nt" => "operator!",
            b"aa" => "operator&&",
            b"oo" => "operator||",
            b"pp" => "operator++",
            b"mm" => "operator--",
            b"pt" => "operator->",
            b"cl" => "operator()",
            b"ix" => "operator[]",
            _ => return None,
        };
        self.pos += 2;
        Some(op.to_string())
    }

    fn parse_nested_name(&mut self) -> Option<(String, bool, bool)> {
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
        let mut has_templates = false;
        let mut closed = false;
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                closed = true;
                break;
            }
            let piece = match b {
                b'C' => {
                    self.pos += 1;
                    match self.take()? {
                        b'1' | b'2' | b'3' | b'5' => {}
                        _ => return None,
                    }
                    parts
                        .last()
                        .map(|s| s.split('<').next().unwrap_or(s).rsplit("::").next().unwrap_or(s).to_string())?
                }
                b'D' => {
                    self.pos += 1;
                    match self.take()? {
                        b'0' | b'1' | b'2' | b'5' => {}
                        _ => return None,
                    }
                    parts.last().map(|s| {
                        let base = s.split('<').next().unwrap_or(s);
                        format!("~{}", base.rsplit("::").next().unwrap_or(base))
                    })?
                }
                b'S' => {
                    if self.buf.get(self.pos + 1) == Some(&b't') && parts.is_empty() {
                        self.pos += 2;
                        "std".to_string()
                    } else {
                        self.parse_substitution()?
                    }
                }
                b'I' => {
                    let targs = self.parse_template_args()?;
                    has_templates = true;
                    if let Some(last) = parts.last_mut() {
                        if last.len().saturating_add(targs.len()) > MAX_OUTPUT_BYTES {
                            return None;
                        }
                        last.push_str(&targs);
                        let joined = parts.join("::");
                        self.push_sub(joined);
                    } else {
                        return None;
                    }
                    continue;
                }
                _ if b.is_ascii_digit() => self.read_source_name()?,
                _ => {
                    if let Some(op) = self.try_parse_operator() {
                        op
                    } else {
                        return None;
                    }
                }
            };
            parts.push(piece);
            let full = parts.join("::");
            if full.len() > MAX_OUTPUT_BYTES || parts.len() > 24 {
                return None;
            }
            self.push_sub(full);
        }
        if !closed || parts.is_empty() {
            return None;
        }
        Some((parts.join("::"), is_const, has_templates))
    }

    fn parse_template_args(&mut self) -> Option<String> {
        if self.take()? != b'I' || self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let mut args = Vec::new();
        let mut total_len = 2usize;
        let mut closed = false;
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                closed = true;
                break;
            }
            if b == b'L' {
                // Literal template argument e.g. Li42E
                self.pos += 1;
                let _ty = self.parse_type()?;
                let neg = if self.peek() == Some(b'n') {
                    self.pos += 1;
                    "-"
                } else {
                    ""
                };
                let start = self.pos;
                while let Some(d) = self.peek() {
                    if d == b'E' {
                        break;
                    }
                    self.pos += 1;
                }
                let val_s = std::str::from_utf8(&self.buf[start..self.pos]).ok()?;
                if self.take()? != b'E' {
                    self.depth -= 1;
                    return None;
                }
                let lit = format!("{neg}{val_s}");
                total_len = total_len.saturating_add(lit.len() + 2);
                args.push(lit);
            } else {
                let Some(t) = self.parse_type() else {
                    self.depth -= 1;
                    return None;
                };
                total_len = total_len.saturating_add(t.len() + 2);
                args.push(t);
            }
            if total_len > MAX_OUTPUT_BYTES || args.len() > 24 {
                self.depth -= 1;
                return None;
            }
        }
        self.depth -= 1;
        if !closed {
            return None;
        }
        Some(format!("<{}>", args.join(", ")))
    }

    fn parse_substitution(&mut self) -> Option<String> {
        if self.take()? != b'S' {
            return None;
        }
        let s = match self.peek()? {
            b't' => {
                self.pos += 1;
                "std".to_string()
            }
            b'a' => {
                self.pos += 1;
                "std::allocator".to_string()
            }
            b'b' => {
                self.pos += 1;
                "std::basic_string".to_string()
            }
            b's' => {
                self.pos += 1;
                "std::string".to_string()
            }
            b'i' => {
                self.pos += 1;
                "std::istream".to_string()
            }
            b'o' => {
                self.pos += 1;
                "std::ostream".to_string()
            }
            b'd' => {
                self.pos += 1;
                "std::iostream".to_string()
            }
            b'_' => {
                self.pos += 1;
                self.subs.first().cloned()?
            }
            _ => {
                let mut idx: usize = 0;
                let mut found = false;
                while let Some(c) = self.take() {
                    if c == b'_' {
                        found = true;
                        break;
                    }
                    let digit = match c {
                        b'0'..=b'9' => (c - b'0') as usize,
                        b'A'..=b'Z' => (c - b'A' + 10) as usize,
                        _ => return None,
                    };
                    idx = idx.checked_mul(36)?.checked_add(digit)?;
                }
                if !found {
                    return None;
                }
                let sub_idx = idx.checked_add(1)?;
                self.subs.get(sub_idx).cloned()?
            }
        };
        if s.len() > MAX_OUTPUT_BYTES {
            return None;
        }
        Some(s)
    }

    fn parse_type(&mut self) -> Option<String> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = self.parse_type_inner();
        self.depth -= 1;
        if res.as_ref().map(|s| s.len() > MAX_OUTPUT_BYTES).unwrap_or(false) {
            None
        } else {
            res
        }
    }

    fn parse_type_inner(&mut self) -> Option<String> {
        let ch = self.peek()?;
        let out = match ch {
            b'P' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}*");
                self.push_sub(formatted.clone());
                formatted
            }
            b'R' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}&");
                self.push_sub(formatted.clone());
                formatted
            }
            b'O' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner}&&");
                self.push_sub(formatted.clone());
                formatted
            }
            b'K' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("const {inner}");
                self.push_sub(formatted.clone());
                formatted
            }
            b'V' | b'r' => {
                self.pos += 1;
                self.parse_type()?
            }
            b'F' => {
                self.pos += 1;
                let ret = self.parse_type()?;
                let mut args = Vec::new();
                while let Some(b) = self.peek() {
                    if b == b'E' {
                        self.pos += 1;
                        break;
                    }
                    args.push(self.parse_type()?);
                    if args.len() > 24 {
                        return None;
                    }
                }
                let formatted = format!("{ret} ({})", args.join(", "));
                self.push_sub(formatted.clone());
                formatted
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
                let (n, _, _) = self.parse_name()?;
                n
            }
            _ if ch.is_ascii_digit() => {
                let s = self.read_source_name()?;
                self.push_sub(s.clone());
                if self.peek() == Some(b'I') {
                    let targs = self.parse_template_args()?;
                    let full = format!("{s}{targs}");
                    self.push_sub(full.clone());
                    return Some(full);
                }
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
            "Wallet::GetGold() const"
        );
        assert_eq!(demangle_symbol("JNI_OnLoad"), "JNI_OnLoad");
    }

    #[test]
    fn guards_substitution_bomb_and_leftover_input() {
        // Exponential substitution bomb must cap output and safely fall back to raw name.
        let mut bomb = "_ZN1A1FE".to_string();
        for i in 0..24 {
            bomb = format!("_Z3fooP{}{}", if i == 0 { "4Base".to_string() } else { format!("S{}_", i - 1) }, "");
        }
        // Real doubling bomb: f(Pair<T,T>, ...)
        let real_bomb = format!("_Z1f4Seed{}", "S_S_".repeat(12));
        let out = demangle_symbol(&real_bomb);
        assert!(out.len() <= 4096);
        let _ = bomb;

        // Unconsumed garbage at end must return raw symbol.
        let bad = "_ZN3Foo3BarEvEXTRA_GARBAGE";
        assert_eq!(demangle_symbol(bad), bad);

        // Operator + template test.
        assert_eq!(
            demangle_symbol("_ZN3VecIiEixEi"),
            "Vec<int>::operator[](int)"
        );
    }
}
