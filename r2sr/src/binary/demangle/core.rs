use super::*;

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
        tpl_stack: Vec::new(),
        last_name: None,
        base_name: None,
        args_frames: Vec::new(),
    };
    let Some(demangled) = parser.parse_encoding() else {
        return name.to_string();
    };
    // Reject partial/malformed parses unless trailing bytes are compiler
    // clone tags (e.g..part.0 / @plt). The tag is preserved the way
    // `c++filt` prints it: `@...` verbatim (`f()@plt`), `.part.0` /
    // `.cold` as ` [clone.part.0]`.
    let demangled = if parser.pos < parser.buf.len() {
        let rest = parser.buf[parser.pos];
        if rest != b'.' && rest != b'@' {
            return name.to_string();
        }
        let suffix = &name[parser.pos..];
        if rest == b'@' {
            format!("{demangled}{suffix}")
        } else if suffix.starts_with(".llvm.") {
            format!("{demangled} ({suffix})")
        } else {
            format!("{demangled} [clone {suffix}]")
        }
    } else {
        demangled
    };
    if demangled.len() > MAX_OUTPUT_BYTES {
        return name.to_string();
    }
    demangled
}

impl<'a, 'b> Parser<'a, 'b> {
    pub(super) fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub(super) fn take(&mut self) -> Option<u8> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    /// Append a substitution candidate. No dedup: libiberty re-adds identical
    /// strings (verified against `c++filt`).
    pub(super) fn push_sub(&mut self, s: String) {
        if self.subs.len() < MAX_SUBS && s.len() <= MAX_OUTPUT_BYTES {
            self.subs.push(s);
        }
    }

    pub(super) fn read_uint(&mut self) -> Option<usize> {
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

    pub(super) fn read_source_name(&mut self) -> Option<String> {
        let len = self.read_uint()?;
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() || len == 0 {
            return None;
        }
        let s = std::str::from_utf8(&self.buf[self.pos..end])
            .ok()?
            .to_string();
        self.pos = end;
        if s == "_GLOBAL__N_1" {
            let mapped = "(anonymous namespace)".to_string();
            self.last_name = Some(mapped.clone());
            return Some(mapped);
        }
        // A source name is the most recently parsed name (libiberty's
        // `di->last_name`); destructors/constructors after it take this name.
        self.last_name = Some(s.clone());
        Some(s)
    }

    /// ABI tags following a name (`B8ne210000` -> `[abi:ne210000]`),
    /// printed after the name and before any template arguments.
    pub(super) fn parse_abi_tags(&mut self) -> Option<String> {
        let mut out = String::new();
        while self.peek() == Some(b'B')
            && self.buf.get(self.pos + 1).is_some_and(|c| c.is_ascii_digit())
        {
            self.pos += 1;
            let tag = self.read_source_name()?;
            out.push_str(&format!("[abi:{tag}]"));
        }
        Some(out)
    }

    pub(super) fn parse_encoding(&mut self) -> Option<String> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_encoding_inner();
        self.depth -= 1;
        out
    }

    pub(super) fn parse_encoding_inner(&mut self) -> Option<String> {
        if self.peek() == Some(b'G') {
            self.pos += 1;
            if self.take()? != b'V' {
                return None;
            }
            // Guard variable for a (usually local) static (`_ZGVZ...`).
            let info = self.parse_name(true)?;
            return Some(format!("guard variable for {}", info.text));
        }
        if self.peek() == Some(b'T') {
            self.pos += 1;
            let prefix = match self.take()? {
                b'V' => "vtable for ",
                b'I' => "typeinfo for ",
                b'S' => "typeinfo name for ",
                b'T' => "VTT for ",
                b'C' => {
                    // Construction vtable (`_ZTC<derived><offset>_<base>`):
                    // `construction vtable for <base>-in-<derived>`; the
                    // numeric offset is ignored.
                    let derived = self.parse_type()?;
                    let _off = self.read_uint()?;
                    if self.take()? != b'_' {
                        return None;
                    }
                    let base = self.parse_type()?;
                    return Some(format!("construction vtable for {base}-in-{derived}"));
                }
                b'h' => {
                    self.read_offset()?;
                    return self
                        .parse_encoding()
                        .map(|n| format!("non-virtual thunk to {n}"));
                }
                b'v' => {
                    self.read_offset()?;
                    self.read_offset()?;
                    return self
                        .parse_encoding()
                        .map(|n| format!("virtual thunk to {n}"));
                }
                _ => return None,
            };
            let ty = self.parse_type()?;
            return Some(format!("{prefix}{ty}"));
        }

        let info = self.parse_name(true)?;
        let NameInfo {
            text: base_name,
            is_const,
            is_volatile,
            is_restrict,
            ref_qual,
            fn_is_template,
            ..
        } = info;
        if self.pos >= self.buf.len() || matches!(self.peek(), Some(b'.' | b'@')) {
            return Some(append_name_quals(
                base_name,
                is_const,
                is_volatile,
                is_restrict,
                ref_qual,
            ));
        }

        let (ret, params, _) = self.parse_bare_function_type(fn_is_template, fn_is_template)?;
        let sig = match ret {
            Some(r) => {
                if params.is_empty() {
                    format!("{r} {base_name}()")
                } else {
                    format!("{r} {base_name}({})", params.join(", "))
                }
            }
            None => {
                if params.is_empty() {
                    format!("{base_name}()")
                } else {
                    format!("{base_name}({})", params.join(", "))
                }
            }
        };
        Some(append_name_quals(
            sig,
            is_const,
            is_volatile,
            is_restrict,
            ref_qual,
        ))
    }

    /// Parse `[<return-type>] <params>` for a function template (return
    /// type present) or a plain function / function type (params only).
    /// Returns `(return_type, params, stopped_at_E)`. The terminating `E`
    /// is NOT consumed: it belongs to the enclosing construct (`F` type,
    /// `Z` local name, `L_Z` literal). A lone `v` param collapses to an
    /// empty list. `require_param` rejects a bare type with no parameter
    /// token at all (`_Z1fIiEv`, `FE` are rejected by `c++filt`).
    pub(super) fn parse_bare_function_type(
        &mut self,
        has_return: bool,
        require_param: bool,
    ) -> Option<(Option<String>, Vec<String>, bool)> {
        let ret = if has_return {
            Some(self.parse_type()?)
        } else {
            None
        };
        let mut params: Vec<String> = Vec::new();
        let mut total_param_bytes = 0usize;
        let mut saw = false;
        let mut stopped_at_e = false;
        while self.pos < self.buf.len() {
            match self.peek()? {
                b'E' => {
                    stopped_at_e = true;
                    break;
                }
                b'.' | b'@' => break,
                b'z' => {
                    self.pos += 1;
                    params.push("...".to_string());
                    saw = true;
                }
                _ => {
                    // A type may be a pack expansion (`Dp...`) producing
                    // several parameters (or none, for an empty pack); a
                    // `Dp` token still counts as a parameter being present.
                    // An empty expansion result (a placeholder substitution
                    // for an empty pack) contributes no visible parameter.
                    let ps = self.parse_type_multi()?;
                    for p in ps {
                        if p.is_empty() {
                            continue;
                        }
                        total_param_bytes = total_param_bytes.saturating_add(p.len() + 2);
                        if total_param_bytes > MAX_OUTPUT_BYTES || params.len() >= 64 {
                            return None;
                        }
                        params.push(p);
                    }
                    saw = true;
                }
            }
        }
        if require_param && !saw {
            return None;
        }
        if params.len() == 1 && params[0] == "void" {
            params.clear();
        }
        Some((ret, params, stopped_at_e))
    }

    pub(super) fn read_offset(&mut self) -> Option<()> {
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
}
