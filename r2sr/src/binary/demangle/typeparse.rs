use super::*;

impl<'a, 'b> Parser<'a, 'b> {
    pub(super) fn parse_type(&mut self) -> Option<String> {
        // SFINAE marker `Tn<type>`: transparent in type position.
        if self.peek() == Some(b'T')
            && self.buf.get(self.pos + 1) == Some(&b'n')
            && self.buf.get(self.pos + 2) != Some(&b'_')
        {
            self.pos += 2;
            return self.parse_type();
        }
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = self.parse_type_inner();
        self.depth -= 1;
        if res
            .as_ref()
            .map(|s| s.len() > MAX_OUTPUT_BYTES)
            .unwrap_or(false)
        {
            None
        } else {
            res
        }
    }

    /// Parse one type, which may expand to several types when it is a
    /// parameter-pack expansion (`Dp...`).
    pub(super) fn parse_type_multi(&mut self) -> Option<Vec<String>> {
        if self.peek() == Some(b'D') && self.buf.get(self.pos + 1) == Some(&b'p') {
            self.pos += 2;
            self.parse_pack_expansion()
        } else {
            Some(vec![self.parse_type()?])
        }
    }

    /// Parse a parameter-pack expansion (`Dp <type>`, the `Dp` already
    /// consumed). `Dp` + a template parameter that names a pack expands to
    /// the pack's elements from that parameter's index to the end of the
    /// pack (each wrapped in any qualifiers on the operand, e.g. `DpOT0_`
    /// -> each element `&&`, with reference collapsing); an out-of-range
    /// index is an empty pack. `Dp` + a single (non-pack) type prints as
    /// `(<type>)...`, `Dp` + a substitution as `(<type>...)`.
    /// Substitution-table effects (verified against `c++filt`): a pack
    /// expansion yielding 0 or 1 types pushes two entries (the resolved
    /// operand and the expansion result); one yielding 2+ types pushes
    /// none.
    pub(super) fn parse_pack_expansion(&mut self) -> Option<Vec<String>> {
        // Qualifiers on the operand (`DpOT0_`, `DpROT0_`,...), outermost
        // first.
        let mut quals: Vec<u8> = Vec::new();
        while let Some(b) = self.peek() {
            match b {
                b'P' | b'R' | b'O' | b'K' | b'V' | b'r' => {
                    quals.push(b);
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let apply_quals = |t: String, quals: &[u8]| -> String {
            let mut t = t;
            for q in quals.iter().rev() {
                t = apply_qualifier(&t, *q);
            }
            t
        };
        // Template-parameter operand: resolve the pack index.
        if self.peek() == Some(b'T') {
            self.pos += 1; // `T`
            let idx = if self.peek() == Some(b'_') {
                self.pos += 1;
                0usize
            } else {
                let n = self.read_uint()?;
                if self.take()? != b'_' {
                    return None;
                }
                n.checked_add(1)?
            };
            let (args, pack_range) = self.tpl_stack.last()?.clone();
            if let Some((ps, pe)) = pack_range {
                if idx >= ps && idx < pe {
                    // Pack element: expand from idx to the pack's end.
                    let mut out: Vec<String> = Vec::new();
                    for elem in args.iter().skip(idx).take(pe - idx) {
                        out.push(apply_quals(elem.clone(), &quals));
                    }
                    if out.len() <= 1 {
                        // 0- or 1-element expansion pushes the resolved
                        // operand and the result.
                        let resolved = out.first().cloned().unwrap_or_default();
                        self.push_sub(resolved.clone());
                        self.push_sub(resolved);
                    } else {
                        // A multi-element pack expansion pushes the pack
                        // itself twice (resolved operand and expansion
                        // result); using it later expands to its elements.
                        let joined = out.join(", ");
                        self.push_sub(joined.clone());
                        self.push_sub(joined);
                    }
                    return Some(out);
                }
            }
            if idx >= args.len() {
                // Out-of-range index: an empty pack (e.g. `CreateSP` with
                // no pack arguments) — but only when a pack actually starts
                // at or before this index; otherwise the parameter does not
                // exist. Pushes two placeholder entries.
                let is_empty_pack = pack_range.map(|(ps, _)| idx >= ps).unwrap_or(false);
                if !is_empty_pack {
                    return None;
                }
                self.push_sub(String::new());
                self.push_sub(String::new());
                return Some(Vec::new());
            }
            // Single (non-pack) template parameter.
            let resolved = apply_quals(args.get(idx)?.clone(), &quals);
            self.push_sub(resolved.clone());
            let result = format!("({resolved})...");
            self.push_sub(result.clone());
            return Some(vec![result]);
        }
        // Substitution or concrete-type operand.
        let (is_sub, ty) = if self.peek() == Some(b'S') {
            let (s, _) = self.parse_substitution()?;
            (true, s)
        } else {
            (false, self.parse_type()?)
        };
        let t = apply_quals(ty, &quals);
        self.push_sub(t.clone());
        if is_sub {
            let result = format!("({t}...)");
            self.push_sub(result.clone());
            Some(vec![result])
        } else {
            let result = format!("({t})...");
            self.push_sub(result.clone());
            Some(vec![result])
        }
    }

    pub(super) fn parse_type_inner(&mut self) -> Option<String> {
        let ch = self.peek()?;
        let out = match ch {
            b'P' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = wrap_type(&inner, WrapKind::Ptr);
                self.push_sub(formatted.clone());
                formatted
            }
            b'R' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = wrap_type(&inner, WrapKind::LRef);
                self.push_sub(formatted.clone());
                formatted
            }
            b'O' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = wrap_type(&inner, WrapKind::RRef);
                self.push_sub(formatted.clone());
                formatted
            }
            b'K' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = wrap_type(&inner, WrapKind::Const);
                self.push_sub(formatted.clone());
                formatted
            }
            b'V' => {
                // `volatile` prints postfix (`int volatile`) and IS a
                // substitution candidate (`_Z1fViS_` ->
                // `f(int volatile, int volatile)`).
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner} volatile");
                self.push_sub(formatted.clone());
                formatted
            }
            b'r' => {
                // `restrict` prints postfix and IS a substitution
                // candidate, like `volatile`.
                self.pos += 1;
                let inner = self.parse_type()?;
                let formatted = format!("{inner} restrict");
                self.push_sub(formatted.clone());
                formatted
            }
            b'F' => {
                self.pos += 1;
                if self.peek() == Some(b'Y') {
                    // `extern "C"` function type; `c++filt` prints it like `F`.
                    self.pos += 1;
                }
                let (ret, params, stopped_at_e) = self.parse_bare_function_type(true, true)?;
                if !stopped_at_e {
                    return None;
                }
                self.pos += 1; // consume the `E` closing the function type.
                let ret = ret?;
                let formatted = format_function_type(&ret, &params);
                self.push_sub(formatted.clone());
                formatted
            }
            b'T' => {
                let resolved = self.parse_template_param(true)?;
                if self.peek() == Some(b'I') {
                    // Template-id whose template name is a template
                    // parameter (`T_<args>`, e.g. `TSharedRef<T_<S1_>,...>`
                    // in libUE4.so).
                    let (targs, (_, _)) = self.parse_template_args()?;
                    self.last_name = Some(last_name_component(&resolved).to_string());
                    let full = join_template_args(&resolved, &targs);
                    self.push_sub(full.clone());
                    full
                } else {
                    resolved
                }
            }
            b'D' => {
                self.pos += 1;
                match self.peek()? {
                    b's' => {
                        self.pos += 1;
                        "char16_t".to_string()
                    }
                    b'i' => {
                        self.pos += 1;
                        "char32_t".to_string()
                    }
                    b'n' => {
                        self.pos += 1;
                        // `Dn` is not a substitution candidate. llvm-cxxfilt
                        // spells it `std::nullptr_t`.
                        "std::nullptr_t".to_string()
                    }
                    b'a' => {
                        self.pos += 1;
                        "auto".to_string()
                    }
                    b'c' => {
                        self.pos += 1;
                        "decltype(auto)".to_string()
                    }
                    b'u' => {
                        self.pos += 1;
                        "char8_t".to_string()
                    }
                    b'h' => {
                        self.pos += 1;
                        "half".to_string()
                    }
                    b'f' => {
                        self.pos += 1;
                        "_Float16".to_string()
                    }
                    b'T' => {
                        self.pos += 1;
                        let (expr, _) = self.parse_expression()?;
                        if self.take()? != b'E' {
                            return None;
                        }
                        let formatted = format!("decltype ({expr})");
                        self.push_sub(formatted.clone());
                        formatted
                    }
                    b't' => {
                        self.pos += 1;
                        let name = self.parse_unqualified_name()?;
                        if self.take()? != b'E' {
                            return None;
                        }
                        let formatted = format!("decltype ({name})");
                        self.push_sub(formatted.clone());
                        formatted
                    }
                    _ => return None,
                }
            }
            b'A' => {
                self.pos += 1;
                // The dimension is a number, `_` (unspecified), or a
                // template parameter resolving to a literal
                // (`AT_` with `T_` = `1u` -> `[1u]`).
                let bound: Option<String> = if self.peek() == Some(b'_') {
                    self.pos += 1;
                    None
                } else if self.peek() == Some(b'T') {
                    let dim = self.parse_template_param(false)?;
                    if self.take()? != b'_' {
                        return None;
                    }
                    Some(dim)
                } else {
                    let n = self.read_uint()?;
                    if self.take()? != b'_' {
                        return None;
                    }
                    Some(n.to_string())
                };
                let elem = self.parse_type()?;
                let dim = match bound {
                    Some(n) => format!("[{n}]"),
                    None => "[]".to_string(),
                };
                // New (outer) dimensions go right after the element type,
                // before any existing dimensions: `int [2][3]`. The existing
                // dimensions must be found at the top level, not inside
                // `<...>` template arguments (`A<int [2]> [3]`, not
                // `A<int [3]2]>`).
                let formatted = match top_level_array_bracket(&elem) {
                    Some(pos) => {
                        let (head, tail) = elem.split_at(pos);
                        format!("{} {dim}{tail}", head.trim_end())
                    }
                    None => format!("{elem} {dim}"),
                };
                self.push_sub(formatted.clone());
                formatted
            }
            b'M' => {
                self.pos += 1;
                let class_ty = self.parse_type()?;
                let member_ty = self.parse_type()?;
                let formatted = if is_function_type(&member_ty) {
                    let lp = matching_open_paren(&member_ty)?;
                    let (before, after) = member_ty.split_at(lp);
                    format!("{} ({}::*){}", before.trim_end(), class_ty, after)
                } else {
                    format!("{member_ty} {class_ty}::*")
                };
                self.push_sub(formatted.clone());
                formatted
            }
            b'v' => {
                self.pos += 1;
                "void".to_string()
            }
            b'w' => {
                self.pos += 1;
                "wchar_t".to_string()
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
            b'e' => {
                self.pos += 1;
                "long double".to_string()
            }
            b'g' => {
                self.pos += 1;
                "__float128".to_string()
            }
            b'n' => {
                self.pos += 1;
                "__int128".to_string()
            }
            b'o' => {
                self.pos += 1;
                "unsigned __int128".to_string()
            }
            b'z' => {
                self.pos += 1;
                "...".to_string()
            }
            b'N' | b'S' | b'Z' => {
                let info = self.parse_name(false)?;
                let text = info.text;
                if !info.is_bare_sub {
                    self.push_sub(text.clone());
                }
                text
            }
            _ if ch.is_ascii_digit() => {
                let s = self.read_source_name()?;
                self.push_sub(s.clone());
                if self.peek() == Some(b'I') {
                    let (targs, (_, _)) = self.parse_template_args()?;
                    // A template-id resets the last parsed name to its
                    // template name (`X<B>` -> `X`).
                    self.last_name = Some(s.clone());
                    let full = format!("{s}{targs}");
                    self.push_sub(full.clone());
                    return Some(full);
                }
                s
            }
            _ => {
                // `c++filt` leniently accepts an operator code as a (bogus)
                // type (`_Z1fplS_` -> `f(operator+, operator+)`), and such
                // a type IS a substitution candidate.
                let info = self.parse_name(false)?;
                let text = info.text;
                if !info.is_bare_sub {
                    self.push_sub(text.clone());
                }
                text
            }
        };
        Some(out)
    }
}
