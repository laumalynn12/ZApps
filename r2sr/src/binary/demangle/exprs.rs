use super::*;

impl<'a, 'b> Parser<'a, 'b> {
    /// Parse a template-argument expression (`X...E` contents).
    pub(super) fn parse_expression(&mut self) -> Option<(String, ExprKind)> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_expression_inner();
        self.depth -= 1;
        out
    }

    pub(super) fn parse_expression_inner(&mut self) -> Option<(String, ExprKind)> {
        let ch = self.peek()?;
        match ch {
            b'L' => {
                if self.buf.get(self.pos + 1) == Some(&b'_')
                    && self.buf.get(self.pos + 2) == Some(&b'Z')
                {
                    // Bare address literal in an expression: the full
                    // `name(params)` form, for nested names too
                    // (`_Z1fIXL_ZN1A1gEPiEEEvv` -> `A::g(int*)`). The
                    // `ad` case is handled by the unary `ad` branch below.
                    let (name, params, _, _, _) = self.parse_address_literal()?;
                    Some((format!("{}({})", name, params.join(", ")), ExprKind::Other))
                } else {
                    Some((self.parse_literal()?, ExprKind::Literal))
                }
            }
            b'T' => Some((self.parse_template_param(false)?, ExprKind::Other)),
            b'S' => {
                let (sub, kind) = self.parse_substitution()?;
                if kind == SubKind::StdPrefix
                    && self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false)
                {
                    let tail = self.read_source_name()?;
                    Some((format!("{sub}::{tail}"), ExprKind::Other))
                } else if kind == SubKind::StdPrefix {
                    if let Some(op) = self.try_parse_operator_or_cv() {
                        Some((format!("{sub}::{op}"), ExprKind::Other))
                    } else {
                        Some((sub, ExprKind::Other))
                    }
                } else {
                    Some((sub, ExprKind::Other))
                }
            }
            b'N' | b'Z' | b'U' => {
                let info = self.parse_name(false)?;
                // Qualifiers on the name print after it (a `Z` local name
                // propagates its entity's qualifiers in `info`).
                let text = append_name_quals(
                    info.text,
                    info.is_const,
                    info.is_volatile,
                    info.is_restrict,
                    info.ref_qual,
                );
                Some((text, ExprKind::Other))
            }
            _ if ch.is_ascii_digit() => {
                let info = self.parse_name(false)?;
                Some((info.text, ExprKind::Other))
            }
            _ => {
                let two = self.buf.get(self.pos..self.pos.checked_add(2)?)?;
                // `ad` applied to an address literal prints `&name(params)`
                // (llvm-cxxfilt form, no outer parens), and `&name` with no
                // parameters (`_Z1fIXadL_Z1gPiEEEvv` -> `void f<&g(int*)>()`;
                // DelegateTask member functions print
                // `&physx::Pt::Collision::mergeResults(physx::PxBaseTask*)`).
                if two == b"ad"
                    && self.buf.get(self.pos + 2) == Some(&b'L')
                    && self.buf.get(self.pos + 3) == Some(&b'_')
                    && self.buf.get(self.pos + 4) == Some(&b'Z')
                {
                    self.pos += 2;
                    let (name, params, _is_nested, is_bare_sub, had_params) =
                        self.parse_address_literal()?;
                    // `c++filt` rejects `ad` + `L_Z` with a bare-substitution
                    // name that has parameters
                    // (`_ZN1A1fIXadL_ZS0_PiEEEvv` fails).
                    if is_bare_sub && !params.is_empty() {
                        return None;
                    }
                    let formatted = if params.is_empty() {
                        if had_params {
                            format!("&{name}()")
                        } else {
                            format!("&{name}")
                        }
                    } else {
                        format!("&{}({})", name, params.join(", "))
                    };
                    return Some((formatted, ExprKind::Other));
                }
                // Unary operators.
                let unary: Option<&str> = match two {
                    b"ps" => Some("+"),
                    b"ng" => Some("-"),
                    b"de" => Some("*"),
                    b"ad" => Some("&"),
                    b"nt" => Some("!"),
                    b"co" => Some("~"),
                    b"pp" => Some("++"),
                    b"mm" => Some("--"),
                    _ => None,
                };
                if let Some(op) = unary {
                    self.pos += 2;
                    let (operand, kind) = self.parse_expression()?;
                    return Some((
                        format!("{op}{}", paren_operand(operand, kind)),
                        ExprKind::Other,
                    ));
                }
                match two {
                    b"sz" => {
                        self.pos += 2;
                        let (e, kind) = self.parse_expression()?;
                        Some((
                            format!("sizeof {}", paren_operand(e, kind)),
                            ExprKind::Other,
                        ))
                    }
                    b"st" => {
                        self.pos += 2;
                        let t = self.parse_type()?;
                        Some((format!("sizeof ({t})"), ExprKind::Other))
                    }
                    b"at" => {
                        self.pos += 2;
                        let t = self.parse_type()?;
                        Some((format!("alignof {t}"), ExprKind::Other))
                    }
                    b"tw" => {
                        self.pos += 2;
                        let (e, kind) = self.parse_expression()?;
                        Some((format!("throw {}", paren_operand(e, kind)), ExprKind::Other))
                    }
                    b"tr" => {
                        self.pos += 2;
                        Some(("throw".to_string(), ExprKind::Other))
                    }
                    b"dl" => {
                        self.pos += 2;
                        let (e, kind) = self.parse_expression()?;
                        Some((
                            format!("delete {}", paren_operand(e, kind)),
                            ExprKind::Other,
                        ))
                    }
                    b"da" => {
                        self.pos += 2;
                        let (e, kind) = self.parse_expression()?;
                        Some((
                            format!("delete [] {}", paren_operand(e, kind)),
                            ExprKind::Other,
                        ))
                    }
                    b"sp" => {
                        self.pos += 2;
                        let (e, kind) = self.parse_expression()?;
                        Some((format!("{}...", paren_operand(e, kind)), ExprKind::Other))
                    }
                    b"sr" => {
                        self.pos += 2;
                        let mark = self.subs.len();
                        let t = self.parse_type()?;
                        // `c++filt` tolerates a stray `E` between a
                        // template-id type and the name (e.g.
                        // `sr20TStructOpsTypeTraitsIT_EE30With…`), but
                        // rejects it after any other type. When the stray
                        // `E` is present, the template-id's name and
                        // full-id are NOT added as substitutions — only the
                        // pushes from inside its arguments (e.g. a `T_`
                        // resolution) are kept — so roll those two back.
                        // Confirm it is a plain source-name template-id by
                        // the substitution pushes (name first, full-id
                        // last); otherwise leave the `E` so the parse
                        // fails, matching `c++filt`.
                        if self.peek() == Some(b'E') {
                            let after = self.buf.get(self.pos + 1).copied();
                            let can_start_name =
                                matches!(after, Some(b'0'..=b'9' | b'S' | b'C' | b'D' | b'U'))
                                    || after.map(|c| c.is_ascii_alphabetic()).unwrap_or(false);
                            if can_start_name {
                                if let Some(tname) = template_id_name(&t) {
                                    let full_ok =
                                        self.subs.last().map(|s| s.as_str()) == Some(t.as_str());
                                    let name_ok =
                                        self.subs.get(mark).map(|s| s.as_str()) == Some(tname);
                                    if full_ok && name_ok {
                                        self.subs.pop();
                                        self.subs.remove(mark);
                                        self.pos += 1;
                                    }
                                }
                            }
                        }
                        let n = self.parse_unqualified_name()?;
                        Some((format!("{t}::{n}"), ExprKind::Other))
                    }
                    b"cv" => {
                        self.pos += 2;
                        let t = self.parse_type()?;
                        let (e, kind) = self.parse_expression()?;
                        Some((format!("({t}){}", paren_operand(e, kind)), ExprKind::Other))
                    }
                    b"ix" => {
                        self.pos += 2;
                        let (a, ka) = self.parse_expression()?;
                        let (b, kb) = self.parse_expression()?;
                        Some((
                            format!("{}[{}]", paren_operand(a, ka), paren_operand(b, kb)),
                            ExprKind::Other,
                        ))
                    }
                    b"qu" => {
                        self.pos += 2;
                        let (c, kc) = self.parse_expression()?;
                        let (a, ka) = self.parse_expression()?;
                        let (b, kb) = self.parse_expression()?;
                        Some((
                            format!(
                                "{}?{} : {}",
                                paren_operand(c, kc),
                                paren_operand(a, ka),
                                paren_operand(b, kb)
                            ),
                            ExprKind::Ternary,
                        ))
                    }
                    b"dt" | b"pt" => {
                        // Member access: `a.b` / `a->b`, second operand is
                        // an unqualified name.
                        self.pos += 2;
                        let (a, ka) = self.parse_expression()?;
                        let n = self.parse_unqualified_name()?;
                        let sep = if two == b"dt" { "." } else { "->" };
                        Some((
                            format!("{}{}{}", paren_operand(a, ka), sep, n),
                            ExprKind::Other,
                        ))
                    }
                    b"pm" => {
                        self.pos += 2;
                        let (a, ka) = self.parse_expression()?;
                        let (b, kb) = self.parse_expression()?;
                        Some((
                            format!("{}->*{}", paren_operand(a, ka), paren_operand(b, kb)),
                            ExprKind::Other,
                        ))
                    }
                    b"cl" => {
                        self.pos += 2;
                        let (callee, kc) = self.parse_expression()?;
                        let mut args: Vec<String> = Vec::new();
                        while self.peek() != Some(b'E') {
                            let (arg, _) = self.parse_expression()?;
                            args.push(arg);
                            if args.len() > 64 {
                                return None;
                            }
                        }
                        self.pos += 1;
                        Some((
                            format!("{}({})", paren_operand(callee, kc), args.join(", ")),
                            ExprKind::Other,
                        ))
                    }
                    b"fp" => {
                        self.pos += 2;
                        if self.peek() == Some(b'_') {
                            self.pos += 1;
                        }
                        Some(("fp".to_string(), ExprKind::Other))
                    }
                    _ => {
                        let binop: Option<&str> = match two {
                            b"pl" => Some("+"),
                            b"mi" => Some("-"),
                            b"ml" => Some("*"),
                            b"dv" => Some("/"),
                            b"rm" => Some("%"),
                            b"an" => Some("&"),
                            b"or" => Some("|"),
                            b"eo" => Some("^"),
                            b"ls" => Some("<<"),
                            b"rs" => Some(">>"),
                            b"eq" => Some("=="),
                            b"ne" => Some("!="),
                            b"lt" => Some("<"),
                            b"gt" => Some(">"),
                            b"le" => Some("<="),
                            b"ge" => Some(">="),
                            b"aa" => Some("&&"),
                            b"oo" => Some("||"),
                            b"aS" => Some("="),
                            b"pL" => Some("+="),
                            b"mI" => Some("-="),
                            b"mL" => Some("*="),
                            b"dV" => Some("/="),
                            b"rM" => Some("%="),
                            b"aN" => Some("&="),
                            b"oR" => Some("|="),
                            b"eO" => Some("^="),
                            b"lS" => Some("<<="),
                            b"rS" => Some(">>="),
                            _ => None,
                        };
                        let op = binop?;
                        self.pos += 2;
                        let (a, ka) = self.parse_expression()?;
                        let (b, kb) = self.parse_expression()?;
                        Some((
                            format!("{}{}{}", paren_operand(a, ka), op, paren_operand(b, kb)),
                            ExprKind::Binary,
                        ))
                    }
                }
            }
        }
    }

    /// Unqualified name for `sr` / `Dt` operands: source name (optionally
    /// with template arguments), substitution, or operator.
    pub(super) fn parse_unqualified_name(&mut self) -> Option<String> {
        if self.peek() == Some(b'L')
            && self.buf.get(self.pos + 1).is_some_and(|c| c.is_ascii_digit())
        {
            self.pos += 1;
        }
        match self.peek()? {
            _ if self.peek()?.is_ascii_digit() => {
                let name = self.read_source_name()?;
                let tags = self.parse_abi_tags()?;
                if self.peek() == Some(b'I') {
                    let (targs, (_, _)) = self.parse_template_args()?;
                    // A template-id resets the last parsed name to its
                    // template name (`X<B>` -> `X`).
                    self.last_name = Some(name.clone());
                    return Some(format!("{name}{tags}{targs}"));
                }
                Some(format!("{name}{tags}"))
            }
            b'S' => {
                // A substitution is a complete unqualified name on its
                // own; a following source name is not a tail. The one
                // exception is the `St` prefix, which joins a following
                // name (`std::vector`).
                let (sub, kind) = self.parse_substitution()?;
                if kind == SubKind::StdPrefix {
                    if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                        let tail = self.read_source_name()?;
                        return Some(format!("{sub}::{tail}"));
                    }
                    if let Some(op) = self.try_parse_operator_or_cv() {
                        return Some(format!("{sub}::{op}"));
                    }
                }
                Some(sub)
            }
            _ => self.try_parse_operator_or_cv(),
        }
    }

    /// Unnamed type (`Ut[_|N_]`), printed `{unnamed type#<disc+1>}` (bare
    /// `_` -> `#1`, `N_` -> `#(N+2)`, like a lambda discriminator).
    pub(super) fn parse_unnamed_type(&mut self) -> Option<String> {
        if self.take()? != b'U' || self.take()? != b't' {
            return None;
        }
        let disc = if self.peek() == Some(b'_') {
            self.pos += 1;
            1usize
        } else {
            let n = self.read_uint()?;
            if self.take()? != b'_' {
                return None;
            }
            n.checked_add(2)?
        };
        // llvm-cxxfilt spelling: `'unnamed'` for the first, `'unnamed<N>'`
        // (N = disc-1) for later ones (disc is 1-based here).
        if disc == 1 {
            Some("'unnamed'".to_string())
        } else {
            Some(format!("'unnamed{}'", disc - 1))
        }
    }

    /// Lambda: `Ul <type>* E [<discriminator>]`, printed
    /// `'lambda[<n>](<types>)'` (a lone `void` prints as empty).
    pub(super) fn parse_lambda(&mut self) -> Option<String> {
        if self.take()? != b'U' || self.take()? != b'l' {
            return None;
        }
        let mut types: Vec<String> = Vec::new();
        loop {
            match self.peek()? {
                b'E' => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    types.push(self.parse_type()?);
                    if types.len() > 24 {
                        return None;
                    }
                }
            }
        }
        // Lambda discriminator (llvm-cxxfilt spelling): absent or bare
        // `_` prints no number (`'lambda'`); `N_` prints `N`
        // (`UliE1_` -> `'lambda1'`, `UlS1_E3_` -> `'lambda3'`). A bare
        // `_` followed by `<digits>_` is a malformed discriminator and
        // rejected; `_` followed by a source-name length (a following
        // nested-name component like `8__invoke`) is the bare form.
        let mut disc = 0usize;
        match self.peek() {
            Some(b'_') => {
                self.pos += 1;
                if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    let mut look = self.pos;
                    while self.buf.get(look).is_some_and(|c| c.is_ascii_digit()) {
                        look += 1;
                    }
                    if self.buf.get(look) == Some(&b'_') {
                        return None;
                    }
                }
            }
            Some(c) if c.is_ascii_digit() => {
                let n = self.read_uint()?;
                if self.take()? != b'_' {
                    return None;
                }
                disc = n + 1;
            }
            _ => {}
        }
        let inner = if types.len() == 1 && types[0] == "void" {
            String::new()
        } else {
            types.join(", ")
        };
        let num = if disc == 0 {
            String::new()
        } else {
            (disc - 1).to_string()
        };
        Some(format!("'lambda{}'({})", num, inner))
    }

    pub(super) fn parse_substitution(&mut self) -> Option<(String, SubKind)> {
        if self.take()? != b'S' {
            return None;
        }
        let (s, kind) = match self.peek()? {
            b't' => {
                self.pos += 1;
                ("std".to_string(), SubKind::StdPrefix)
            }
            b'a' => {
                self.pos += 1;
                ("std::allocator".to_string(), SubKind::StdName)
            }
            b'b' => {
                self.pos += 1;
                ("std::basic_string".to_string(), SubKind::StdName)
            }
            // llvm-cxxfilt prints the abbreviated forms for these
            // substitutions (libiberty expands them fully).
            b's' => {
                self.pos += 1;
                ("std::string".to_string(), SubKind::StdComplete)
            }
            b'i' => {
                self.pos += 1;
                ("std::istream".to_string(), SubKind::StdComplete)
            }
            b'o' => {
                self.pos += 1;
                ("std::ostream".to_string(), SubKind::StdComplete)
            }
            b'd' => {
                self.pos += 1;
                ("std::iostream".to_string(), SubKind::StdComplete)
            }
            b'_' => {
                self.pos += 1;
                (self.subs.first().cloned()?, SubKind::Numbered)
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
                (self.subs.get(sub_idx).cloned()?, SubKind::Numbered)
            }
        };
        if s.len() > MAX_OUTPUT_BYTES {
            return None;
        }
        Some((s, kind))
    }
}
