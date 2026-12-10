use super::*;

impl<'a, 'b> Parser<'a, 'b> {
    /// Parse a name. `name_ctx` is true when the name is a function name
    /// (encoding, local-name encoding); template-ids parsed here push their
    /// argument lists onto the template-parameter scope. In type context
    /// (`name_ctx == false`) they do not.
    pub(super) fn parse_name(&mut self, name_ctx: bool) -> Option<NameInfo> {
        // Local-name marker (`_ZL5cause`, `_ZN9libunwindL24...`): dropped.
        if self.peek() == Some(b'L')
            && self.buf.get(self.pos + 1).is_some_and(|c| c.is_ascii_digit())
        {
            self.pos += 1;
        }
        match self.peek()? {
            b'N' => self.parse_nested_name(name_ctx),
            b'S' => {
                let (prefix, kind) = self.parse_substitution()?;
                if kind == SubKind::StdPrefix {
                    // `St` is a prefix: a following source name or operator
                    // joins it (`St6vector` -> `std::vector`, `Stpl` ->
                    // `std::operator+`). A numbered / standard substitution
                    // is NOT followed by a tail or an operator: `c++filt`
                    // parses `S0_1C` as two separate types and rejects bare
                    // `S_1g` / `S_pl` as names, so the next token belongs
                    // to the caller.
                    if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                        let tail = self.read_source_name()?;
                        let tags = self.parse_abi_tags()?;
                        let full = format!("{prefix}::{tail}{tags}");
                        if self.peek() == Some(b'I') {
                            // Template-id: the compound template name is a
                            // candidate (`St6vectorIiE` -> `S_` is
                            // `std::vector`, per `c++filt`).
                            self.push_sub(full.clone());
                            let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                            // A template-id resets the last parsed name to
                            // its template name (`X<B>` -> `X`).
                            self.last_name = Some(tail);
                            if name_ctx {
                                self.tpl_stack.push((arg_vals, pack_range));
                            }
                            return Some(NameInfo {
                                text: format!("{full}{targs}"),
                                fn_is_template: true,
                                ..NameInfo::plain(String::new())
                            });
                        }
                        return Some(NameInfo {
                            text: full,
                            ..NameInfo::plain(String::new())
                        });
                    }
                    if let Some(op) = self.try_parse_operator_or_cv() {
                        let tags = self.parse_abi_tags()?;
                        let full = format!("{prefix}::{op}{tags}");
                        if self.peek() == Some(b'I') {
                            // Template-id: `std::operator<< <int>`. The
                            // compound template name is a candidate, like
                            // `St6vector` (`_ZStlsIc...E` is in libUE4.so).
                            self.push_sub(full.clone());
                            let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                            if name_ctx {
                                self.tpl_stack.push((arg_vals, pack_range));
                            }
                            return Some(NameInfo {
                                text: join_template_args(&full, &targs),
                                fn_is_template: true,
                                ..NameInfo::plain(String::new())
                            });
                        }
                        return Some(NameInfo {
                            text: full,
                            ..NameInfo::plain(String::new())
                        });
                    }
                    return Some(NameInfo {
                        text: prefix,
                        is_bare_sub: true,
                        ..NameInfo::plain(String::new())
                    });
                }
                if self.peek() == Some(b'I') {
                    // Template-id whose template name is a substitution
                    // (`S_I...E`, e.g. `S_IiE` -> `A<int>`). The template
                    // name is already a substitution, so it is NOT pushed
                    // again (`_Z1f1AS_IiES0_` -> `S0_` is `A<int>`).
                    let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                    if name_ctx {
                        self.tpl_stack.push((arg_vals, pack_range));
                    }
                    Some(NameInfo {
                        text: format!("{prefix}{targs}"),
                        fn_is_template: true,
                        ..NameInfo::plain(String::new())
                    })
                } else {
                    Some(NameInfo {
                        text: prefix,
                        is_bare_sub: true,
                        ..NameInfo::plain(String::new())
                    })
                }
            }
            b'Z' => {
                self.pos += 1;
                let enc = self.parse_name(true)?;
                let enc_text = if self.peek() == Some(b'E') {
                    enc.text.clone()
                } else {
                    let (ret, params, _) =
                        self.parse_bare_function_type(enc.fn_is_template, enc.fn_is_template)?;
                    let params_s = if params.len() == 1 && params[0] == "void" {
                        String::new()
                    } else {
                        params.join(", ")
                    };
                    match ret {
                        Some(r) => format!("{r} {}({params_s})", enc.text),
                        None => format!("{}({params_s})", enc.text),
                    }
                };
                // CV/ref qualifiers on the enclosing function print after
                // the parameter list (`GetTypeHash() const::UniquePointer`).
                let enc_text = append_name_quals(
                    enc_text,
                    enc.is_const,
                    enc.is_volatile,
                    enc.is_restrict,
                    enc.ref_qual,
                );
                if self.take()? != b'E' {
                    return None;
                }
                let entity = self.parse_name(false)?;
                // A trailing discriminator is printed only on lambdas (the
                // lambda itself consumes it); for other entities it is ignored.
                if !entity.text.starts_with("'lambda") && self.peek() == Some(b'_') {
                    self.pos += 1;
                    let _ = self.read_uint();
                }
                // The entity's CV/ref qualifiers are NOT appended here: the
                // entity's parameters are parsed by the caller (the
                // enclosing encoding), after this name, so the qualifiers
                // must print after those parameters. Propagate them in the
                // returned info instead (`...::operator()(int) const`).
                Some(NameInfo {
                    text: format!("{enc_text}::{}", entity.text),
                    is_const: entity.is_const,
                    is_volatile: entity.is_volatile,
                    is_restrict: entity.is_restrict,
                    ref_qual: entity.ref_qual,
                    ..NameInfo::plain(String::new())
                })
            }
            b'U' => {
                if self.buf.get(self.pos + 1) == Some(&b'l') {
                    let lam = self.parse_lambda()?;
                    Some(NameInfo {
                        text: lam,
                        ..NameInfo::plain(String::new())
                    })
                } else if self.buf.get(self.pos + 1) == Some(&b't') {
                    let ut = self.parse_unnamed_type()?;
                    Some(NameInfo {
                        text: ut,
                        ..NameInfo::plain(String::new())
                    })
                } else {
                    None
                }
            }
            _ if self.peek()?.is_ascii_digit() => {
                let name = self.read_source_name()?;
                let tags = self.parse_abi_tags()?;
                if self.peek() == Some(b'I') {
                    // Template-id: the template name is a candidate.
                    self.push_sub(name.clone());
                    let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                    // A template-id resets the last parsed name to its
                    // template name (`X<B>` -> `X`).
                    self.last_name = Some(name.clone());
                    if name_ctx {
                        self.tpl_stack.push((arg_vals, pack_range));
                    }
                    return Some(NameInfo {
                        text: format!("{name}{tags}{targs}"),
                        fn_is_template: true,
                        ..NameInfo::plain(String::new())
                    });
                }
                let name = format!("{name}{tags}");
                Some(NameInfo {
                    text: name,
                    ..NameInfo::plain(String::new())
                })
            }
            _ => {
                let mut op = self.try_parse_operator_or_cv()?;
                let tags = self.parse_abi_tags()?;
                op = format!("{op}{tags}");
                if self.peek() == Some(b'I') {
                    // Template-id: the operator name is a candidate, like
                    // a source-name template name (`_ZeqI1AS0_1CEbT_` ->
                    // `S_` is `operator==`).
                    self.push_sub(op.clone());
                    let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                    if name_ctx {
                        self.tpl_stack.push((arg_vals, pack_range));
                    }
                    op = join_template_args(&op, &targs);
                    return Some(NameInfo {
                        text: op,
                        fn_is_template: true,
                        ..NameInfo::plain(String::new())
                    });
                }
                Some(NameInfo {
                    text: op,
                    ..NameInfo::plain(String::new())
                })
            }
        }
    }

    /// `cv<type>` (conversion operator) or a two-letter operator code.
    pub(super) fn try_parse_operator_or_cv(&mut self) -> Option<String> {
        if self.buf.get(self.pos) == Some(&b'c') && self.buf.get(self.pos + 1) == Some(&b'v') {
            self.pos += 2;
            let ty = self.parse_type()?;
            return Some(format!("operator {ty}"));
        }
        self.try_parse_operator()
    }

    pub(super) fn try_parse_operator(&mut self) -> Option<String> {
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
            b"lS" => "operator<<=",
            b"rS" => "operator>>=",
            b"rM" => "operator%=",
            b"aN" => "operator&=",
            b"oR" => "operator|=",
            b"eO" => "operator^=",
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

    pub(super) fn parse_nested_name(&mut self, name_ctx: bool) -> Option<NameInfo> {
        // Inherit the enclosing last-parsed name as the initial base
        // (a leading ctor/dtor component uses it, e.g. `_Z1f1AND1Ev`),
        // then let this nested name's own components take over.
        let saved_base = self.base_name.take();
        self.base_name = self.last_name.clone();
        let result = self.parse_nested_name_inner(name_ctx);
        self.base_name = saved_base;
        result
    }

    fn parse_nested_name_inner(&mut self, name_ctx: bool) -> Option<NameInfo> {
        if self.take()? != b'N' {
            return None;
        }
        let mut info = NameInfo::plain(String::new());
        while let Some(b) = self.peek() {
            match b {
                b'K' => {
                    info.is_const = true;
                    self.pos += 1;
                }
                b'V' => {
                    info.is_volatile = true;
                    self.pos += 1;
                }
                b'r' => {
                    info.is_restrict = true;
                    self.pos += 1;
                }
                b'R' => {
                    info.ref_qual = Some("&");
                    self.pos += 1;
                }
                b'O' => {
                    info.ref_qual = Some("&&");
                    self.pos += 1;
                }
                _ => break,
            }
        }

        let mut parts: Vec<String> = Vec::new();
        let mut closed = false;
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                closed = true;
                break;
            }
            if b == b'L'
                && self.buf.get(self.pos + 1).is_some_and(|c| c.is_ascii_digit())
            {
                self.pos += 1;
                continue;
            }
            // Parse one component. `is_sub` marks components that are
            // themselves substitutions (never re-added as a prefix).
            let (piece, is_sub, has_targs, base_update) = match b {
                b'C' => {
                    self.pos += 1;
                    match self.take()? {
                        b'1' | b'2' | b'3' | b'4' | b'5' => {}
                        _ => return None,
                    }
                    let tags = self.parse_abi_tags()?;
                    // Constructor name comes from this nested name's base
                    // (the previous component), not from names parsed in
                    // earlier sibling template arguments.
                    let name = self
                        .base_name
                        .clone()
                        .or_else(|| parts.last().map(|p| last_name_component(p).to_string()))?;
                    let tagged = format!("{name}{tags}");
                    let base_upd = Some(name.clone());
                    // A templated constructor takes template arguments
                    // (`TAttribute<...>::TAttribute<...>(...)`). It reports
                    // `has_targs=false`: a constructor has no return type,
                    // so `fn_is_template` (which makes the caller parse one)
                    // must stay clear.
                    if self.peek() == Some(b'I') {
                        let mut acc = parts.clone();
                        acc.push(tagged.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        self.last_name = Some(name.clone());
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (format!("{tagged}{targs}"), false, false, base_upd)
                    } else {
                        (tagged, false, false, base_upd)
                    }
                }
                b'D' => {
                    self.pos += 1;
                    match self.take()? {
                        b'0' | b'1' | b'2' | b'4' | b'5' => {}
                        _ => return None,
                    }
                    let tags = self.parse_abi_tags()?;
                    let base = self
                        .base_name
                        .clone()
                        .or_else(|| parts.last().map(|p| last_name_component(p).to_string()))?;
                    (format!("~{base}{tags}"), false, false, Some(base))
                }
                b'S' => {
                    let (sub, _) = self.parse_substitution()?;
                    if self.peek() == Some(b'I') {
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        // A template-id built on a substitution is a new
                        // string and IS a proper-prefix candidate
                        // (`_ZN7SButton...NS3_I6FReplyJEE...` -> `S9_` is
                        // `TBaseDelegate<FReply>`); only a bare substitution
                        // component is never re-added.
                        (
                            format!("{sub}{targs}"),
                            false,
                            true,
                            Some(last_name_component(&sub).to_string()),
                        )
                    } else {
                        let upd = Some(last_name_component(&sub).to_string());
                        (sub, true, false, upd)
                    }
                }
                b'T' => {
                    // Template-id whose template name is a template
                    // parameter (`T_<args>`). A bare `T_` is already pushed
                    // by `parse_template_param`, so it is never re-added.
                    let resolved = self.parse_template_param(true)?;
                    if self.peek() == Some(b'I') {
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        self.last_name = Some(last_name_component(&resolved).to_string());
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (
                            join_template_args(&resolved, &targs),
                            false,
                            true,
                            Some(last_name_component(&resolved).to_string()),
                        )
                    } else {
                        let upd = Some(last_name_component(&resolved).to_string());
                        (resolved, true, false, upd)
                    }
                }
                b'U' => {
                    if self.buf.get(self.pos + 1) == Some(&b'l') {
                        (self.parse_lambda()?, false, false, None)
                    } else if self.buf.get(self.pos + 1) == Some(&b't') {
                        // The unnamed type's substitution candidate is the
                        // qualified prefix including it (`S2_` refers to
                        // `Outer::'unnamed'` in llvm-cxxfilt output).
                        let ut = self.parse_unnamed_type()?;
                        let mut acc = parts.clone();
                        acc.push(ut.clone());
                        self.push_sub(acc.join("::"));
                        // Ctor/dtor of an unnamed type print with an empty
                        // base name (`'unnamed'::(params)`, `'unnamed'::~()`).
                        (ut, true, false, Some(String::new()))
                    } else {
                        return None;
                    }
                }
                _ if b.is_ascii_digit() => {
                    let name = self.read_source_name()?;
                    let tags = self.parse_abi_tags()?;
                    let name_tagged = format!("{name}{tags}");
                    // The template name is a candidate: push the prefix
                    // accumulated so far (without arguments) when this is not
                    // the last component; a following `I` guarantees that.
                    if self.peek() == Some(b'I') {
                        let mut acc = parts.clone();
                        acc.push(name_tagged.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        // A template-id resets the last parsed name to its
                        // template name (`X<B>` -> `X`).
                        self.last_name = Some(name.clone());
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (
                            format!("{name_tagged}{targs}"),
                            false,
                            true,
                            Some(name.clone()),
                        )
                    } else {
                        (name_tagged, false, false, Some(name.clone()))
                    }
                }
                _ => {
                    let op = self.try_parse_operator_or_cv()?;
                    let tags = self.parse_abi_tags()?;
                    let op_tagged = format!("{op}{tags}");
                    if self.peek() == Some(b'I') {
                        // Template-id: the qualified operator name is a
                        // candidate, like a source-name template name.
                        let mut acc = parts.clone();
                        acc.push(op_tagged.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (join_template_args(&op_tagged, &targs), false, true, None)
                    } else {
                        (op_tagged, false, false, None)
                    }
                }
            };
            if let Some(b) = base_update {
                self.base_name = Some(b);
            }
            parts.push(piece);
            // Proper prefixes are candidates; the last component is not.
            // A substitution component is never re-added.
            if self.peek() != Some(b'E') && !is_sub {
                let joined = parts.join("::");
                if joined.len() > MAX_OUTPUT_BYTES || parts.len() > 24 {
                    return None;
                }
                self.push_sub(joined);
            }
            if has_targs && self.peek() == Some(b'E') {
                info.fn_is_template = true;
            }
        }
        if !closed || parts.is_empty() {
            return None;
        }
        info.text = parts.join("::");
        Some(info)
    }

    /// Parse `<template-args>`; returns the formatted `<...>` string and the
    /// individual argument strings (for template-parameter resolution).
    /// While the arguments are being parsed, no newly completed template-id
    /// changes the resolution scope (the barrier is enforced by truncating
    /// the scope stack back to its entry length on exit).
    pub(super) fn parse_template_args(&mut self) -> Option<(String, TplArgs)> {
        if self.take()? != b'I' || self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let base_scope = self.tpl_stack.len();
        let mut args: Vec<String> = Vec::new();
        let mut total_len = 2usize;
        let mut closed = false;
        // Whether the last argument came from a `J` pack, and how many
        // arguments that pack contributed (an empty trailing pack suppresses
        // the `> >` space: `A<B<int>, J()>` prints `A<B<int>>`).
        let mut last_was_pack = false;
        let mut last_pack_count = 0usize;
        // Range in the flattened argument list covered by the first `J`
        // pack's elements (`Dp` pack expansion resolves against it).
        let mut pack_range: Option<(usize, usize)> = None;
        self.args_frames.push(Vec::new());
        while let Some(b) = self.peek() {
            if b == b'E' {
                self.pos += 1;
                closed = true;
                break;
            }
            let is_pack = b == b'J';
            let pack_begin = args.len();
            let mut new_args = self.parse_one_template_arg()?;
            if is_pack && pack_range.is_none() {
                pack_range = Some((pack_begin, pack_begin + new_args.len()));
            }
            last_was_pack = is_pack;
            last_pack_count = new_args.len();
            for a in new_args.drain(..) {
                total_len = total_len.saturating_add(a.len() + 2);
                args.push(a);
            }
            if let Some(frame) = self.args_frames.last_mut() {
                *frame = args.clone();
            }
            if total_len > MAX_OUTPUT_BYTES || args.len() > 128 {
                self.depth -= 1;
                return None;
            }
        }
        self.args_frames.pop();
        self.tpl_stack.truncate(base_scope);
        self.depth -= 1;
        if !closed {
            return None;
        }
        // libiberty prints a space before the closing `>` when the last
        // argument ends with `>` (`TArray<TSharedPtr<X> >`, never `>>`),
        // except when the last argument is an empty `J` pack.
        let joined = args.join(", ");
        let targs = if joined.ends_with('>') && !(last_was_pack && last_pack_count == 0) {
            format!("<{joined} >")
        } else {
            format!("<{joined}>")
        };
        Some((targs, (args, pack_range)))
    }

    /// Parse one template argument; a `J` pack expands to several strings.
    pub(super) fn parse_one_template_arg(&mut self) -> Option<Vec<String>> {
        match self.peek()? {
            // SFINAE marker (`Tn<enable_if<...>::type>`): contributes no
            // template argument in llvm-cxxfilt output.
            b'T'
                if self.buf.get(self.pos + 1) == Some(&b'n')
                    && self.buf.get(self.pos + 2) != Some(&b'_') =>
            {
                self.pos += 2;
                self.parse_type()?;
                Some(Vec::new())
            }
            b'L' => Some(vec![self.parse_literal()?]),
            b'X' => {
                self.pos += 1;
                let (expr, _) = self.parse_expression()?;
                if self.take()? != b'E' {
                    return None;
                }
                Some(vec![expr])
            }
            b'J' => {
                self.pos += 1;
                let mut out: Vec<String> = Vec::new();
                while let Some(b) = self.peek() {
                    if b == b'E' {
                        self.pos += 1;
                        return Some(out);
                    }
                    let mut inner = self.parse_one_template_arg()?;
                    out.append(&mut inner);
                    if out.len() > 128 {
                        return None;
                    }
                }
                None
            }
            // A template argument may be a pack expansion (`Dp...`).
            _ => self.parse_type_multi(),
        }
    }

    /// Parse a template parameter reference (`T_`, `T0_`) and resolve it
    /// against the innermost enclosing template's argument list. The
    /// resolved type is itself a substitution candidate.
    /// Resolve a template parameter. A parameter used as a *type* is a
    /// substitution candidate and is pushed; one resolved inside an
    /// *expression* (`XT_`) is not (`c++filt` pushes the former only:
    /// `_ZN1N1fI1A1BLi3EEE1CIT0_XT1_EES4_i` gives `S4_` = `B` and
    /// `S5_` = `C<B, 3>`, i.e. the `XT1_` resolution added no entry).
    pub(super) fn parse_template_param(&mut self, push: bool) -> Option<String> {
        if self.take()? != b'T' {
            return None;
        }
        let idx = if self.peek() == Some(b'_') {
            self.pos += 1;
            0usize
        } else {
            // `T0_` is the *second* template parameter, `T1_` the third, …
            let n = self.read_uint()?;
            if self.take()? != b'_' {
                return None;
            }
            n.checked_add(1)?
        };
        let resolved = match self.tpl_stack.last().and_then(|s| s.0.get(idx)).cloned() {
            Some(r) => r,
            None => self
                .args_frames
                .iter()
                .rev()
                .find_map(|frame| frame.get(idx).cloned())?,
        };
        if push {
            self.push_sub(resolved.clone());
        }
        Some(resolved)
    }

    /// Parse an address literal (`L_Z <encoding> E`); returns the function
    /// name, its bare-function-type parameters (return type dropped),
    /// whether the name was a nested name (`N...E`), and whether it was a
    /// bare substitution.
    pub(super) fn parse_address_literal(
        &mut self,
    ) -> Option<(String, Vec<String>, bool, bool, bool)> {
        if self.take()? != b'L' {
            return None;
        }
        if self.take()? != b'_' || self.take()? != b'Z' {
            return None;
        }
        let saved_scope = self.tpl_stack.len();
        let is_nested = self.peek() == Some(b'N');
        let name = self.parse_name(true)?;
        let before_bare = self.pos;
        let (_, params, _) =
            self.parse_bare_function_type(name.fn_is_template, name.fn_is_template)?;
        let had_params = self.pos > before_bare;
        self.tpl_stack.truncate(saved_scope);
        if self.take()? != b'E' {
            return None;
        }
        Some((name.text, params, is_nested, name.is_bare_sub, had_params))
    }

    /// Parse a literal template argument / literal expression (`L...E`),
    /// including address literals (`L_Z...E` → `name(params)` when used as a
    /// template argument; in expressions only the name is used, see
    /// `parse_expression`).
    pub(super) fn parse_literal(&mut self) -> Option<String> {
        if self.peek() == Some(b'L')
            && self.buf.get(self.pos + 1) == Some(&b'_')
            && self.buf.get(self.pos + 2) == Some(&b'Z')
        {
            // llvm-cxxfilt accepts a bare `L_Z` with a nested name as a
            // template argument and prints the name only (parameters
            // dropped); a plain name keeps them (`_Z1fIL_Z1gPiEEvv` ->
            // `g(int*)`, DelegateTask-style `...::instance` bare).
            let (name, params, is_nested, _, _) = self.parse_address_literal()?;
            if is_nested {
                return Some(name);
            }
            return Some(format!("{}({})", name, params.join(", ")));
        }
        if self.take()? != b'L' {
            return None;
        }
        // Decide the literal kind from the type's leading bytes.
        #[derive(PartialEq)]
        enum LitKind {
            Int,
            UInt,
            Long,
            ULong,
            LLong,
            ULLong,
            Bool,
            Float,
            Double,
            Cast,
        }
        let kind = match self.peek()? {
            b'i' => LitKind::Int,
            b'j' => LitKind::UInt,
            b'l' => LitKind::Long,
            b'm' => LitKind::ULong,
            b'x' => LitKind::LLong,
            b'y' => LitKind::ULLong,
            b'b' => LitKind::Bool,
            b'f' => LitKind::Float,
            b'd' => LitKind::Double,
            _ => LitKind::Cast,
        };
        let ty = self.parse_type()?;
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
        if self.pos == start {
            return None;
        }
        let val_s = std::str::from_utf8(&self.buf[start..self.pos]).ok()?;
        if self.take()? != b'E' {
            return None;
        }
        let out = match kind {
            LitKind::Int => format!("{neg}{val_s}"),
            LitKind::UInt => format!("{neg}{val_s}u"),
            LitKind::Long => format!("{neg}{val_s}l"),
            LitKind::ULong => format!("{neg}{val_s}ul"),
            LitKind::LLong => format!("{neg}{val_s}ll"),
            LitKind::ULLong => format!("{neg}{val_s}ull"),
            LitKind::Bool => {
                if !neg.is_empty() {
                    format!("(bool){neg}{val_s}")
                } else if val_s == "0" {
                    "false".to_string()
                } else if val_s == "1" {
                    "true".to_string()
                } else {
                    format!("(bool){val_s}")
                }
            }
            LitKind::Float => format!("(float)[{neg}{val_s}]"),
            LitKind::Double => format!("(double)[{neg}{val_s}]"),
            LitKind::Cast => format!("({ty}){neg}{val_s}"),
        };
        Some(out)
    }
}
