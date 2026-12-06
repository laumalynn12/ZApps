//! Built-in Itanium C++ ABI symbol demangler with recursion, substitution, and size bounds.
//!
//! Substitution rules follow libiberty (`cp-demangle.c`, `d_add_substitution`)
//! as verified against `c++filt` on libUE4.so's `.dynsym`:
//! * A nested name contributes each *proper prefix* (all components except the
//!   last) as a substitution candidate, in order.
//! * A template-id contributes its template *name* (without arguments) and,
//!   when used as a type, the full template-id.
//! * Pointer/reference/const/volatile-qualified types, function types, array
//!   types and `decltype` types are substitution candidates.
//! * The full function name is NEVER a candidate, and neither is a whole
//!   template-id used as a function name.
//! * A component that is itself a substitution (`S_`, `St`, `Sa`, …) is NOT
//!   re-added (it is already in the table); every other candidate IS added
//!   again even if an identical string is already present (no dedup —
//!   `c++filt` re-adds duplicate prefixes, e.g. `_Z1fN1N1AEN1N1BES2_`).
//! * Builtin types, `Dn` (`decltype(nullptr)`) and bare substitutions used as
//!   a type are NOT candidates.

const MAX_OUTPUT_BYTES: usize = 4096;
const MAX_SUBS: usize = 256;
const MAX_DEPTH: u8 = 32;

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
        tpl_stack: Vec::new(),
        last_name: None,
    };
    let Some(demangled) = parser.parse_encoding() else {
        return name.to_string();
    };
    // Reject partial/malformed parses unless trailing bytes are compiler
    // clone tags (e.g. .part.0 / @plt). The tag is preserved the way
    // `c++filt` prints it: `@...` verbatim (`f()@plt`), `.part.0` /
    // `.cold` as ` [clone .part.0]`.
    let demangled = if parser.pos < parser.buf.len() {
        let rest = parser.buf[parser.pos];
        if rest != b'.' && rest != b'@' {
            return name.to_string();
        }
        let suffix = &name[parser.pos..];
        if rest == b'@' {
            format!("{demangled}{suffix}")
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

/// Result of parsing a (possibly nested) name.
struct NameInfo {
    text: String,
    is_const: bool,
    is_volatile: bool,
    is_restrict: bool,
    /// `&` or `&&` ref-qualifier on a member function.
    ref_qual: Option<&'static str>,
    /// True when the *last* component of the name is a template-id, i.e. the
    /// name denotes a function template (whose bare function type starts with
    /// the return type). A template-id in a mere prefix does NOT set this.
    fn_is_template: bool,
    /// True when the whole name is exactly one substitution (`S_`, `St`, …).
    /// Such a name used as a type is not re-added to the substitution table.
    is_bare_sub: bool,
}

impl NameInfo {
    fn plain(text: String) -> Self {
        NameInfo {
            text,
            is_const: false,
            is_volatile: false,
            is_restrict: false,
            ref_qual: None,
            fn_is_template: false,
            is_bare_sub: false,
        }
    }
}

/// How an expression prints when used as an operand of another operator.
/// libiberty parenthesises literal and binary/ternary operands
/// (`(1)+(2)`, `!(1)`, `sizeof (1)`) but not names, calls or casts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExprKind {
    /// Numeric / enum literal: parenthesised as an operand.
    Literal,
    /// Binary operator expression: parenthesised as an operand.
    Binary,
    /// Ternary `?:` expression: parenthesised as an operand.
    Ternary,
    /// Anything else (names, substitutions, template params, unary ops,
    /// address literals, casts, scope expressions, …): no parens.
    Other,
}

impl ExprKind {
    fn needs_parens(self) -> bool {
        matches!(
            self,
            ExprKind::Literal | ExprKind::Binary | ExprKind::Ternary
        )
    }
}

/// Which wrapper to apply to a type string.
#[derive(Clone, Copy)]
enum WrapKind {
    Ptr,
    LRef,
    RRef,
    Const,
}

/// A template-id's argument list and the range its first `J` pack
/// covers in the flattened list (for `Dp` pack expansion).
type TplArgs = (Vec<String>, Option<(usize, usize)>);

struct Parser<'a, 'b> {
    buf: &'a [u8],
    pos: usize,
    subs: &'b mut Vec<String>,
    depth: u8,
    /// Stack of template argument lists (demangled strings) for resolving
    /// template parameters (`T_`, `T0_`). Only the innermost enclosing
    /// template's list is consulted. Argument lists are pushed when a
    /// template-id is parsed in *name* context (function names); template-ids
    /// parsed as types do not change the scope, and while a template-id's own
    /// arguments are being parsed the new list is not yet in scope.
    tpl_stack: Vec<TplArgs>,
    /// The most recently parsed source/template name (`di->last_name` in
    /// libiberty). A `D`/`C` (destructor/constructor) component of a nested
    /// name takes its name from this, NOT from the prefix's last component:
    /// after `A::B` and then `C`, `NS0_D1Ev` prints `A::B::~C`. Source names
    /// and template-ids (reset to the template name after the arguments)
    /// update it; operators and substitutions do not.
    last_name: Option<String>,
}

/// What kind of substitution was parsed. Only `St` is a *prefix* (a
/// following source name / operator joins it); the others are complete.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SubKind {
    /// `S_`, `S0_`, … — a numbered substitution, already in the table.
    Numbered,
    /// `St` — the `std::` prefix.
    StdPrefix,
    /// `Sb`, `Sa` — a standard-substitution template name.
    StdName,
    /// `Ss`, `Si`, `So`, `Sd` — a complete standard-substitution type.
    StdComplete,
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

    /// Append a substitution candidate. No dedup: libiberty re-adds identical
    /// strings (verified against `c++filt`).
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
        let s = std::str::from_utf8(&self.buf[self.pos..end])
            .ok()?
            .to_string();
        self.pos = end;
        // A source name is the most recently parsed name (libiberty's
        // `di->last_name`); destructors/constructors after it take this name.
        self.last_name = Some(s.clone());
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
    fn parse_bare_function_type(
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
                    // A type may be a pack expansion (`Dp ...`) producing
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

    /// Parse a name. `name_ctx` is true when the name is a function name
    /// (encoding, local-name encoding); template-ids parsed here push their
    /// argument lists onto the template-parameter scope. In type context
    /// (`name_ctx == false`) they do not.
    fn parse_name(&mut self, name_ctx: bool) -> Option<NameInfo> {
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
                        let full = format!("{prefix}::{tail}");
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
                        let full = format!("{prefix}::{op}");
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
                    let (_, params, _) =
                        self.parse_bare_function_type(enc.fn_is_template, enc.fn_is_template)?;
                    format!("{}({})", enc.text, params.join(", "))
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
                if !entity.text.starts_with("{lambda(") && self.peek() == Some(b'_') {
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
                        text: format!("{name}{targs}"),
                        fn_is_template: true,
                        ..NameInfo::plain(String::new())
                    });
                }
                Some(NameInfo {
                    text: name,
                    ..NameInfo::plain(String::new())
                })
            }
            _ => {
                let mut op = self.try_parse_operator_or_cv()?;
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
    fn try_parse_operator_or_cv(&mut self) -> Option<String> {
        if self.buf.get(self.pos) == Some(&b'c') && self.buf.get(self.pos + 1) == Some(&b'v') {
            self.pos += 2;
            let ty = self.parse_type()?;
            return Some(format!("operator {ty}"));
        }
        self.try_parse_operator()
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

    fn parse_nested_name(&mut self, name_ctx: bool) -> Option<NameInfo> {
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
            // Parse one component. `is_sub` marks components that are
            // themselves substitutions (never re-added as a prefix).
            let (piece, is_sub, has_targs) = match b {
                b'C' => {
                    self.pos += 1;
                    match self.take()? {
                        b'1' | b'2' | b'3' | b'4' | b'5' => {}
                        _ => return None,
                    }
                    // A constructor takes its name from the most recently
                    // parsed name, not the prefix's last component
                    // (`_Z1fN1A1BE1CNS0_C1Ev` -> `A::B::C`). With no name
                    // parsed yet it falls back to the prefix's last
                    // component (`_ZNSsC1ERKSs` -> `basic_string`).
                    let name = self
                        .last_name
                        .clone()
                        .or_else(|| parts.last().map(|p| last_name_component(p).to_string()))?;
                    // A templated constructor takes template arguments
                    // (`TAttribute<...>::TAttribute<...>(...)`). It reports
                    // `has_targs=false`: a constructor has no return type,
                    // so `fn_is_template` (which makes the caller parse one)
                    // must stay clear.
                    if self.peek() == Some(b'I') {
                        let mut acc = parts.clone();
                        acc.push(name.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        self.last_name = Some(name.clone());
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (format!("{name}{targs}"), false, false)
                    } else {
                        (name, false, false)
                    }
                }
                b'D' => {
                    self.pos += 1;
                    match self.take()? {
                        b'0' | b'1' | b'2' | b'4' | b'5' => {}
                        _ => return None,
                    }
                    // A destructor takes its name from the most recently
                    // parsed name (`_Z1fN1A1BE1CNS0_D1Ev` -> `A::B::~C`).
                    // With no name parsed yet it falls back to the prefix's
                    // last component. With neither the demangle fails
                    // (`_ZND1Ev` is rejected by `c++filt`).
                    let name = self
                        .last_name
                        .clone()
                        .or_else(|| parts.last().map(|p| last_name_component(p).to_string()))
                        .map(|n| format!("~{n}"))?;
                    (name, false, false)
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
                        (format!("{sub}{targs}"), false, true)
                    } else {
                        (sub, true, false)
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
                        (join_template_args(&resolved, &targs), false, true)
                    } else {
                        (resolved, true, false)
                    }
                }
                b'U' => {
                    if self.buf.get(self.pos + 1) == Some(&b'l') {
                        (self.parse_lambda()?, false, false)
                    } else if self.buf.get(self.pos + 1) == Some(&b't') {
                        // An unnamed type pushes its bare form as a
                        // substitution (`S2_` is `{unnamed type#1}`, not the
                        // qualified prefix); it is never re-added.
                        let ut = self.parse_unnamed_type()?;
                        self.push_sub(ut.clone());
                        (ut, true, false)
                    } else {
                        return None;
                    }
                }
                _ if b.is_ascii_digit() => {
                    let name = self.read_source_name()?;
                    // The template name is a candidate: push the prefix
                    // accumulated so far (without arguments) when this is not
                    // the last component; a following `I` guarantees that.
                    if self.peek() == Some(b'I') {
                        let mut acc = parts.clone();
                        acc.push(name.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        // A template-id resets the last parsed name to its
                        // template name (`X<B>` -> `X`).
                        self.last_name = Some(name.clone());
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (format!("{name}{targs}"), false, true)
                    } else {
                        (name, false, false)
                    }
                }
                _ => {
                    let op = self.try_parse_operator_or_cv()?;
                    if self.peek() == Some(b'I') {
                        // Template-id: the qualified operator name is a
                        // candidate, like a source-name template name.
                        let mut acc = parts.clone();
                        acc.push(op.clone());
                        self.push_sub(acc.join("::"));
                        let (targs, (arg_vals, pack_range)) = self.parse_template_args()?;
                        if name_ctx {
                            self.tpl_stack.push((arg_vals, pack_range));
                        }
                        (join_template_args(&op, &targs), false, true)
                    } else {
                        (op, false, false)
                    }
                }
            };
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
    fn parse_template_args(&mut self) -> Option<(String, TplArgs)> {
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
            if total_len > MAX_OUTPUT_BYTES || args.len() > 128 {
                self.depth -= 1;
                return None;
            }
        }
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
    fn parse_one_template_arg(&mut self) -> Option<Vec<String>> {
        match self.peek()? {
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
            // A template argument may be a pack expansion (`Dp ...`).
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
    fn parse_template_param(&mut self, push: bool) -> Option<String> {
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
        let resolved = self.tpl_stack.last()?.0.get(idx)?.clone();
        if push {
            self.push_sub(resolved.clone());
        }
        Some(resolved)
    }

    /// Parse an address literal (`L_Z <encoding> E`); returns the function
    /// name, its bare-function-type parameters (return type dropped),
    /// whether the name was a nested name (`N...E`), and whether it was a
    /// bare substitution.
    fn parse_address_literal(&mut self) -> Option<(String, Vec<String>, bool, bool)> {
        if self.take()? != b'L' {
            return None;
        }
        if self.take()? != b'_' || self.take()? != b'Z' {
            return None;
        }
        let saved_scope = self.tpl_stack.len();
        let is_nested = self.peek() == Some(b'N');
        let name = self.parse_name(true)?;
        let (_, params, _) =
            self.parse_bare_function_type(name.fn_is_template, name.fn_is_template)?;
        self.tpl_stack.truncate(saved_scope);
        if self.take()? != b'E' {
            return None;
        }
        Some((name.text, params, is_nested, name.is_bare_sub))
    }

    /// Parse a literal template argument / literal expression (`L...E`),
    /// including address literals (`L_Z...E` → `name(params)` when used as a
    /// template argument; in expressions only the name is used, see
    /// `parse_expression`).
    fn parse_literal(&mut self) -> Option<String> {
        if self.peek() == Some(b'L')
            && self.buf.get(self.pos + 1) == Some(&b'_')
            && self.buf.get(self.pos + 2) == Some(&b'Z')
        {
            // `c++filt` rejects a bare `L_Z` with a nested name as a
            // template argument (`_Z1fIL_ZN1A1gEEvv` fails), while a plain
            // name works (`_Z1fIL_Z1gPiEEvv` -> `g(int*)`).
            let (name, params, is_nested, _) = self.parse_address_literal()?;
            if is_nested {
                return None;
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

    /// Parse a template-argument expression (`X...E` contents).
    fn parse_expression(&mut self) -> Option<(String, ExprKind)> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_expression_inner();
        self.depth -= 1;
        out
    }

    fn parse_expression_inner(&mut self) -> Option<(String, ExprKind)> {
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
                    let (name, params, _, _) = self.parse_address_literal()?;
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
                // `ad` applied to an address literal prints `&name` for a
                // nested name (parameters dropped), `&(name(params))` for a
                // plain name with parameters, and `&name` with no
                // parameters (`_Z1fIXadL_Z1gPiEEEvv` ->
                // `void f<&(g(int*))>()`; DelegateTask member functions
                // print `&physx::Pt::Collision::mergeResults`).
                if two == b"ad"
                    && self.buf.get(self.pos + 2) == Some(&b'L')
                    && self.buf.get(self.pos + 3) == Some(&b'_')
                    && self.buf.get(self.pos + 4) == Some(&b'Z')
                {
                    self.pos += 2;
                    let (name, params, is_nested, is_bare_sub) = self.parse_address_literal()?;
                    // `c++filt` rejects `ad` + `L_Z` with a bare-substitution
                    // name that has parameters
                    // (`_ZN1A1fIXadL_ZS0_PiEEEvv` fails).
                    if is_bare_sub && !params.is_empty() {
                        return None;
                    }
                    let formatted = if is_nested || params.is_empty() {
                        format!("&{name}")
                    } else {
                        format!("&({}({}))", name, params.join(", "))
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
    fn parse_unqualified_name(&mut self) -> Option<String> {
        match self.peek()? {
            _ if self.peek()?.is_ascii_digit() => {
                let name = self.read_source_name()?;
                if self.peek() == Some(b'I') {
                    let (targs, (_, _)) = self.parse_template_args()?;
                    // A template-id resets the last parsed name to its
                    // template name (`X<B>` -> `X`).
                    self.last_name = Some(name.clone());
                    return Some(format!("{name}{targs}"));
                }
                Some(name)
            }
            b'S' => {
                // A substitution is a complete unqualified name on its
                // own; a following source name is not a tail (see the
                // `S` arm of `parse_name`). The one exception is the `St`
                // prefix, which joins a following name (`std::vector`).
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
    fn parse_unnamed_type(&mut self) -> Option<String> {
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
        Some(format!("{{unnamed type#{disc}}}"))
    }

    /// Lambda: `Ul <type>* E [<discriminator>]`, printed
    /// `{lambda(<types>)#<disc+1>}` (a lone `void` prints as empty).
    fn parse_lambda(&mut self) -> Option<String> {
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
        // Lambda discriminator: absent or a bare `_` prints `#1`; `N_`
        // prints `#(N+2)` (`UliE1_` -> `#3`, `UlS1_E3_` -> `#5`). `_`
        // followed by digits is rejected by `c++filt`.
        let mut disc = 0usize;
        match self.peek() {
            Some(b'_') => {
                self.pos += 1;
                if self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    return None;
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
        Some(format!("{{lambda({})#{}}}", inner, disc + 1))
    }

    fn parse_substitution(&mut self) -> Option<(String, SubKind)> {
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
            // libiberty expands the `std::string` / stream abbreviations
            // to the full `basic_string` / `basic_istream` / … types.
            b's' => {
                self.pos += 1;
                (
                    "std::basic_string<char, std::char_traits<char>, std::allocator<char> >"
                        .to_string(),
                    SubKind::StdComplete,
                )
            }
            b'i' => {
                self.pos += 1;
                (
                    "std::basic_istream<char, std::char_traits<char> >".to_string(),
                    SubKind::StdComplete,
                )
            }
            b'o' => {
                self.pos += 1;
                (
                    "std::basic_ostream<char, std::char_traits<char> >".to_string(),
                    SubKind::StdComplete,
                )
            }
            b'd' => {
                self.pos += 1;
                (
                    "std::basic_iostream<char, std::char_traits<char> >".to_string(),
                    SubKind::StdComplete,
                )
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

    fn parse_type(&mut self) -> Option<String> {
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
    /// parameter-pack expansion (`Dp ...`).
    fn parse_type_multi(&mut self) -> Option<Vec<String>> {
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
    fn parse_pack_expansion(&mut self) -> Option<Vec<String>> {
        // Qualifiers on the operand (`DpOT0_`, `DpROT0_`, ...), outermost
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

    fn parse_type_inner(&mut self) -> Option<String> {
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
                    // parameter (`T_<args>`, e.g. `TSharedRef<T_<S1_>, ...>`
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
                        // `Dn` is not a substitution candidate.
                        "decltype(nullptr)".to_string()
                    }
                    b'a' => {
                        self.pos += 1;
                        "auto".to_string()
                    }
                    b'c' => {
                        self.pos += 1;
                        "decltype(auto)".to_string()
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

/// Append `const` / `volatile` / `restrict` / ref-qualifier to a demangled
/// (member) function name.
fn append_name_quals(
    mut name: String,
    is_const: bool,
    is_volatile: bool,
    is_restrict: bool,
    ref_qual: Option<&'static str>,
) -> String {
    if is_const {
        name.push_str(" const");
    }
    if is_volatile {
        name.push_str(" volatile");
    }
    if is_restrict {
        name.push_str(" restrict");
    }
    if let Some(rq) = ref_qual {
        name.push(' ');
        name.push_str(rq);
    }
    name
}

/// Parenthesise an expression operand when libiberty would
/// (literal / binary / ternary operands).
fn paren_operand(s: String, kind: ExprKind) -> String {
    if kind.needs_parens() {
        format!("({s})")
    } else {
        s
    }
}

/// True when `s` looks like a function type `{ret} ({args})` (optionally
/// ` const`-qualified), as produced by the `F` branch.
fn is_function_type(s: &str) -> bool {
    let core = s.strip_suffix(" const").unwrap_or(s);
    if !core.ends_with(')') {
        return false;
    }
    let Some(lp) = core.rfind('(') else {
        return false;
    };
    let before = core[..lp].trim_end();
    // `decltype (x)` also ends with `)` but is not a function type.
    before != "decltype" && !before.is_empty() && core[..lp].contains(' ')
}

/// Byte index of the `(` of a trailing declarator group `([*&]+)`,
/// e.g. the `(` in `int (*)`, or `None`.
/// The template name of a demangled template-id string (`A<int>` -> `A`,
/// `A::B<int>` -> `A::B`), or `None` if the string is not a template-id.
/// Only a plain source-name template-id (`Name<args>`) is returned:
/// nested names, operators, and qualified types (`A<int> const`) do not
/// tolerate a stray `E` in `sr`, so they return `None` here.
fn template_id_name(t: &str) -> Option<&str> {
    if !t.ends_with('>') {
        return None;
    }
    let lt = t.find('<')?;
    let name = &t[..lt];
    if name.is_empty()
        || name.contains("::")
        || name.contains(' ')
        || name.starts_with("operator")
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return None;
    }
    Some(name)
}

/// The last component of a demangled name (`A::B<int>` -> `B`, `A<int>` ->
/// `A`), used to reset the last-parsed name after a template-id.
fn last_name_component(s: &str) -> &str {
    let base = s.split('<').next().unwrap_or(s);
    base.rsplit("::").next().unwrap_or(base)
}

/// Join a template name and its `<...>` arguments, inserting a space when
/// the name ends with `<` so an operator like `<<` does not run into the
/// argument bracket (`operator<< <int>`, but `operator>><int>` and
/// `operator<=<int>` take no space).
fn join_template_args(name: &str, targs: &str) -> String {
    if name.ends_with('<') {
        format!("{name} {targs}")
    } else {
        format!("{name}{targs}")
    }
}

/// Index of the `(` matching the final `)` of `s` (the parameter list of a
/// function type), or `None` if `s` does not end with a balanced `)`.
fn matching_open_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.last() != Some(&b')') {
        return None;
    }
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().rev() {
        match b {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split a function-pointer type `R (decl)(params)` into its base return
/// type, declarator, and parameter list (including parens).
fn split_function_pointer(ret: &str) -> Option<(String, String, String)> {
    let params_paren = matching_open_paren(ret)?;
    let inner_params = ret[params_paren..].to_string();
    let before_params = &ret[..params_paren];
    if !before_params.ends_with(')') {
        return None;
    }
    let decl_paren = matching_open_paren(before_params)?;
    let base = before_params[..decl_paren].trim_end().to_string();
    let decl = before_params[decl_paren + 1..before_params.len() - 1].to_string();
    if !decl.contains('*') || base.is_empty() {
        return None;
    }
    Some((base, decl, inner_params))
}

/// Format a function type `ret (params)`. When `ret` is a function-pointer
/// (or member-function-pointer) type, the declarators merge libiberty-style:
/// a function taking `P2` and returning `R (*)(P1)` prints as
/// `R (*(P2))(P1)` (`_Z1fFPFivEPiE` -> `f(int (*(int*))())`).
fn format_function_type(ret: &str, params: &[String]) -> String {
    let params_s = params.join(", ");
    if let Some((base, decl, inner_params)) = split_function_pointer(ret) {
        // Only merge for a simple declarator (`*`, `A::*`, with quals); a
        // declarator that already contains parameters is left alone.
        if !decl.contains('(') {
            return format!("{base} ({decl}({params_s})){inner_params}");
        }
    }
    format!("{ret} ({params_s})")
}

fn declarator_paren(head: &str) -> Option<usize> {
    let bytes = head.as_bytes();
    if !head.ends_with(')') || bytes.len() < 3 {
        return None;
    }
    let close = bytes.len() - 1;
    // Skip any trailing qualifiers inside the parens (`(* const)`) before
    // scanning the `*` / `&` run.
    let mut end = close;
    loop {
        let before = &head[..end];
        if let Some(stripped) = before
            .strip_suffix(" const")
            .or_else(|| before.strip_suffix(" volatile"))
            .or_else(|| before.strip_suffix(" restrict"))
        {
            end = stripped.len();
        } else {
            break;
        }
    }
    let mut i = end;
    while i > 0 && (bytes[i - 1] == b'*' || bytes[i - 1] == b'&') {
        i -= 1;
    }
    // `i` is now the first `*`/`&` of the run (or `end` if there is none).
    if i < end && i > 0 && bytes[i - 1] == b'(' {
        return Some(i - 1);
    }
    // Member-pointer declarator (`(Class::*)`, `(Class::*&)`, ...): the
    // `*`/`&` run is preceded by `::`; scan back over the class name
    // (which may contain `::` and `<...>`) to find the opening paren.
    if i < end && i >= 2 && bytes[i - 1] == b':' && bytes[i - 2] == b':' {
        let mut angle = 0i32;
        let mut paren = 0i32;
        let mut j = i - 2;
        while j > 0 {
            match bytes[j - 1] {
                b'>' => angle += 1,
                b'<' => angle -= 1,
                b')' => paren += 1,
                b'(' => {
                    if paren == 0 && angle == 0 {
                        return Some(j - 1);
                    }
                    paren -= 1;
                }
                _ => {}
            }
            j -= 1;
        }
    }
    None
}

/// Position of the first `[` that starts an array's dimensions at the top
/// level of a demangled type (not inside `<...>` template arguments or
/// `(...)` parameter lists), or `None`.
fn top_level_array_bracket(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut angle = 0i32;
    let mut paren = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' if angle == 0 && paren == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Template-nesting depth (`<` minus `>`) at byte position `pos` of `s`.
/// Used to tell a top-level declarator apart from one nested inside
/// template arguments (`TPairInitializer<char16_t const (&) [15], ...>` is
/// not a reference type, even though it contains `(&) [15]`).
fn angle_depth_at(s: &str, pos: usize) -> i32 {
    let mut depth = 0i32;
    for &b in s.as_bytes().iter().take(pos) {
        match b {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// The declarator content (`&`, `*`, `A::*`, …) of a function/array type's
/// top-level declarator paren, or `None` if the type has no top-level
/// declarator (a plain type, a template-id, …).
fn top_level_declarator(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut angle = 0i32;
    let mut paren = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b'(' => paren += 1,
            b')' => paren -= 1,
            // First `[` at the top level starts an array's dimensions; the
            // declarator paren (if any) sits in the head before it.
            b'[' if angle == 0 && paren == 0 => {
                let head = s[..i].trim_end();
                if !head.ends_with(')') {
                    return None;
                }
                let lp = matching_open_paren(head)?;
                return Some(&head[lp + 1..head.len() - 1]);
            }
            _ => {}
        }
        i += 1;
    }
    // No top-level `[`: maybe a function type. Its parameter list is the
    // `(` matching the final `)` if that paren is at the top level.
    if s.ends_with(')') {
        if let Some(lp) = matching_open_paren(s) {
            if angle_depth_at(s, lp) == 0 {
                let head = s[..lp].trim_end();
                if head.ends_with(')') {
                    if let Some(dp) = matching_open_paren(head) {
                        return Some(&head[dp + 1..head.len() - 1]);
                    }
                }
            }
        }
    }
    None
}

/// Whether a demangled type string is already a reference type.
fn is_reference_type(s: &str) -> bool {
    if s.ends_with('&') {
        return true;
    }
    // A reference to a function or array type carries `&` in its declarator
    // parens: `T (&) (...)`, `T (&&) (...)`, `T (&) [n]`, `T (* const&) (...)`.
    // The declarator must be at the top level, not inside `<...>` template
    // arguments.
    if let Some(decl) = top_level_declarator(s) {
        decl.contains('&')
    } else {
        false
    }
}

/// Apply one qualifier byte (`P`/`R`/`O`/`K`/`V`/`r`) to a demangled type
/// (used when expanding a `Dp` pack, where the qualifier wraps each element).
fn apply_qualifier(t: &str, q: u8) -> String {
    match q {
        b'P' => wrap_type(t, WrapKind::Ptr),
        b'R' => wrap_type(t, WrapKind::LRef),
        b'O' => wrap_type(t, WrapKind::RRef),
        b'K' => wrap_type(t, WrapKind::Const),
        b'V' => format!("{t} volatile"),
        b'r' => format!("{t} restrict"),
        _ => t.to_string(),
    }
}

/// Apply a pointer / reference / const wrapper to a demangled type, following
/// `c++filt` placement: inside the declarator for arrays and function types
/// (`int (*) [2]`, `int const (&) [2]`, `void (*)()`), postfix otherwise
/// (`int const`, `int* const`).
fn wrap_type(inner: &str, kind: WrapKind) -> String {
    // Reference collapsing (`&` + `&` = `&`, `&&` + `&` = `&`): wrapping a
    // type that is already a reference in another reference leaves it
    // unchanged (`OT_` where `T_` is `X const&` prints `X const&`).
    if matches!(kind, WrapKind::LRef | WrapKind::RRef) && is_reference_type(inner) {
        return inner.to_string();
    }
    // Array: insert before the first dimension, or inside an existing
    // pointer/reference declarator (`int (*) [2]` → `int (*&) [2]`). The
    // dimensions must be found at the top level, not inside `<...>`
    // template arguments.
    if let Some(bpos) = top_level_array_bracket(inner) {
        let pos = if bpos > 0 && inner.as_bytes()[bpos - 1] == b' ' {
            bpos - 1
        } else {
            bpos
        };
        let (head, tail) = inner.split_at(pos);
        if let Some(paren) = declarator_paren(head) {
            let (h1, h2) = head.split_at(paren + 1);
            let (mid, close) = h2.split_at(h2.len() - 1);
            let insert = match kind {
                WrapKind::Ptr => "*",
                WrapKind::LRef => "&",
                WrapKind::RRef => "&&",
                WrapKind::Const => " const",
            };
            return format!("{h1}{mid}{insert}{close}{tail}");
        }
        let insert = match kind {
            WrapKind::Ptr => " (*)",
            WrapKind::LRef => " (&)",
            WrapKind::RRef => " (&&)",
            WrapKind::Const => " const",
        };
        return format!("{head}{insert}{tail}");
    }
    // Function type (optionally ` const`-qualified). The parameter list is
    // the `(` matching the final `)` — not merely the last `(` (the return
    // type may itself contain parens, e.g. `void (std::function<void ()>)`).
    let (core, had_const) = match inner.strip_suffix(" const") {
        Some(s) => (s, true),
        None => (inner, false),
    };
    if core.ends_with(')') {
        if let Some(lp) = matching_open_paren(core) {
            let before = &core[..lp];
            let after = &core[lp..];
            let before_trim = before.trim_end();
            if before_trim != "decltype" && !before_trim.is_empty() && before.contains(' ') {
                if let Some(paren) = declarator_paren(before_trim) {
                    // Pointer/reference to a function type. A `const`
                    // wrapping such a type qualifies the declarator, so
                    // it goes inside the parens (`int (* const)()`), and
                    // an existing trailing ` const` on the function type
                    // itself is kept after the parameter list.
                    return match kind {
                        WrapKind::Const => {
                            let (h1, h2) = before_trim.split_at(paren + 1);
                            let (mid, close) = h2.split_at(h2.len() - 1);
                            let suffix = if had_const { " const" } else { "" };
                            // A declarator that is already `const` stays
                            // as-is (a redundant outer `K` adds nothing).
                            if mid.ends_with(" const") {
                                format!("{h1}{mid}{close}{after}{suffix}")
                            } else {
                                format!("{h1}{mid} const{close}{after}{suffix}")
                            }
                        }
                        _ => {
                            let insert = match kind {
                                WrapKind::Ptr => "*",
                                WrapKind::LRef => "&",
                                WrapKind::RRef => "&&",
                                WrapKind::Const => unreachable!(),
                            };
                            let (h1, h2) = before_trim.split_at(paren + 1);
                            let (mid, close) = h2.split_at(h2.len() - 1);
                            let suffix = if had_const { " const" } else { "" };
                            format!("{h1}{mid}{insert}{close}{after}{suffix}")
                        }
                    };
                }
                return match kind {
                    WrapKind::Const => format!("{inner} const"),
                    _ => {
                        let ins = match kind {
                            WrapKind::Ptr => "(*)",
                            WrapKind::LRef => "(&)",
                            WrapKind::RRef => "(&&)",
                            WrapKind::Const => unreachable!(),
                        };
                        let suffix = if had_const { " const" } else { "" };
                        format!("{before}{ins}{after}{suffix}")
                    }
                };
            }
        }
    }
    match kind {
        WrapKind::Ptr => format!("{inner}*"),
        WrapKind::LRef => format!("{inner}&"),
        WrapKind::RRef => format!("{inner}&&"),
        WrapKind::Const => format!("{inner} const"),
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
            bomb = format!(
                "_Z3fooP{}{}",
                if i == 0 {
                    "4Base".to_string()
                } else {
                    format!("S{}_", i - 1)
                },
                ""
            );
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

    /// Audit C1 repros: substitution table must not drift.
    #[test]
    fn substitution_table_does_not_drift() {
        assert_eq!(demangle_symbol("_ZN1N1fE1AS0_"), "N::f(A, A)");
        assert_eq!(
            demangle_symbol("_ZN1N1fERK1AS1_"),
            "N::f(A const&, A const)"
        );
        assert_eq!(
            demangle_symbol("_ZN5physx11PxMeshQuery23findOverlapTriangleMeshERKNS_10PxGeometryERKNS_11PxTransformERKNS_22PxTriangleMeshGeometryES6_PjjjRb"),
            "physx::PxMeshQuery::findOverlapTriangleMesh(physx::PxGeometry const&, physx::PxTransform const&, physx::PxTriangleMeshGeometry const&, physx::PxTransform const&, unsigned int*, unsigned int, unsigned int, bool&)"
        );
        assert_eq!(
            demangle_symbol("_ZN6icu_538Collator14getDisplayNameERKNS_6LocaleES3_RNS_13UnicodeStringE"),
            "icu_53::Collator::getDisplayName(icu_53::Locale const&, icu_53::Locale const&, icu_53::UnicodeString&)"
        );
    }

    /// Audit C2: template parameters, char16_t, expressions, lambdas, arrays,
    /// variadic, extern-"C", address literals, conversion operators, wchar_t,
    /// decltype / nullptr_t — all with real libUE4.so `.dynsym` names
    /// (expected outputs verified with `c++filt`), except `FY` for which
    /// libUE4.so has no genuine function-type occurrence.
    #[test]
    fn c2_template_params_and_char16() {
        assert_eq!(
            demangle_symbol("_Z32GenerateReferencedUniformBuffersPKDsS0_"),
            "GenerateReferencedUniformBuffers(char16_t const*, char16_t const*)"
        );
        assert_eq!(
            demangle_symbol("_ZneI6AActor14FWeakObjectPtrEbRK14TWeakObjectPtrIT_T0_EDn"),
            "bool operator!=<AActor, FWeakObjectPtr>(TWeakObjectPtr<AActor, FWeakObjectPtr> const&, decltype(nullptr))"
        );
    }

    #[test]
    fn c2_template_arg_expressions() {
        assert_eq!(
            demangle_symbol("_Z31AddStructReferencedObjectsOrNotI24FRuntimeCurveLinearColorEN9TEnableIfIXntsr20TStructOpsTypeTraitsIT_EE30WithAddStructReferencedObjectsEvE4TypeEPKvR19FReferenceCollector"),
            "TEnableIf<!TStructOpsTypeTraits<FRuntimeCurveLinearColor>::WithAddStructReferencedObjects, void>::Type AddStructReferencedObjectsOrNot<FRuntimeCurveLinearColor>(void const*, FReferenceCollector&)"
        );
    }

    #[test]
    fn c2_lambda() {
        assert_eq!(
            demangle_symbol("_ZTSZN3gpg28InternalizeBlockingRefHelperIbEENS_16InternalCallbackIJRKT_EEENS_14BlockingHelperIS2_EEEUlRKbE_"),
            "typeinfo name for gpg::InternalizeBlockingRefHelper<bool>(gpg::BlockingHelper<bool>)::{lambda(bool const&)#1}"
        );
    }

    #[test]
    fn c2_array_variadic_and_address_literal() {
        assert_eq!(
            demangle_symbol("_ZN7FString4JoinIA2_PKDsEES_RKT_S2_"),
            "FString FString::Join<char16_t const* [2]>(char16_t const* const (&) [2], char16_t const*)"
        );
        assert_eq!(
            demangle_symbol("_ZN4FMsg27SendNotificationStringfImplEPKDsz"),
            "FMsg::SendNotificationStringfImpl(char16_t const*, ...)"
        );
        assert_eq!(
            demangle_symbol("_ZN5physx2Cm12DelegateTaskINS_2Pt9CollisionEXadL_ZNS3_12mergeResultsEPNS_10PxBaseTaskEEEED2Ev"),
            "physx::Cm::DelegateTask<physx::Pt::Collision, &physx::Pt::Collision::mergeResults>::~DelegateTask()"
        );
    }

    #[test]
    fn c2_conversion_operator_and_extern_c_fn_type() {
        assert_eq!(
            demangle_symbol("_ZNKSt13__atomic_baseIiEcviEv"),
            "std::__atomic_base<int>::operator int() const"
        );
        // No genuine `FY` function type in libUE4.so; synthetic, `c++filt`-checked.
        assert_eq!(demangle_symbol("_Z1fPFYivE"), "f(int (*)())");
        assert_eq!(demangle_symbol("_Z1fFYivE"), "f(int ())");
    }
    #[test]
    fn c2_std_prefix_spacing_and_volatile() {
        // `St` is a prefix: a following source name / operator joins it.
        assert_eq!(
            demangle_symbol("_Z1fSt6vectorIiE1AS0_"),
            "f(std::vector<int>, A, std::vector<int>)"
        );
        assert_eq!(demangle_symbol("_Z1fStpl"), "f(std::operator+)");
        assert_eq!(demangle_symbol("_Z1f1AS_pl"), "f(A, A, operator+)");
        // The compound template name is a candidate (`S_` is `std::vector`).
        assert_eq!(
            demangle_symbol("_Z1fSt6vectorIiES_S0_"),
            "f(std::vector<int>, std::vector, std::vector<int>)"
        );
        // A numbered-substitution template name is NOT re-pushed.
        assert_eq!(demangle_symbol("_Z1f1AS_IiES0_"), "f(A, A<int>, A<int>)");
        // `Ss` / `So` expand to the full libiberty types (real libUE4.so names).
        assert_eq!(
            demangle_symbol("_ZN3gpg18AchievementManager9IncrementERKSs"),
            "gpg::AchievementManager::Increment(std::basic_string<char, std::char_traits<char>, std::allocator<char> > const&)"
        );
        assert_eq!(
            demangle_symbol("_ZN3gpglsERSoNSt6chrono8durationIlSt5ratioILl1ELl1000EEEE"),
            "gpg::operator<<(std::basic_ostream<char, std::char_traits<char> >&, std::chrono::duration<long, std::ratio<1l, 1000l> >)"
        );
        // `> >` spacing: a space before the closing `>` when the last
        // argument ends with `>` — except after an empty `J` pack.
        assert_eq!(demangle_symbol("_Z1f1AI1BIiEE"), "f(A<B<int> >)");
        assert_eq!(demangle_symbol("_Z1f1AI1BIiEJEE"), "f(A<B<int>>)");
        assert_eq!(
            demangle_symbol("_Z1f1AI1BIiEJ1CIiEEE"),
            "f(A<B<int>, C<int> >)"
        );
        // `volatile` / `restrict` types ARE substitution candidates.
        assert_eq!(demangle_symbol("_Z1fViS_"), "f(int volatile, int volatile)");
        assert_eq!(demangle_symbol("_Z1friS_"), "f(int restrict, int restrict)");
        // Real `std::` nested-name case from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZNSt8_Rb_treeIPvSt4pairIKS0_St4listIN3gpg5EntryESaIS5_EEESt10_Select1stIS8_ESt4lessIS0_ESaIS8_EE24_M_get_insert_unique_posERS2_"),
            "std::_Rb_tree<void*, std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > >, std::_Select1st<std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > > >, std::less<void*>, std::allocator<std::pair<void* const, std::list<gpg::Entry, std::allocator<gpg::Entry> > > > >::_M_get_insert_unique_pos(void* const&)"
        );
        assert_eq!(
            demangle_symbol("_ZNSt17_Function_handlerIFvvEZN3gpg31RealTimeEventListenerHelperImpl28WrappedRealTimeEventListener17OnP2PDisconnectedERKNS1_12RealTimeRoomERKNS1_22MultiplayerParticipantEEUlvE_E9_M_invokeERKSt9_Any_data"),
            "std::_Function_handler<void (), gpg::RealTimeEventListenerHelperImpl::WrappedRealTimeEventListener::OnP2PDisconnected(gpg::RealTimeRoom const&, gpg::MultiplayerParticipant const&)::{lambda()#1}>::_M_invoke(std::_Any_data const&)"
        );
    }

    #[test]
    fn c2_address_literal_wchar_decltype_and_template_param() {
        // `ad` + `L_Z`: nested name -> `&name` (params dropped); plain name
        // with params -> `&(name(params))`; no params -> `&name`.
        assert_eq!(
            demangle_symbol("_Z1fIXadL_Z1gPiEEEvv"),
            "void f<&(g(int*))>()"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXadL_ZN1A1gEPiEEEvv"),
            "void f<&A::g>()"
        );
        assert_eq!(demangle_symbol("_Z1fIXadL_Z1gEEEvv"), "void f<&g>()");
        // Bare `L_Z` keeps the parameters, for plain and nested names.
        assert_eq!(demangle_symbol("_Z1fIL_Z1gPiEEvv"), "void f<g(int*)>()");
        assert_eq!(demangle_symbol("_Z1fIL_Z1gEEvv"), "void f<g()>()");
        // Real `L_Z` cases from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZN5physx2Cm12DelegateTaskINS_2Pt9CollisionEXadL_ZNS3_12mergeResultsEPNS_10PxBaseTaskEEEED2Ev"),
            "physx::Cm::DelegateTask<physx::Pt::Collision, &physx::Pt::Collision::mergeResults>::~DelegateTask()"
        );
        assert_eq!(
            demangle_symbol("_ZN19UE4Function_Private28IFunction_OwnedObject_OnHeapIZN13TOpenGLBufferI22FOpenGLBaseIndexBufferLj34963EXadL_Z28CachedBindElementArrayBufferjEEED1EvEUlvE_E7DestroyEv"),
            "UE4Function_Private::IFunction_OwnedObject_OnHeap<TOpenGLBuffer<FOpenGLBaseIndexBuffer, 34963u, &(CachedBindElementArrayBuffer(unsigned int))>::~TOpenGLBuffer()::{lambda()#1}>::Destroy()"
        );
        // `const` on a function-pointer declarator goes inside the parens
        // (`(* const&)`), real libUE4.so name.
        assert_eq!(
            demangle_symbol("_ZN4TSetI6TTupleIJ5FNamePFP13UScriptStructvEEE27TDefaultMapHashableKeyFuncsIS1_S5_Lb0EE20FDefaultSetAllocatorE7EmplaceI16TPairInitializerIOS1_RKS5_EEE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<TTuple<FName, UScriptStruct* (*)()>, TDefaultMapHashableKeyFuncs<FName, UScriptStruct* (*)(), false>, FDefaultSetAllocator>::Emplace<TPairInitializer<FName&&, UScriptStruct* (* const&)()> >(TPairInitializer<FName&&, UScriptStruct* (* const&)()>&&, bool*)"
        );
        // `const` on a lambda's `operator()` (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZZN5Chaos24TBoundingVolumeHierarchyINS_18TPBDRigidParticlesIfLi3EEEfLi3EE17GenerateNextLevelERKNS_7TVectorIfLi3EEES7_RK6TArrayIi17FDefaultAllocatorEiibENKUliE_clEi"),
            "Chaos::TBoundingVolumeHierarchy<Chaos::TPBDRigidParticles<float, 3>, float, 3>::GenerateNextLevel(Chaos::TVector<float, 3> const&, Chaos::TVector<float, 3> const&, TArray<int, FDefaultAllocator> const&, int, int, bool)::{lambda(int)#1}::operator()(int) const"
        );
        // `wchar_t` as a template argument (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZN22FGenericPlatformString19GetEncodingTypeNameIwEEPKDsv"),
            "char16_t const* FGenericPlatformString::GetEncodingTypeName<wchar_t>()"
        );
        // `DT` / `Dt` have no genuine occurrence in libUE4.so (only `Dn`);
        // synthetic, `c++filt`-checked.
        assert_eq!(demangle_symbol("_Z1fDT1aEv"), "f(decltype (a), void)");
        assert_eq!(demangle_symbol("_Z1fDt1aEv"), "f(decltype (a), void)");
        // Short `T_` template-parameter example (real libUE4.so name).
        assert_eq!(
            demangle_symbol("_ZN42FDistanceFieldCulledObjectBufferParameters3SetIP17FRHIComputeShader24FRHICommandListImmediateEEvRT0_RKT_RK33FDistanceFieldCulledObjectBuffers"),
            "void FDistanceFieldCulledObjectBufferParameters::Set<FRHIComputeShader*, FRHICommandListImmediate>(FRHICommandListImmediate&, FRHIComputeShader* const&, FDistanceFieldCulledObjectBuffers const&)"
        );
    }
    #[test]
    fn c2_lambda_discriminator_template_param_push_and_fn_ptr_return() {
        // Lambda discriminator: absent / bare `_` -> `#1`; `N_` -> `#(N+2)`.
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE_clEi"),
            "f()::{lambda(int)#1}::operator()(int) const"
        );
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE1_clEi"),
            "f()::{lambda(int)#3}::operator()(int) const"
        );
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE3_clEi"),
            "f()::{lambda(int)#5}::operator()(int) const"
        );
        // `_` followed by digits after a lambda is rejected by `c++filt`.
        assert_eq!(
            demangle_symbol("_ZZ1fvENKUliE_2_clEi"),
            "_ZZ1fvENKUliE_2_clEi"
        );
        // A direct `T_` pushes a substitution, an `XT_` (expression) does not.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1A1BLi3EEE1CIT0_XT1_EES4_i"),
            "C<B, 3> N::f<A, B, 3>(B, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1A1BLi3EEE1CIT0_XT1_EES5_i"),
            "C<B, 3> N::f<A, B, 3>(C<B, 3>, int)"
        );
        // A function type returning a function pointer merges declarators.
        assert_eq!(demangle_symbol("_Z1fFPFivEPiE"), "f(int (*(int*))())");
        assert_eq!(demangle_symbol("_Z1fFPFviEPiE"), "f(void (*(int*))(int))");
        assert_eq!(demangle_symbol("_Z1fFPFivEvE"), "f(int (*())())");
        assert_eq!(demangle_symbol("_Z1fPFivE"), "f(int (*)())");
        // `typeinfo name for` a pointer to a function type (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTSPFvSt8functionIFvvEEE"),
            "typeinfo name for void (*)(std::function<void ()>)"
        );
        // Pointer-to-member-function types print a space after the return.
        assert_eq!(
            demangle_symbol("_ZN5physx2Sn8MetaData11addNewClassEPKciPNS0_9MetaClassEMNS0_5ConvXEFvS3_RKNS0_15PxMetaDataEntryES9_E"),
            "physx::Sn::MetaData::addNewClass(char const*, int, physx::Sn::MetaClass*, void (physx::Sn::ConvX::*)(char const*, physx::Sn::PxMetaDataEntry const&, physx::Sn::PxMetaDataEntry const&))"
        );
        // Reference collapsing: `&&` + `&` = `&` (real libUE4.so names).
        assert_eq!(
            demangle_symbol("_ZN4TSetIN22FLinkerPlaceholderBase29FPlaceholderValuePropertyPathE15DefaultKeyFuncsIS1_Lb0EE20FDefaultSetAllocatorE7EmplaceIRKS1_EE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath, DefaultKeyFuncs<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath, false>, FDefaultSetAllocator>::Emplace<FLinkerPlaceholderBase::FPlaceholderValuePropertyPath const&>(FLinkerPlaceholderBase::FPlaceholderValuePropertyPath const&, bool*)"
        );
        assert_eq!(
            demangle_symbol("_ZN10TSortedMapI5FNameS0_17FDefaultAllocator5TLessIS0_EE7EmplaceIRKS0_S7_EERS0_OT_OT0_"),
            "FName& TSortedMap<FName, FName, FDefaultAllocator, TLess<FName> >::Emplace<FName const&, FName const&>(FName const&, FName const&)"
        );
        // Real `T_` / `XT_` substitution-count case from libUE4.so.
        assert_eq!(
            demangle_symbol("_ZN5Chaos28ComputeGlobalBoxAndSplitAxisI6TArrayIPNS_7TSphereIfLi3EEE17FDefaultAllocatorEfLi3EEEKNS_4TBoxIT0_XT1_EEERKT_RKS1_IiS5_ERKS1_IS9_S5_EbRi"),
            "Chaos::TBox<float, 3> const Chaos::ComputeGlobalBoxAndSplitAxis<TArray<Chaos::TSphere<float, 3>*, FDefaultAllocator>, float, 3>(TArray<Chaos::TSphere<float, 3>*, FDefaultAllocator> const&, TArray<int, FDefaultAllocator> const&, TArray<Chaos::TBox<float, 3>, FDefaultAllocator> const&, bool, int&)"
        );
    }
    #[test]
    fn c2_last_name_destructor_operator_spacing_and_multidim_array() {
        // A destructor/constructor takes its name from the most recently
        // parsed name, not the prefix's last component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN10TGraphTaskI31TEnqueueUniqueRenderCommandTypeIZN26FLandscapeMobileRenderDataD1EvE15InitCommandNameZNS1_D1EvEUlR24FRHICommandListImmediateE_EE10CreateTaskEPK6TArrayI12TRefCountPtrI11FGraphEventE16TInlineAllocatorILj4E17FDefaultAllocatorEEN13ENamedThreads4TypeE"),
            "TGraphTask<TEnqueueUniqueRenderCommandType<FLandscapeMobileRenderData::~FLandscapeMobileRenderData()::InitCommandName, FLandscapeMobileRenderData::~InitCommandName()::{lambda(FRHICommandListImmediate&)#1}> >::CreateTask(TArray<TRefCountPtr<FGraphEvent>, TInlineAllocator<4u, FDefaultAllocator> > const*, ENamedThreads::Type)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1CNS0_D1Ev"),
            "f(A::B, C, A::B::~C, void)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1CNS0_C1Ev"),
            "f(A::B, C, A::B::C, void)"
        );
        assert_eq!(
            demangle_symbol("_Z1fN1A1BE1XI1BENS0_D1Ev"),
            "f(A::B, X<B>, A::B::~X, void)"
        );
        assert_eq!(demangle_symbol("_Z1f1AND1Ev"), "f(A, ~A, void)");
        assert_eq!(demangle_symbol("_ZND1Ev"), "_ZND1Ev");
        // Operators do not update the last parsed name.
        assert_eq!(
            demangle_symbol("_Z1fN1A1BEplNS0_D1Ev"),
            "f(A::B, operator+, A::B::~B, void)"
        );
        // `operator<<` / `operator<` take a space before template args;
        // `operator>>` / `operator<=` do not (real libUE4.so names).
        assert_eq!(demangle_symbol("_ZlsIiEvv"), "void operator<< <int>()");
        assert_eq!(demangle_symbol("_ZrsIiEvv"), "void operator>><int>()");
        assert_eq!(demangle_symbol("_ZltIiEvv"), "void operator< <int>()");
        assert_eq!(demangle_symbol("_ZleIiEvv"), "void operator<=<int>()");
        assert_eq!(
            demangle_symbol("_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc"),
            "std::basic_ostream<char, std::char_traits<char> >& std::operator<< <std::char_traits<char> >(std::basic_ostream<char, std::char_traits<char> >&, char const*)"
        );
        assert_eq!(
            demangle_symbol("_ZlsI16FPerPlatformBoolbL5EName3EEvN18FStructuredArchive5FSlotER20TPerPlatformPropertyIT_T0_XT1_EE"),
            "void operator<< <FPerPlatformBool, bool, (EName)3>(FStructuredArchive::FSlot, TPerPlatformProperty<FPerPlatformBool, bool, (EName)3>&)"
        );
        // Multi-dimensional arrays keep every dimension (real libUE4.so).
        assert_eq!(
            demangle_symbol("_Z33ProcessSerializedInlineShaderMapsP18UMaterialInterfaceR6TArrayI17FMaterialResource17FDefaultAllocatorERA3_A4_PS2_"),
            "ProcessSerializedInlineShaderMaps(UMaterialInterface*, TArray<FMaterialResource, FDefaultAllocator>&, FMaterialResource* (&) [3][4])"
        );
        assert_eq!(demangle_symbol("_Z1fA3_A4_i"), "f(int [3][4])");
        assert_eq!(demangle_symbol("_Z1fA3_A4_Pi"), "f(int* [3][4])");
        // A template-id containing an array is not itself an array.
        assert_eq!(demangle_symbol("_Z1f1AIA3_iE"), "f(A<int [3]>)");
        assert_eq!(demangle_symbol("_Z1fP1AIA3_iE"), "f(A<int [3]>*)");
        // Reference collapsing must not mistake a template argument's
        // declarator for the outer type's (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN4TSetI6TTupleIJ7FString20FFormatArgumentValueEE15FLocKeyMapFuncsIS2_E20FDefaultSetAllocatorE7EmplaceI16TPairInitializerIRA15_KDsO5FTextEEE13FSetElementIdOT_Pb"),
            "FSetElementId TSet<TTuple<FString, FFormatArgumentValue>, FLocKeyMapFuncs<FFormatArgumentValue>, FDefaultSetAllocator>::Emplace<TPairInitializer<char16_t const (&) [15], FText&&> >(TPairInitializer<char16_t const (&) [15], FText&&>&&, bool*)"
        );
    }
    #[test]
    fn c2_sr_stray_e_template_id_substitution_rollback() {
        // A stray `E` after a template-id type in `sr` suppresses that
        // template-id's name/full-id substitution pushes (only the pushes
        // from inside its arguments survive). Real libUE4.so cases.
        assert_eq!(
            demangle_symbol("_Z13DestructItemsI17FHandleToCmdIndexEN9TEnableIfIXntsr24TIsTriviallyDestructibleIT_EE5ValueEvE4TypeEPS2_i"),
            "TEnableIf<!TIsTriviallyDestructible<FHandleToCmdIndex>::Value, void>::Type DestructItems<FHandleToCmdIndex>(FHandleToCmdIndex*, int)"
        );
        assert_eq!(
            demangle_symbol("_Z13DestructItemsI27FGameplayTagQueryExpressionEN9TEnableIfIXntsr24TIsTriviallyDestructibleIT_EE5ValueEvE4TypeEPS2_i"),
            "TEnableIf<!TIsTriviallyDestructible<FGameplayTagQueryExpression>::Value, void>::Type DestructItems<FGameplayTagQueryExpression>(FGameplayTagQueryExpression*, int)"
        );
        // Without the stray `E`, the template-id pushes its name and full-id.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_E1bEES3_i"),
            "C<!A<A>::b> N::f<A>(A, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_E1bEES5_i"),
            "C<!A<A>::b> N::f<A>(A<A>, int)"
        );
        // With the stray `E`, only the `T_` resolution push survives.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_EE1bEES3_i"),
            "C<!A<A>::b> N::f<A>(A, int)"
        );
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXntsr1AIT_EE1bEES4_i"),
            "C<!A<A>::b> N::f<A>(C<!A<A>::b>, int)"
        );
        // A stray `E` after a non-template-id type is rejected by `c++filt`.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEE1CIXsr1AEE1bEES_i"),
            "_ZN1N1fI1AEE1CIXsr1AEE1bEES_i"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXsrN1A1BEE1bEEvv"),
            "_Z1fIXsrN1A1BEE1bEEvv"
        );
        assert_eq!(
            demangle_symbol("_Z1fIXsrK1AIiEE1bEEvv"),
            "_Z1fIXsrK1AIiEE1bEEvv"
        );
        // `@plt` / clone suffixes are preserved like `c++filt` prints them.
        assert_eq!(
            demangle_symbol("_ZSt9terminatev@plt"),
            "std::terminate()@plt"
        );
        assert_eq!(demangle_symbol("_Z1fv.part.0"), "f() [clone .part.0]");
        assert_eq!(demangle_symbol("_Z1fv.cold"), "f() [clone .cold]");
    }
    #[test]
    fn c2_substitution_template_id_prefix_push() {
        // A template-id built on a substitution is a proper-prefix
        // candidate (real libUE4.so): `SB_` is the `T0_` resolution
        // `TBaseDelegate<void>`, not the full nested name.
        assert_eq!(
            demangle_symbol("_ZN7SButton10FArguments9OnClickedI21SNotificationItemImpl13TBaseDelegateIvJEEEERS0_PT_NS3_I6FReplyJEE24TSPMethodDelegate_OneVarIS6_T0_E10FMethodPtrESB_"),
            "SButton::FArguments& SButton::FArguments::OnClicked<SNotificationItemImpl, TBaseDelegate<void> >(SNotificationItemImpl*, TBaseDelegate<FReply>::TSPMethodDelegate_OneVar<SNotificationItemImpl, TBaseDelegate<void> >::FMethodPtr, TBaseDelegate<void>)"
        );
        // A bare substitution component is still never re-added.
        assert_eq!(demangle_symbol("_Z1fN1A1BES_S_"), "f(A::B, A, A)");
        assert_eq!(demangle_symbol("_Z1f1AS_IiES0_"), "f(A, A<int>, A<int>)");
    }
    #[test]
    fn c2_templated_ctor_and_template_param_as_template_name() {
        // Guard variable prefix (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZGVZN17TMobileBasePassPSI22TUniformLightMapPolicyIL19ELightMapPolicyType17EEL13EOutputFormat1ELb1ELi3EE24ShouldCompilePermutationE15EShaderPlatformPK9FMaterialPK18FVertexFactoryTypeE29MobileSkyLightPermutationCVar"),
            "guard variable for TMobileBasePassPS<TUniformLightMapPolicy<(ELightMapPolicyType)17>, (EOutputFormat)1, true, 3>::ShouldCompilePermutation(EShaderPlatform, FMaterial const*, FVertexFactoryType const*)::MobileSkyLightPermutationCVar"
        );
        assert_eq!(
            demangle_symbol("_ZGVN30TGPUSkinAPEXClothVertexFactoryILb1EE10StaticTypeE"),
            "guard variable for TGPUSkinAPEXClothVertexFactory<true>::StaticType"
        );
        // Templated constructor (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN10TAttributeIPK11FSlateBrushEC2IS2_EERKT_"),
            "TAttribute<FSlateBrush const*>::TAttribute<FSlateBrush const*>(FSlateBrush const* const&)"
        );
        // Template parameter as a template name (real libUE4.so).
        assert_eq!(demangle_symbol("_Z1fI1AET_IiEi"), "A<int> f<A>(int)");
        assert_eq!(
            demangle_symbol("_ZN17ITypedUMGListViewIP7UObjectE17ConstructListViewI9SListView9UListViewEE10TSharedRefIT_IS1_EL7ESPMode1EEPT0_RK6TArrayIS1_17FDefaultAllocatorEbN14ESelectionMode4TypeEb18EConsumeMouseWheelb"),
            "TSharedRef<SListView<UObject*>, (ESPMode)1> ITypedUMGListView<UObject*>::ConstructListView<SListView, UListView>(UListView*, TArray<UObject*, FDefaultAllocator> const&, bool, ESelectionMode::Type, bool, EConsumeMouseWheel, bool)"
        );
        // Long template-argument lists (TStaticBlendState has 63 args).
        assert_eq!(
            demangle_symbol("_ZN15TStaticStateRHII17TStaticBlendStateIL15EColorWriteMask15EL15EBlendOperation0EL12EBlendFactor0ELS3_1ELS2_0ELS3_0ELS3_1ELS1_15ELS2_0ELS3_4ELS3_5ELS2_0ELS3_0ELS3_5ELS1_15ELS2_0ELS3_0ELS3_1ELS2_0ELS3_0ELS3_1ELS1_15ELS2_0ELS3_1ELS3_1ELS2_0ELS3_1ELS3_1ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0ELS1_15ELS2_0ELS3_1ELS3_0ELS2_0ELS3_1ELS3_0EE12TRefCountPtrI14FRHIBlendStateEPS6_E6GetRHIEv"),
            "TStaticStateRHI<TStaticBlendState<(EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)4, (EBlendFactor)5, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)5, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)0, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)1, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)1, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EColorWriteMask)15, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0, (EBlendOperation)0, (EBlendFactor)1, (EBlendFactor)0>, TRefCountPtr<FRHIBlendState>, FRHIBlendState*>::GetRHI()"
        );
    }
    #[test]
    fn c2_pack_expansion_and_construction_vtable() {
        // Construction vtable (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTC25FBSPSurfaceStaticLighting0_22FStaticLightingMapping"),
            "construction vtable for FStaticLightingMapping-in-FBSPSurfaceStaticLighting"
        );
        // Pack expansion: empty pack (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN13TBaseDelegateI14ECheckBoxStateJEE8CreateSPI15SMenuEntryBlockJEEES1_PT_N14TMemFunPtrTypeILb1ES4_FS0_DpT0_EE4TypeES8_"),
            "TBaseDelegate<ECheckBoxState> TBaseDelegate<ECheckBoxState>::CreateSP<SMenuEntryBlock>(SMenuEntryBlock*, TMemFunPtrType<true, SMenuEntryBlock, ECheckBoxState ()>::Type)"
        );
        // Pack expansion: multi-element pack with rvalue refs (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZSt11make_sharedIN3gpg28AndroidNearbyConnectionsImpl20SendMessageOperationEJSt10shared_ptrIS1_ERKSt6vectorISsSaISsEERKS5_IhSaIhEEbEES3_IT_EDpOT0_"),
            "std::shared_ptr<gpg::AndroidNearbyConnectionsImpl::SendMessageOperation> std::make_shared<gpg::AndroidNearbyConnectionsImpl::SendMessageOperation, std::shared_ptr<gpg::AndroidNearbyConnectionsImpl>, std::vector<std::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::allocator<std::basic_string<char, std::char_traits<char>, std::allocator<char> > > > const&, std::vector<unsigned char, std::allocator<unsigned char> > const&, bool>(std::shared_ptr<gpg::AndroidNearbyConnectionsImpl>&&, std::vector<std::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::allocator<std::basic_string<char, std::char_traits<char>, std::allocator<char> > > > const&, std::vector<unsigned char, std::allocator<unsigned char> > const&, bool&&)"
        );
        // Pack expansion: single type prints as `(type)...`.
        assert_eq!(
            demangle_symbol("_ZN1N1fI1AEEvFvDpT_ES_i"),
            "void N::f<A>(void ((A)...), N, int)"
        );
        // Pack expansion inside a template-id (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN3gpg23InternalizeUserCallbackIJlRKNS_18ConnectionResponseEEEENS_16InternalCallbackIJDpT_EEERKSt8functionIFvS8_IFvvEEEES8_IFvS6_EE"),
            "gpg::InternalCallback<long, gpg::ConnectionResponse const&> gpg::InternalizeUserCallback<long, gpg::ConnectionResponse const&>(std::function<void (std::function<void ()>)> const&, std::function<void (long, gpg::ConnectionResponse const&)>)"
        );
        // Reference to a pointer-to-member-function (`::*&`, real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNSt12__shared_ptrIN3gpg23MemberFunctionOperationINS0_14GamesOperationEEELN9__gnu_cxx12_Lock_policyE2EEC2ISaIS3_EJRSt10shared_ptrIS2_ERMS2_FbmEEEESt19_Sp_make_shared_tagRKT_DpOT0_"),
            "std::__shared_ptr<gpg::MemberFunctionOperation<gpg::GamesOperation>, (__gnu_cxx::_Lock_policy)2>::__shared_ptr<std::allocator<gpg::MemberFunctionOperation<gpg::GamesOperation> >, std::shared_ptr<gpg::GamesOperation>&, bool (gpg::GamesOperation::*&)(unsigned long)>(std::_Sp_make_shared_tag, std::allocator<gpg::MemberFunctionOperation<gpg::GamesOperation> > const&, std::shared_ptr<gpg::GamesOperation>&, bool (gpg::GamesOperation::*&)(unsigned long))"
        );
    }
    #[test]
    fn c2_operators_unnamed_type_and_array_template_dim() {
        // Compound-assignment operators (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNK5TDeclI14SHorizontalBoxN12RequiredArgs14T0RequiredArgsEElSERKNS0_10FArgumentsE"),
            "TDecl<SHorizontalBox, RequiredArgs::T0RequiredArgs>::operator<<=(SHorizontalBox::FArguments const&) const"
        );
        // Templated operator name is a substitution candidate (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZeqI5APawnS0_14FWeakObjectPtrEbRK14TWeakObjectPtrIT_T1_ERKS2_IT0_S4_E"),
            "bool operator==<APawn, APawn, FWeakObjectPtr>(TWeakObjectPtr<APawn, FWeakObjectPtr> const&, TWeakObjectPtr<APawn, FWeakObjectPtr> const&)"
        );
        // Unnamed type as a nested-name component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN3gpg27TurnBasedMultiplayerManager24TurnBasedMatchesResponseUt_C2EOS2_"),
            "gpg::TurnBasedMultiplayerManager::TurnBasedMatchesResponse::{unnamed type#1}::TurnBasedMatchesResponse({unnamed type#1}&&)"
        );
        // Constructor after a std substitution takes the substitution's last
        // component (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZNSsC1ERKSs"),
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string(std::basic_string<char, std::char_traits<char>, std::allocator<char> > const&)"
        );
        // C4/D4 constructor and destructor codes (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZTSZN3gpg25MessageListenerHelperImplC4EPNS_16IMessageListenerEEUllRKSsE0_"),
            "typeinfo name for gpg::MessageListenerHelperImpl::MessageListenerHelperImpl(gpg::IMessageListener*)::{lambda(long, std::basic_string<char, std::char_traits<char>, std::allocator<char> > const&)#2}"
        );
        // Array dimension from a template parameter (real libUE4.so).
        assert_eq!(
            demangle_symbol("_ZN15CsvParser_Tests8CheckRowILj1EEEbRK6TArrayIPKDs17FDefaultAllocatorERAT__K7FStringiP19FAutomationTestBase"),
            "bool CsvParser_Tests::CheckRow<1u>(TArray<char16_t const*, FDefaultAllocator> const&, FString const (&) [1u], int, FAutomationTestBase*)"
        );
    }
}
