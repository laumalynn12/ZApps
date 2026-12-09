use super::*;


/// Append `const` / `volatile` / `restrict` / ref-qualifier to a demangled
/// (member) function name.
pub(super) fn append_name_quals(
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
pub(super) fn paren_operand(s: String, kind: ExprKind) -> String {
    if kind.needs_parens() {
        format!("({s})")
    } else {
        s
    }
}

/// True when `s` looks like a function type `{ret} ({args})` (optionally
/// ` const`-qualified), as produced by the `F` branch.
pub(super) fn is_function_type(s: &str) -> bool {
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
pub(super) fn template_id_name(t: &str) -> Option<&str> {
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
pub(super) fn last_name_component(s: &str) -> &str {
    let base = s.split('<').next().unwrap_or(s);
    base.rsplit("::").next().unwrap_or(base)
}

/// Join a template name and its `<...>` arguments, inserting a space when
/// the name ends with `<` so an operator like `<<` does not run into the
/// argument bracket (`operator<< <int>`, but `operator>><int>` and
/// `operator<=<int>` take no space).
pub(super) fn join_template_args(name: &str, targs: &str) -> String {
    if name.ends_with('<') {
        format!("{name} {targs}")
    } else {
        format!("{name}{targs}")
    }
}

/// Index of the `(` matching the final `)` of `s` (the parameter list of a
/// function type), or `None` if `s` does not end with a balanced `)`.
pub(super) fn matching_open_paren(s: &str) -> Option<usize> {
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
pub(super) fn split_function_pointer(ret: &str) -> Option<(String, String, String)> {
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
pub(super) fn format_function_type(ret: &str, params: &[String]) -> String {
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

pub(super) fn declarator_paren(head: &str) -> Option<usize> {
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
    // Member-pointer declarator (`(Class::*)`, `(Class::*&)`,...): the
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
pub(super) fn top_level_array_bracket(s: &str) -> Option<usize> {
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
/// template arguments (`TPairInitializer<char16_t const (&) [15],...>` is
/// not a reference type, even though it contains `(&) [15]`).
pub(super) fn angle_depth_at(s: &str, pos: usize) -> i32 {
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
pub(super) fn top_level_declarator(s: &str) -> Option<&str> {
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
pub(super) fn is_reference_type(s: &str) -> bool {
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
pub(super) fn apply_qualifier(t: &str, q: u8) -> String {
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
pub(super) fn wrap_type(inner: &str, kind: WrapKind) -> String {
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
