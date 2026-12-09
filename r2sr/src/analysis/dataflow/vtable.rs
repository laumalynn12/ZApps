use super::*;

/// Used to resolve virtual calls through the object's own vptr: the static
/// type of `this` is the containing class, so its vptr is that class's
/// `_ZTV` (a derived-class object may override the slot, which is why such
/// resolutions are reported as `Resolved`, never `Exact`).
pub(super) fn vtable_va_for_this(data: &[u8], elf: &ElfBinary, func_name: &str) -> Option<u64> {
    let class = func_name.split("::").next()?;
    if class.is_empty() || class.starts_with("sub_") {
        return None;
    }
    // Cached once-per-binary map over the `_ZTV*` symbols (see
    // `ElfBinary::vtable_va_for_class`); the old linear scan + demangle
    // fallback cost ~28 ms per call for vtable-less classes.
    elf.vtable_va_for_class(data, class)
}

#[allow(clippy::too_many_arguments)]
/// Vtable VA per argument register, for resolving virtual calls on
/// non-`this` parameters (`a2->TakeDamage(...)`) whose class is known
/// from the demangled signature (`ActorEnteredVolume(AActor*)`).
/// Slot 0 is the `this` vtable already computed by the caller; for
/// free functions parameters map directly onto argument registers.
pub(super) fn arg_vtables_for_function(
    data: &[u8],
    elf: &ElfBinary,
    func_name: &str,
    this_vtable: Option<u64>,
) -> Vec<Option<u64>> {
    let mut out = vec![None; 8];
    out[0] = this_vtable;
    let Some(open) = func_name.find('(') else {
        return out;
    };
    let Some(close) = func_name.rfind(')') else {
        return out;
    };
    if close <= open {
        return out;
    }
    let params_str = &func_name[open + 1..close];
    if params_str.trim().is_empty() || params_str.trim() == "void" {
        return out;
    }
    // Split on top-level commas (angle/paren aware for templates).
    let mut params: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in params_str.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth -= 1,
            ',' if depth == 0 => {
                params.push(params_str[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(params_str[start..].trim().to_string());
    let is_method = func_name[..open].contains("::");
    for (i, p) in params.iter().enumerate() {
        let arg = if is_method { i + 1 } else { i };
        if arg == 0 || arg >= out.len() {
            continue;
        }
        let ty = p
            .trim()
            .trim_start_matches("const ")
            .trim_end_matches(['*', '&'])
            .trim()
            .trim_start_matches("const ")
            .trim_end_matches(['*', '&'])
            .trim();
        // Try the full type text, then strip namespace prefixes.
        let mut cand = ty;
        loop {
            if let Some(z) = elf.vtable_va_for_class(data, cand) {
                out[arg] = Some(z);
                break;
            }
            match cand.rfind("::") {
                Some(pos) => cand = &cand[pos + 2..],
                None => break,
            }
        }
    }
    out
}
