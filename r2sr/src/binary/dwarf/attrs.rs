use super::*;

pub(super) type Attrs = Vec<(u16, u16, Val)>;

pub(super) fn get_attr<'x>(attrs: &'x Attrs, code: u16) -> Option<&'x Val> {
    attrs.iter().find(|(a, _, _)| *a == code).map(|(_, _, v)| v)
}

pub(super) fn get_form_attr<'x>(attrs: &'x Attrs, code: u16) -> Option<(u16, &'x Val)> {
    attrs
        .iter()
        .find(|(a, _, _)| *a == code)
        .map(|(_, f, v)| (*f, v))
}

pub(super) fn attr_str(attrs: &Attrs, code: u16) -> Option<String> {
    match get_attr(attrs, code) {
        Some(Val::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

pub(super) fn attr_addr(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::Addr(a)) => Some(*a),
        _ => None,
    }
}

pub(super) fn attr_data(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::Data(d)) => Some(*d),
        Some(Val::Addr(a)) => Some(*a),
        _ => None,
    }
}

pub(super) fn attr_secoff(attrs: &Attrs, code: u16) -> Option<u64> {
    match get_attr(attrs, code) {
        Some(Val::SecOff(o)) => Some(*o),
        Some(Val::Data(d)) => Some(*d),
        _ => None,
    }
}

pub(super) struct RawDie {
    // Absolute offset in .debug_info.
    pub(super) offset: u64,
    pub(super) tag: u16,
    pub(super) parent: Option<usize>,
    pub(super) attrs: Attrs,
}

pub(super) fn ref_target_offset(form: u16, val: &Val, cu_offset: u64) -> Option<u64> {
    let v = match val {
        Val::Data(d) => *d,
        Val::Addr(a) => *a,
        _ => return None,
    };
    // DW_FORM_ref_addr (0x10) is absolute; ref1/2/4/8/udata are CU-relative.
    if form == 0x10 {
        Some(v)
    } else {
        Some(cu_offset.saturating_add(v))
    }
}

/// Resolve one attribute for a DIE: the DIE's own value wins, otherwise
/// follow DW_AT_specification then DW_AT_abstract_origin recursively.
/// Returns the value and the index of the DIE that provided it.
pub(super) fn resolve_die_attr(
    dies: &[RawDie],
    by_offset: &HashMap<u64, usize>,
    start: usize,
    code: u16,
    cu_offset: u64,
) -> Option<(Val, usize)> {
    let mut idx = start;
    let mut seen = std::collections::HashSet::new();
    loop {
        if !seen.insert(idx) {
            return None;
        }
        let die = &dies[idx];
        if let Some(v) = get_attr(&die.attrs, code) {
            return Some((v.clone(), idx));
        }
        let mut next = None;
        for link in [AT_SPECIFICATION, AT_ABSTRACT_ORIGIN] {
            if let Some((form, val)) = get_form_attr(&die.attrs, link) {
                if let Some(off) = ref_target_offset(form, val, cu_offset) {
                    if let Some(&t) = by_offset.get(&off) {
                        next = Some(t);
                        break;
                    }
                }
            }
        }
        idx = next?;
    }
}

pub(super) fn qualified_name(
    dies: &[RawDie],
    by_offset: &HashMap<u64, usize>,
    source_idx: usize,
    own: &str,
    cu_offset: u64,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = dies[source_idx].parent;
    let mut seen = std::collections::HashSet::new();
    while let Some(pi) = cur {
        if !seen.insert(pi) {
            break;
        }
        let d = &dies[pi];
        if matches!(
            d.tag,
            TAG_NAMESPACE | TAG_CLASS_TYPE | TAG_STRUCTURE_TYPE | TAG_UNION_TYPE
        ) {
            if let Some((Val::Str(s), _)) = resolve_die_attr(dies, by_offset, pi, AT_NAME, cu_offset)
            {
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
        cur = d.parent;
    }
    parts.reverse();
    parts.push(own.to_string());
    parts.join("::")
}

