use super::*;


/// Destination FP register of an unhandled FP-arithmetic instruction
/// (`fadd s0,...`, `fcvt d2,...`,...), parsed from the operand string.
/// `fcmp`/`fccmp` write no register and are excluded, as is `fmov`
/// (handled structurally above). Used to invalidate stale float values.
pub(super) fn fp_arith_dest(insn: &DecodedInsn) -> Option<usize> {
    const FP_WRITERS: &[&str] = &[
        "fadd", "fsub", "fmul", "fdiv", "fneg", "fabs", "fcvt", "fcvtzs", "fcvtzu", "fcvtns",
        "fcvtnu", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtas", "fcvtau", "scvtf", "ucvtf",
        "fcsel", "fmadd", "fmsub", "fnmadd", "fnmsub", "fmax", "fmin", "fmaxnm", "fminnm",
        "frinta", "frinti", "frintm", "frintn", "frintp", "frintx", "frintz", "fsqrt", "frecpe",
        "frsqrte", "frecps", "frsqrts", "fmov",
    ];
    if !FP_WRITERS.contains(&insn.mnemonic.as_str()) {
        return None;
    }
    let first = insn.operands.split(',').next()?.trim();
    let num = first
        .strip_prefix('s')
        .or_else(|| first.strip_prefix('d'))
        .or_else(|| first.strip_prefix('q'))
        .or_else(|| first.strip_prefix('h'))
        .or_else(|| first.strip_prefix('b'))?;
    num.parse::<usize>().ok()
}

/// Raw float bits at a known file address (for `ldr sN/dN` from a resolved
/// address): the value is the float stored there, not a pointer, so it must
/// not go through `resolve_slot_load`.
pub(super) fn read_fp_bits(data: &[u8], elf: &ElfBinary, slot_va: u64, width_bytes: u8) -> AbsVal {
    let Some(off) = elf.va_to_offset(slot_va) else {
        return AbsVal::Unknown;
    };
    if width_bytes == 4 {
        read_u32(data, off, elf.is_le)
            .map(AbsVal::FloatConst32)
            .unwrap_or(AbsVal::Unknown)
    } else {
        read_u64(data, off, elf.is_le)
            .map(AbsVal::FloatConst64)
            .unwrap_or(AbsVal::Unknown)
    }
}

pub(super) fn resolve_slot_load(data: &[u8], elf: &ElfBinary, slot_va: u64) -> AbsVal {
    if elf.lookup_got_import(data, slot_va).is_some() {
        return AbsVal::GotLoad(slot_va);
    }
    // `.data.rel.ro` slots read as 0 in the file: the real pointer is the
    // `R_AARCH64_RELATIVE` addend, so consult the relocation table BEFORE
    // reading raw bytes (a raw 0 used to end the chain here).
    if let Some(v) = elf.relocs(data).relocated_value(slot_va) {
        if elf.va_to_offset(v).is_some() {
            return AbsVal::Addr(v);
        }
        return AbsVal::Const(v);
    }
    if let Some(off) = elf.va_to_offset(slot_va) {
        let ptr = if elf.is_64 {
            read_u64(data, off, elf.is_le).unwrap_or(0)
        } else {
            read_u32(data, off, elf.is_le).unwrap_or(0) as u64
        };
        if ptr != 0 && elf.va_to_offset(ptr).is_some() {
            return AbsVal::Addr(ptr);
        }
    }
    AbsVal::Unknown
}

#[allow(clippy::too_many_arguments)]
/// GP argument-register count implied by a demangled callee label:
/// parameter count plus `this` for methods. `None` when the label
/// carries no parseable signature (hex address, heuristic label).
pub(super) fn demangled_param_cap(label: &str) -> Option<usize> {
    let open = label.find('(')?;
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in label[open..].char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let inner = label[open + 1..close].trim();
    let mut count = 0usize;
    if !inner.is_empty() && inner != "void" {
        let mut d = 0i32;
        count = 1;
        for c in inner.chars() {
            match c {
                '<' | '(' => d += 1,
                '>' | ')' => d -= 1,
                ',' if d == 0 => count += 1,
                _ => {}
            }
        }
    }
    if label[..open].contains("::") {
        count += 1;
    }
    Some(count)
}
