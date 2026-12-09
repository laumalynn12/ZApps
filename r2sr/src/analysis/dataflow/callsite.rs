use super::*;

pub(super) fn build_call_site<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    block_id: usize,
    insn: &DecodedInsn,
    state: &AbsState,
    get_str: &FStr,
    get_sym: &FSym,
    this_vtable: Option<u64>,
    arg_vtables: &[Option<u64>],
) -> CallSiteAnalysis
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let mut scratch = DemangleScratch::default();
    let (target_va, target_label, is_indirect, confidence) = if let Some(bt) = insn.branch_target {
        let norm = if elf.arch == Arch::Arm { bt & !1 } else { bt };
        let lbl = get_sym(norm)
            .map(|s| s.into_owned())
            .or_else(|| elf.plt_by_va.get(&bt).cloned())
            .or_else(|| elf.plt_by_va.get(&norm).cloned())
            .or_else(|| {
                find_containing_function(funcs, norm)
                    .filter(|f| f.va == norm)
                    .map(|f| f.display_name(data, elf, &mut scratch))
            })
            .unwrap_or_else(|| format!("sub_{norm:X}"));
        (Some(bt), lbl, false, Confidence::Exact)
    } else if let Some(lit) = insn.literal_va {
        if let Some(imp) = elf.lookup_got_import(data, lit) {
            let dem = demangle_raw_with_scratch(&imp, &mut scratch);
            (Some(lit), format!("{dem}@got"), true, Confidence::Resolved)
        } else {
            (
                Some(lit),
                format!("[0x{lit:X}]"),
                true,
                Confidence::Heuristic,
            )
        }
    } else if let Some(reg_idx) = insn.indirect_reg {
        let v = state.regs[(reg_idx & 31) as usize];
        match v {
            AbsVal::GotLoad(slot) => {
                if let Some(imp) = elf.lookup_got_import(data, slot) {
                    let dem = demangle_raw_with_scratch(&imp, &mut scratch);
                    (Some(slot), format!("{dem}@got"), true, Confidence::Resolved)
                } else {
                    (
                        Some(slot),
                        format!("got[0x{slot:X}]"),
                        true,
                        Confidence::Heuristic,
                    )
                }
            }
            AbsVal::Addr(va) => {
                let lbl = resolve_va_name(data, elf, funcs, get_str, get_sym, va)
                    .unwrap_or_else(|| format!("0x{va:X}"));
                (Some(va), lbl, true, Confidence::Resolved)
            }
            AbsVal::VtableLoad {
                base_arg,
                vptr_off,
                slot_off,
            } => {
                // A virtual call through an object's own vptr: the
                // object's static type is either the containing class
                // (`this`) or a parameter class from the demangled
                // signature, so the vptr is that class's `_ZTV` and the
                // slot resolves through the RELATIVE relocations (whose
                // addends are the only copy of the values — the raw
                // `.data.rel.ro` qwords are 0).
                let zvt = if vptr_off == 0 {
                    if base_arg == 0 {
                        this_vtable
                    } else {
                        arg_vtables.get(base_arg as usize).copied().flatten()
                    }
                } else {
                    None
                };
                let resolved = zvt.and_then(|zvt| {
                    // `_ZTV` symbols point at the vtable header
                    // (offset-to-top + RTTI, 0x10 bytes); object
                    // vptrs address the first function slot, and
                    // `slot_off` is measured from the vptr.
                    let slot_va = zvt.wrapping_add(slot_off as u64).wrapping_add(0x10);
                    elf.relocs(data).relocated_value(slot_va)
                });
                if let Some(target) = resolved {
                    let lbl = resolve_va_name(data, elf, funcs, get_str, get_sym, target)
                        .unwrap_or_else(|| format!("0x{target:X}"));
                    (Some(target), lbl, true, Confidence::Resolved)
                } else {
                    let lbl = if vptr_off == 0 {
                        format!("vcall arg{base_arg}->vtable[+0x{slot_off:X}]")
                    } else {
                        format!("vcall (arg{base_arg}+0x{vptr_off:X})->vtable[+0x{slot_off:X}]")
                    };
                    (None, lbl, true, Confidence::Heuristic)
                }
            }
            AbsVal::FieldPtr { base_arg, off } => (
                None,
                format!("fptr(arg{base_arg}+0x{off:X})"),
                true,
                Confidence::Heuristic,
            ),
            AbsVal::ArgReg(a) => (None, format!("arg{a}()"), true, Confidence::Heuristic),
            _ => (
                None,
                format!("indirect({})", insn.operands),
                true,
                Confidence::Heuristic,
            ),
        }
    } else {
        (
            None,
            format!("indirect({})", insn.operands),
            true,
            Confidence::Heuristic,
        )
    };

    let arg_regs: &[u8] = match elf.arch {
        Arch::AArch64 => &[0, 1, 2, 3, 4, 5, 6, 7],
        Arch::Arm => &[0, 1, 2, 3],
        Arch::X86_64 => &[7, 6, 2, 1, 8, 9],
        _ => &[],
    };
    let mut args = Vec::new();
    let mut args_prepared = Vec::new();
    for (slot_i, &r) in arg_regs.iter().enumerate() {
        // The register holding an indirect call target is the callee
        // address, not an argument.
        if insn.indirect_reg == Some(r) {
            continue;
        }
        let val = state.regs[r as usize];
        if val != AbsVal::Unknown {
            let txt = format_abs_val(data, elf, funcs, get_str, get_sym, val);
            let rname = arg_reg_label(elf.arch, slot_i, r);
            args.push(format!("{rname}={txt}"));
            args_prepared.push(state.is_prepared(r as usize));
        } else if state.written_gpr & (1u32 << r) != 0 {
            // Written by this function but not statically known (e.g.
            // loaded in both arms of a branch with different values):
            // still emit the slot so the register flow into the call
            // survives lifting instead of dropping the argument.
            let rname = arg_reg_label(elf.arch, slot_i, r);
            args.push(format!("{rname}=?"));
            args_prepared.push(true);
        }
    }
    // Cap recorded GP arguments at the callee's demangled parameter
    // count: entry-passthrough values in registers beyond the
    // signature are not arguments, and recording them inflates the
    // caller's inferred parameter list.
    if target_va.is_some() {
        if let Some(cap) = demangled_param_cap(&target_label) {
            args.truncate(cap);
            args_prepared.truncate(cap);
        }
    }
    if elf.arch == Arch::AArch64 {
        for i in 0..8u8 {
            let val = state.fp_regs[i as usize];
            if val != AbsVal::Unknown {
                let txt = format_abs_val(data, elf, funcs, get_str, get_sym, val);
                let rname = match val {
                    AbsVal::FloatConst32(_) => format!("s{i}"),
                    AbsVal::FloatConst64(_) => format!("d{i}"),
                    _ => format!("v{i}"),
                };
                args.push(format!("{rname}={txt}"));
                args_prepared.push(state.is_fp_prepared(i as usize));
            } else if state.written_fp & (1u32 << i) != 0 {
                // Written by this function but not statically known:
                // emit a placeholder slot (see the GPR analogue).
                args.push(format!("s{i}=?"));
                args_prepared.push(true);
            }
        }
    }

    CallSiteAnalysis {
        site_va: insn.va,
        block_id,
        mnemonic: insn.mnemonic.clone(),
        target_va,
        target_label,
        is_indirect,
        confidence,
        args,
        args_prepared,
    }
}

pub(super) fn arg_reg_label(arch: Arch, arg_pos: usize, reg_idx: u8) -> &'static str {
    match arch {
        Arch::AArch64 => match reg_idx {
            0 => "x0",
            1 => "x1",
            2 => "x2",
            3 => "x3",
            4 => "x4",
            5 => "x5",
            6 => "x6",
            7 => "x7",
            _ => "xn",
        },
        Arch::Arm => match reg_idx {
            0 => "r0",
            1 => "r1",
            2 => "r2",
            3 => "r3",
            _ => "rn",
        },
        Arch::X86_64 => match arg_pos {
            0 => "rdi",
            1 => "rsi",
            2 => "rdx",
            3 => "rcx",
            4 => "r8",
            5 => "r9",
            _ => "reg",
        },
        _ => "arg",
    }
}

pub(super) fn resolve_va_name<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: &FStr,
    get_sym: &FSym,
    va: u64,
) -> Option<String>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    // VA 0 is the null pointer / the ELF header page (the first PT_LOAD
    // covers it, so it looks "mappable"): it is never a real symbol,
    // string, or function, and resolving it follows the header bytes as
    // a bogus pointer (e.g. Const(0) once formatted as "strtod").
    if va == 0 {
        return None;
    }
    if let Some(desc) = describe_data_target_with(data, elf, get_str, get_sym, va) {
        return Some(desc);
    }
    let norm = if elf.arch == Arch::Arm { va & !1 } else { va };
    find_containing_function(funcs, norm)
        .filter(|f| f.va == norm)
        .map(|f| {
            let mut scratch = DemangleScratch::default();
            f.display_name(data, elf, &mut scratch)
        })
}

/// Formats a float argument value: integral values keep one decimal so
/// they still read as floats (`1.0`, not `1`).
pub(super) fn format_float(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 9_007_199_254_740_992.0 {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}
