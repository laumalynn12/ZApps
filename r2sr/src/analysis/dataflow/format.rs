use super::*;

pub(super) fn format_abs_val<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: &FStr,
    get_sym: &FSym,
    val: AbsVal,
) -> String
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    match val {
        AbsVal::Unknown => "?".to_string(),
        AbsVal::Const(c) => {
            if let Some(lbl) = resolve_va_name(data, elf, funcs, get_str, get_sym, c) {
                lbl
            } else if c <= 1024 {
                format!("{c}")
            } else {
                format!("0x{c:X}")
            }
        }
        AbsVal::Page(p) => format!("page(0x{p:X})"),
        AbsVal::Addr(va) => resolve_va_name(data, elf, funcs, get_str, get_sym, va)
            .unwrap_or_else(|| format!("0x{va:X}")),
        AbsVal::GotLoad(slot) => elf
            .lookup_got_import(data, slot)
            .map(|s| format!("{s}@got"))
            .unwrap_or_else(|| format!("got[0x{slot:X}]")),
        AbsVal::FloatConst32(bits) => format_float(f32::from_bits(bits) as f64),
        AbsVal::FloatConst64(bits) => format_float(f64::from_bits(bits)),
        AbsVal::StackOff(s) => format!("[sp{s:+}]"),
        AbsVal::ArgReg(a) => format!("arg{a}"),
        AbsVal::FieldPtr { base_arg, off } => {
            if off == 0 {
                format!("[arg{base_arg}]")
            } else {
                format!("(arg{base_arg}+0x{off:X})")
            }
        }
        AbsVal::VtableLoad {
            base_arg,
            vptr_off,
            slot_off,
        } => format!("vt(arg{base_arg}+{vptr_off:#X})[{slot_off:#X}]"),
    }
}
