use super::*;

pub fn arch_fallback_step(arch: Arch, thumb: bool) -> usize {
    match arch {
        Arch::AArch64
        | Arch::Mips32
        | Arch::Mips64
        | Arch::Ppc32
        | Arch::Ppc64
        | Arch::Sparc
        | Arch::Sparc64 => 4,
        Arch::Arm => {
            if thumb {
                2
            } else {
                4
            }
        }
        Arch::RiscV32 | Arch::RiscV64 | Arch::SuperH | Arch::SystemZ | Arch::M68k => 2,
        Arch::X86 | Arch::X86_64 => 1,
        Arch::Bpf => 8,
        Arch::Unknown(_) => 4,
    }
}

pub(super) fn format_raw_directive(
    slice: &[u8],
    is_le: bool,
    is_code_fallback: bool,
) -> (&'static str, String) {
    match slice.len() {
        8 => {
            let v = if is_le {
                u64::from_le_bytes(slice[..8].try_into().unwrap())
            } else {
                u64::from_be_bytes(slice[..8].try_into().unwrap())
            };
            (".quad", format!("0x{v:016X}"))
        }
        4 => {
            let v = if is_le {
                u32::from_le_bytes(slice[..4].try_into().unwrap())
            } else {
                u32::from_be_bytes(slice[..4].try_into().unwrap())
            };
            let mnem = if is_code_fallback { ".inst" } else { ".word" };
            (mnem, format!("0x{v:08X}"))
        }
        2 => {
            let v = if is_le {
                u16::from_le_bytes([slice[0], slice[1]])
            } else {
                u16::from_be_bytes([slice[0], slice[1]])
            };
            let mnem = if is_code_fallback { ".hword" } else { ".short" };
            (mnem, format!("0x{v:04X}"))
        }
        _ => {
            let b = slice.first().copied().unwrap_or(0);
            (".byte", format!("0x{b:02X}"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EngineKey {
    arch: Arch,
    is_le: bool,
    thumb: bool,
    detail: bool,
}

thread_local! {
    static ENGINE_CACHE: RefCell<HashMap<EngineKey, Option<Rc<Capstone>>>> =
        RefCell::new(HashMap::new());
}

pub(super) fn build_capstone(key: EngineKey) -> Option<Capstone> {
    let endian = if key.is_le {
        Endian::Little
    } else {
        Endian::Big
    };
    let res = match key.arch {
        Arch::AArch64 => Capstone::new_raw(CsArch::ARM64, CsMode::Arm, NO_EXTRA_MODE, Some(endian)),
        Arch::Arm => {
            let mode = if key.thumb {
                CsMode::Thumb
            } else {
                CsMode::Arm
            };
            Capstone::new_raw(CsArch::ARM, mode, [ExtraMode::V8].into_iter(), Some(endian))
        }
        Arch::X86 => Capstone::new_raw(
            CsArch::X86,
            CsMode::Mode32,
            NO_EXTRA_MODE,
            Some(Endian::Little),
        ),
        Arch::X86_64 => Capstone::new_raw(
            CsArch::X86,
            CsMode::Mode64,
            NO_EXTRA_MODE,
            Some(Endian::Little),
        ),
        Arch::Mips32 => {
            Capstone::new_raw(CsArch::MIPS, CsMode::Mips32, NO_EXTRA_MODE, Some(endian))
        }
        Arch::Mips64 => {
            Capstone::new_raw(CsArch::MIPS, CsMode::Mips64, NO_EXTRA_MODE, Some(endian))
        }
        Arch::Ppc32 => Capstone::new_raw(CsArch::PPC, CsMode::Mode32, NO_EXTRA_MODE, Some(endian)),
        Arch::Ppc64 => Capstone::new_raw(CsArch::PPC, CsMode::Mode64, NO_EXTRA_MODE, Some(endian)),
        Arch::RiscV32 => Capstone::new_raw(
            CsArch::RISCV,
            CsMode::RiscV32,
            [ExtraMode::RiscVC].into_iter(),
            Some(endian),
        ),
        Arch::RiscV64 => Capstone::new_raw(
            CsArch::RISCV,
            CsMode::RiscV64,
            [ExtraMode::RiscVC].into_iter(),
            Some(endian),
        ),
        Arch::Sparc => Capstone::new_raw(
            CsArch::SPARC,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::Sparc64 => {
            Capstone::new_raw(CsArch::SPARC, CsMode::V9, NO_EXTRA_MODE, Some(Endian::Big))
        }
        Arch::SystemZ => Capstone::new_raw(
            CsArch::SYSZ,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::SuperH => Capstone::new_raw(CsArch::SH, CsMode::Sh4a, NO_EXTRA_MODE, Some(endian)),
        Arch::M68k => Capstone::new_raw(
            CsArch::M68K,
            CsMode::M68k040,
            NO_EXTRA_MODE,
            Some(Endian::Big),
        ),
        Arch::Bpf => Capstone::new_raw(CsArch::BPF, CsMode::Ebpf, NO_EXTRA_MODE, Some(endian)),
        Arch::Unknown(_) => return None,
    };

    let mut cs = res.ok()?;
    cs.set_detail(key.detail).ok()?;
    Some(cs)
}

pub(super) fn with_engine_opt<R>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    detail: bool,
    f: impl FnOnce(Option<&Capstone>) -> R,
) -> R {
    let key = EngineKey {
        arch,
        is_le,
        thumb: thumb && arch == Arch::Arm,
        detail,
    };
    let cs = ENGINE_CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        map.entry(key)
            .or_insert_with(|| build_capstone(key).map(Rc::new));
        map.get(&key).and_then(|opt| opt.as_ref().cloned())
    });
    f(cs.as_deref())
}

pub(super) fn with_engine<R>(
    arch: Arch,
    is_le: bool,
    thumb: bool,
    f: impl FnOnce(Option<&Capstone>) -> R,
) -> R {
    with_engine_opt(arch, is_le, thumb, true, f)
}
