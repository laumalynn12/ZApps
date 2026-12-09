use super::*;

pub fn set_print_arch(code: u8) {
    PRINT_ARCH.with(|c| c.set(code));
}

pub(super) fn print_arch() -> u8 {
    PRINT_ARCH.with(|c| c.get())
}

pub(super) fn x86_reg_name(r: u8, bits: u8) -> String {
    match bits {
        32 => match r {
            0 => "eax".to_string(),
            1 => "ecx".to_string(),
            2 => "edx".to_string(),
            3 => "ebx".to_string(),
            5 => "ebp".to_string(),
            6 => "esi".to_string(),
            7 => "edi".to_string(),
            _ => format!("r{r}d"),
        },
        16 => match r {
            0 => "ax".to_string(),
            1 => "cx".to_string(),
            2 => "dx".to_string(),
            3 => "bx".to_string(),
            5 => "bp".to_string(),
            6 => "si".to_string(),
            7 => "di".to_string(),
            _ => format!("r{r}w"),
        },
        8 => match r {
            0 => "al".to_string(),
            1 => "cl".to_string(),
            2 => "dl".to_string(),
            3 => "bl".to_string(),
            5 => "bpl".to_string(),
            6 => "sil".to_string(),
            7 => "dil".to_string(),
            _ => format!("r{r}b"),
        },
        _ => match r {
            0 => "rax".to_string(),
            1 => "rcx".to_string(),
            2 => "rdx".to_string(),
            3 => "rbx".to_string(),
            5 => "rbp".to_string(),
            6 => "rsi".to_string(),
            7 => "rdi".to_string(),
            _ => format!("r{r}"),
        },
    }
}

pub(super) const MAX_PRINT_DEPTH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NumStyle {
    Auto,
    Decimal,
    HexMaskOrAddr,
}

