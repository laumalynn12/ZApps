use super::*;

pub const SYNTHETIC_SYM: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionSource {
    Symbol,
    Plt,
    Unwind,
    CallTarget,
    Prologue,
}

impl FunctionSource {
    pub fn label(self) -> &'static str {
        match self {
            FunctionSource::Symbol => "SYM",
            FunctionSource::Plt => "PLT",
            FunctionSource::Unwind => "UNW",
            FunctionSource::CallTarget => "SUB",
            FunctionSource::Prologue => "PRO",
        }
    }

    pub(super) fn priority(self) -> u8 {
        match self {
            FunctionSource::Symbol => 5,
            FunctionSource::Plt => 4,
            FunctionSource::Unwind => 3,
            FunctionSource::CallTarget => 2,
            FunctionSource::Prologue => 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FunctionEntry {
    pub va: u64,
    pub size: u64,
    pub sym_idx: u32,
    pub source: FunctionSource,
    pub is_named: bool,
}

impl FunctionEntry {
    #[inline]
    pub fn raw_bytes<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Option<&'a [u8]> {
        if self.sym_idx == SYNTHETIC_SYM {
            None
        } else {
            elf.symbols
                .get(self.sym_idx as usize)
                .map(|s| elf.sym_raw_bytes(data, s))
        }
    }

    pub fn raw_name<'a>(&self, data: &'a [u8], elf: &'a ElfBinary) -> Option<Cow<'a, str>> {
        if self.sym_idx == SYNTHETIC_SYM {
            None
        } else {
            elf.symbols
                .get(self.sym_idx as usize)
                .map(|s| elf.sym_raw_name(data, s))
        }
    }

    pub fn display_name(
        &self,
        data: &[u8],
        elf: &ElfBinary,
        scratch: &mut DemangleScratch,
    ) -> String {
        if let Some(raw) = self.raw_name(data, elf) {
            match raw {
                Cow::Borrowed(s) => demangle_raw_with_scratch(s, scratch).into_owned(),
                Cow::Owned(s) => demangle_raw_with_scratch(&s, scratch).into_owned(),
            }
        } else {
            format!("sub_{:X}", self.va)
        }
    }

    pub fn name_cow<'a>(
        &'a self,
        data: &'a [u8],
        elf: &'a ElfBinary,
        scratch: &mut DemangleScratch,
    ) -> Cow<'a, str> {
        if let Some(raw) = self.raw_name(data, elf) {
            match raw {
                Cow::Borrowed(s) => demangle_raw_with_scratch(s, scratch),
                Cow::Owned(s) => Cow::Owned(demangle_raw_with_scratch(&s, scratch).into_owned()),
            }
        } else {
            Cow::Owned(format!("sub_{:X}", self.va))
        }
    }
}
