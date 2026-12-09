//! Custom zero-copy ELF32 & ELF64 parser (sections, segments, symbols, PLT imports, unwind bounds).

use crate::binary::demangle::{demangle_symbol_with_scratch, DemangleScratch};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_E550;
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const SHT_REL: u32 = 9;
const SHT_RELA: u32 = 4;
const SHT_RELR: u32 = 19;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_ANDROID_RELR: u32 = 0x6FFF_FFEF;

mod dynamic;
mod eh;
mod parse;
mod plt;
mod readers;
mod reloc;
mod types;
mod unwind;

#[cfg(test)]
mod tests;

pub use readers::{read_u16, read_u32, read_u64};
pub use types::{
    demangle_raw_with_scratch, Arch, ArmMapEntry, ArmMode, DynamicInfo, ElfBinary, ElfLazyExtras,
    OWNED_SYM_FLAG, RelocTable, SectionInfo, SegmentInfo, SymbolInfo, SymbolKind, UnwindFunc,
};
pub(crate) use types::radix_sort_u64_pairs;

use dynamic::*;
use eh::*;
use readers::*;
