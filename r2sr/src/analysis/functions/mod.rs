//! 3-layer ELF function discovery (symbols/PLT, unwind tables, call targets & prologues).

use crate::arch::{decode_instruction_ex, is_prologue_bytes, scan_raw_insns};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{
    demangle_raw_with_scratch, radix_sort_u64_pairs, read_u16, read_u32, Arch, ElfBinary,
    SymbolKind,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};


mod discover;
mod prologue;
mod types;

#[cfg(test)]
mod tests;

pub use discover::{discover_functions, discover_layer1_functions};
pub use prologue::find_containing_function;
pub use types::{FunctionEntry, FunctionSource, SYNTHETIC_SYM};

use prologue::*;
