//! Stateful mmap-backed RE analysis session with windowed TSV serialization.

use crate::analysis::cfg::{build_function_cfg, FunctionCfg};
use crate::analysis::dataflow::analyze_function_dataflow;
use crate::analysis::functions::{
    discover_functions, discover_layer1_functions, find_containing_function, FunctionEntry,
};
use crate::analysis::strings::{scan_strings, StringEncoding, StringEntry};
use crate::analysis::xrefs::{
    describe_data_target_with, find_xrefs_to, inspect_function_flow_with, step_adrp_state,
    ArmPicState,
};
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::demangle::DemangleScratch;
use crate::binary::dwarf::{DwarfInfo, DwarfSections};
use crate::binary::elf::{
    demangle_raw_with_scratch, Arch, ArmMode, ElfBinary, SymbolInfo, SymbolKind,
};
use memmap2::{Mmap, MmapOptions};
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write;
use std::fs::File;
use std::io::BufWriter;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

const DECOMP_CACHE_CAP: usize = 32;
const CFG_CACHE_CAP: usize = 16;

/// Builds the symbol VA index: `(va, priority-packed symbol idx)` sorted
/// by VA (ties broken by kind priority: Export < Local < PltStub <
/// Import). Sorted with the linear-time radix sort (see
/// `radix_sort_u64_pairs`): the comparison sort cost ~20 ms here on
/// libUE4.so. Extracted so the index can be built lazily on first use
/// instead of inside open().
fn build_symbol_va_index(syms: &[SymbolInfo]) -> Vec<(u64, u32)> {
    const SYM_IDX_MASK: u32 = (1u32 << 30) - 1;
    let mut pairs: Vec<(u64, u64)> = Vec::with_capacity(syms.len());
    for (i, sym) in syms.iter().enumerate() {
        if sym.va != 0 && (i as u32) <= SYM_IDX_MASK {
            let inv_prio: u32 = match sym.kind {
                SymbolKind::Export => 0,
                SymbolKind::Local => 1,
                SymbolKind::PltStub => 2,
                SymbolKind::Import => 3,
            };
            pairs.push((sym.va, ((inv_prio << 30) | (i as u32)) as u64));
        }
    }
    crate::binary::elf::radix_sort_u64_pairs(&mut pairs);
    pairs
        .into_iter()
        .map(|(va, packed)| (va, packed as u32))
        .collect()
}

/// Key for the decompiled-output cache: (function VA, include address
/// comments, max instructions).
type DecompCacheKey = (u64, bool, usize);


mod functions;
mod inspect;
mod lookup;
mod open;
mod searchutil;
mod summary;
mod symbols;
mod types;

#[cfg(test)]
mod tests;

pub use types::AnalysisSession;

use searchutil::*;
