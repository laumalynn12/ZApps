//! Cross-block abstract dataflow engine over lazy CFGs (`FunctionCfg`).
//! Recovers indirect call targets (GOT / vtable / function pointers), ABI call arguments,
//! and incoming-pointer struct field accesses without mutating `open()` speed.

use crate::analysis::cfg::{BlockTailKind, FunctionCfg};
use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::analysis::xrefs::describe_data_target_with;
use crate::arch::DecodedInsn;
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{demangle_raw_with_scratch, read_u32, read_u64, Arch, ElfBinary};
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]

mod callsite;
mod format;
mod fp;
mod run;
mod step;
mod types;
mod vtable;

#[cfg(test)]
mod tests;

pub use run::analyze_function_dataflow;
pub use types::{AbsVal, CallSiteAnalysis, Confidence, FunctionDataflow, StructAccess};

use callsite::*;
use format::*;
use fp::*;
use step::*;
use types::*;
use vtable::*;
