//! Fast prefiltered & Capstone-backed Xref scanner (Called By / Xrefs To) and per-function flow analyzer.

use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::arch::{
    decode_instruction_ex, fast_a64_adr, fast_a64_adrp, fast_a64_branch_target, scan_instructions,
    DecodedInsn,
};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{demangle_raw_with_scratch, read_u32, read_u64, Arch, ArmMode, ElfBinary};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};


mod adrp;
mod find;
mod scan;
mod types;

#[cfg(test)]
mod tests;

pub use adrp::{step_adrp_state, ArmPicState};
pub use find::{
    describe_data_target, describe_data_target_with, find_xrefs_to, inspect_function_flow,
    inspect_function_flow_with,
};
pub use types::{FunctionFlow, XrefRecord, ADRP_WINDOW_INSNS};

use adrp::*;
use scan::*;
use types::*;
