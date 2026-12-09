//! Lazy per-function Control-Flow Graph (CFG) and switch/jump-table resolver.

use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{read_u16, read_u32, read_u64, Arch, ArmMode, ElfBinary};
use std::collections::{BTreeMap, BTreeSet, VecDeque};


mod helpers;
mod run;
mod switch;
mod types;

#[cfg(test)]
mod tests;

pub use run::build_function_cfg;
pub use types::{BasicBlock, BlockTailKind, CfgEdge, CfgEdgeKind, FunctionCfg};

use helpers::*;
use switch::*;
use types::*;
