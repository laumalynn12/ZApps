//! Versioned SSA-lite propagation, constant/idiom folding, pointer/width inference, and liveness DSE.

use crate::analysis::cfg::FunctionCfg;
use crate::binary::elf::Arch;
use crate::decomp::ir::{
    fp_reg_name, fp_var_reg, is_stack_var_id, mark_ptr_base_arg, parse_fp_reg_name, ArgUsage,
    BinOp, BlockTerm, Expr, LVal, LiftedBlock, Stmt, UnaryOp, ValType, MAX_EXPR_DEPTH,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ParamKind {
    Int32,
    UInt32,
    Int64,
    Ptr,
    F32,
    F64,
}

pub struct PropResult {
    pub param_count: usize,
    pub param_kinds: [ParamKind; 8],
    pub returns_value: bool,
    pub var_types: HashMap<u32, ValType>,
    pub single_def_vars: HashSet<u32>,
}

mod fold;
mod idioms;
mod params;
mod propagate;
mod ssa;
mod trim;
mod use_def;

#[cfg(test)]
mod tests;

pub use propagate::propagate_function;

use fold::*;
use idioms::*;
use params::*;
use ssa::*;
use trim::*;
use use_def::*;
