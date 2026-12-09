//! Structured AST-to-C pseudocode printer with width/pointer types and readable precedence.

use crate::decomp::ir::{
    extract_class_prefix, format_func_ident, var_name, BinOp, Expr, LVal, Stmt, UnaryOp, ValType,
    REG_FP, REG_LR, REG_SP, REG_ZERO,
};
use crate::decomp::prop::{ParamKind, PropResult};
use crate::decomp::structure::{StructuredFunc, StructuredItem};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;

thread_local! {
    /// Architecture register naming for the printer, set per decompile
    /// call: 0 = AArch64 (`x0`...), 1 = ARM32 (`r0`/`pc`), 2 = x86-64
    /// (`rax`...), 3 = x86-32. Thread-local because the printer's many
    /// recursive helpers take no context parameter.
    static PRINT_ARCH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Select register naming for the next `render_function` on this thread.

mod archreg;
mod ctx;
mod expr;
mod exprs;
mod locals;
mod lval;
mod raw;
mod render;
mod stmt;

#[cfg(test)]
mod tests;

pub use archreg::set_print_arch;
pub use render::render_function;

use archreg::*;
use ctx::*;
use expr::*;
use exprs::*;
use locals::*;
use lval::*;
use raw::*;
use stmt::*;
