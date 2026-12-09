//! Control-flow structuring via Dominators + Post-Dominators into AST nodes with goto fallback.

use crate::analysis::cfg::FunctionCfg;
use crate::decomp::ir::{BinOp, BlockTerm, Expr, LVal, LiftedBlock, Stmt};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// `For` carries two `Stmt`s plus an `Expr` (408 bytes vs `If`'s 112),
// which trips `clippy::large_enum_variant`. Boxing them would churn
// every construction/match site for a tree that is built once per
// decompile and immediately printed, so the size is accepted.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum StructuredItem {
    Label {
        block_id: usize,
        va: u64,
    },
    BlockStmts {
        /// Lifted block this statement group came from (used by the
        /// counted-loop check to prove a step belongs to the latch).
        block_id: usize,
        stmts: Vec<Stmt>,
    },
    Return {
        va: u64,
        value: Option<Expr>,
    },
    TailCall {
        va: u64,
        target_va: Option<u64>,
        target: String,
        args: Vec<Expr>,
    },
    IndirectJump {
        va: u64,
        target: Expr,
    },
    Comment {
        text: String,
    },
    Goto {
        target_block: Option<usize>,
        target_va: u64,
    },
    Break,
    Continue,
    If {
        cond: Expr,
        then_body: Vec<StructuredItem>,
        else_body: Vec<StructuredItem>,
    },
    /// `while (cond)` when `cond` is `Some`; `while (1)` when `None`
    /// (loop condition not provably the header test).
    While {
        cond: Option<Expr>,
        body: Vec<StructuredItem>,
    },
    /// `do { body } while (cond)` — the loop condition lives in the
    /// latch block, so the body runs at least once.
    DoWhile {
        cond: Expr,
        body: Vec<StructuredItem>,
    },
    /// Counted loop `for (init; cond; step) { body }` — only emitted
    /// when the induction variable, its constant init, its header
    /// comparison and its latch increment are all provably the same
    /// variable.
    For {
        init: Stmt,
        cond: Expr,
        step: Stmt,
        body: Vec<StructuredItem>,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Vec<usize>, Vec<StructuredItem>)>,
        default_body: Vec<StructuredItem>,
    },
}

#[derive(Debug)]
pub struct StructuredFunc {
    pub body: Vec<StructuredItem>,
    pub referenced_labels: BTreeSet<usize>,
}


mod branches;
mod dom;
mod loops;
mod region;
mod run;

#[cfg(test)]
mod tests;

pub use run::structure_cfg;

use dom::*;
use loops::*;
