use super::*;

pub(super) const MAX_CFG_BYTES: u64 = 0x4_0000; // 256 KiB cap for giant functions
pub(super) const MAX_CFG_INSNS: usize = 8192;
pub(super) const MAX_CFG_BLOCKS: usize = 512;
/// Largest switch table resolved (entries = bound + 1). Tables larger than
/// this are left unresolved rather than risking a bogus thousand-edge fan-out.
pub(super) const MAX_SWITCH_CASES: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTailKind {
    Fallthrough,
    UncondJump,
    CondBranch,
    IndirectJump,
    SwitchJump,
    TailCall,
    Return,
    NoreturnCall,
    Truncated,
}

impl BlockTailKind {
    pub fn label(self) -> &'static str {
        match self {
            BlockTailKind::Fallthrough => "FALL",
            BlockTailKind::UncondJump => "JUMP",
            BlockTailKind::CondBranch => "COND",
            BlockTailKind::IndirectJump => "IJUMP",
            BlockTailKind::SwitchJump => "SWITCH",
            BlockTailKind::TailCall => "TAIL",
            BlockTailKind::Return => "RET",
            BlockTailKind::NoreturnCall => "NORET",
            BlockTailKind::Truncated => "TRUNC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEdgeKind {
    Fallthrough,
    UncondJump,
    CondTrue,
    CondFalse,
    SwitchCase,
    TailCall,
}

impl CfgEdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            CfgEdgeKind::Fallthrough => "FALL",
            CfgEdgeKind::UncondJump => "JMP",
            CfgEdgeKind::CondTrue => "TRUE",
            CfgEdgeKind::CondFalse => "FALSE",
            CfgEdgeKind::SwitchCase => "SWITCH",
            CfgEdgeKind::TailCall => "TAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub id: usize,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<DecodedInsn>,
    pub tail: BlockTailKind,
}

#[derive(Debug, Clone)]
pub struct CfgEdge {
    pub from_block: usize,
    pub to_block: Option<usize>,
    pub to_va: u64,
    pub kind: CfgEdgeKind,
    pub switch_case: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct FunctionCfg {
    pub func_name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub truncated: bool,
    pub switch_tables: usize,
    /// `(br_va, default_va)` for each resolved switch: the default
    /// target is the bounds-check branch target (`cmp; b.hi default`)
    /// from the predecessor block that falls through into the switch
    /// block. The lift uses it to fill `BlockTerm::Switch::default_block`.
    pub switch_defaults: Vec<(u64, u64)>,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<CfgEdge>,
}

impl FunctionCfg {
    /// Default target VA of the switch whose `br` is at `br_va`, if the
    /// bounds-check predecessor exposes one.
    pub fn switch_default_va(&self, br_va: u64) -> Option<u64> {
        self.switch_defaults
            .iter()
            .find(|(b, _)| *b == br_va)
            .map(|(_, d)| *d)
    }
}
