use super::*;

#[derive(Debug, Clone)]
pub struct XrefRecord {
    pub site_va: u64,
    pub target_va: u64,
    pub label: String,
    pub op: String,
    pub kind: &'static str,
}

#[derive(Debug, Clone)]
pub struct FunctionFlow {
    pub func_name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub callees: Vec<XrefRecord>,
    pub data_refs: Vec<XrefRecord>,
}

pub(super) const MAX_XREF_HITS: usize = 500;
/// ADRP+use window in instructions. Raised from 16 to 64 : a
/// real ADRP at 0x2E6FD8C in libUE4.so is first used 17 instructions later,
/// and hoisted table bases have been seen up to ~260 instructions away. The
/// parallel-chunk warmup and the prefilter expiry below both read this same
/// constant, so they rise together with it by construction.
pub const ADRP_WINDOW_INSNS: usize = 64;

