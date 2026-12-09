use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignGraph {
    pub cc: i32,
    pub nbbs: i32,
    pub edges: i32,
    pub ebbs: i32,
    pub bbsum: usize,
}

impl SignGraph {
    pub(super) fn from_cfg(cfg: &FunctionCfg) -> Self {
        let nbbs = cfg.blocks.len() as i32;
        let edges = cfg.edges.len() as i32;
        let ebbs = cfg
            .edges
            .iter()
            .filter(|e| e.to_block.is_some() && e.kind != CfgEdgeKind::Fallthrough)
            .count() as i32;
        let bbsum = cfg
            .blocks
            .iter()
            .map(|b| b.end_va.saturating_sub(b.start_va) as usize)
            .sum();
        SignGraph {
            cc: (edges - nbbs + 2).max(1),
            nbbs,
            edges,
            ebbs,
            bbsum,
        }
    }

    pub(super) fn field_score(a: i64, b: i64) -> f64 {
        let max = a.max(b).max(1);
        1.0 - (a - b).abs() as f64 / max as f64
    }

    pub fn score(&self, other: &SignGraph) -> f64 {
        let mut total = 0.0;
        total += Self::field_score(self.cc as i64, other.cc as i64);
        total += Self::field_score(self.nbbs as i64, other.nbbs as i64);
        total += Self::field_score(self.edges as i64, other.edges as i64);
        total += Self::field_score(self.ebbs as i64, other.ebbs as i64);
        total += Self::field_score(self.bbsum as i64, other.bbsum as i64);
        total / 5.0
    }
}

#[derive(Debug, Clone)]
pub struct SignItem {
    pub name: String,
    pub raw_name: String,
    pub demangled: String,
    pub addr: u64,
    pub size: usize,
    pub bytes: Vec<u8>,
    pub mask: Vec<u8>,
    pub graph: SignGraph,
    pub bbhash: String,
    pub refs: Vec<String>,
    pub xrefs: Vec<String>,
    pub collisions: Vec<String>,
}

impl SignItem {
    pub fn masked_hash(&self) -> [u8; 32] {
        sha256_masked(&self.bytes, &self.mask)
    }

    pub fn masked_equal(&self, other: &SignItem) -> bool {
        if self.bytes.len() != other.bytes.len() {
            return false;
        }
        for i in 0..self.bytes.len() {
            let m = self.mask[i] & other.mask[i];
            if self.bytes[i] & m != other.bytes[i] & m {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct SignOptions {
    pub min_size: usize,
    pub named_only: bool,
    pub include_refs: bool,
}

impl Default for SignOptions {
    pub(super) fn default() -> Self {
        SignOptions {
            min_size: 16,
            named_only: true,
            include_refs: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignMatch {
    pub name: String,
    pub addr: u64,
    pub score: f64,
    pub bytes_score: f64,
    pub graph_score: f64,
}

