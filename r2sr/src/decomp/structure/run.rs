use super::*;

pub fn structure_cfg(cfg: &FunctionCfg, blocks: &[LiftedBlock]) -> StructuredFunc {
    let n = blocks.len();
    if n == 0 {
        return StructuredFunc {
            body: vec![StructuredItem::Comment {
                text: "empty function".to_string(),
            }],
            referenced_labels: BTreeSet::new(),
        };
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if e.from_block < n && tb < n {
                if !succs[e.from_block].contains(&tb) {
                    succs[e.from_block].push(tb);
                }
                if !preds[tb].contains(&e.from_block) {
                    preds[tb].push(e.from_block);
                }
            }
        }
    }

    // 1. Dominator tree (Cooper-Harvey-Kennedy iterative algorithm)
    let (rpo, rpo_pos) = compute_rpo(0, &succs);
    let idom = compute_idom(n, 0, &rpo, &rpo_pos, &preds);

    // 2. Post-dominator tree using a virtual EXIT node at index `n`
    let ipdom = compute_ipdom(n, &succs, blocks);

    // 3. Natural loops indexed by loop header block id -> set of blocks inside loop
    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (u, succ) in succs.iter().enumerate() {
        for &h in succ {
            if dominates(&idom, h, u) {
                let body_set = collect_natural_loop(h, u, &preds, &idom);
                loops.entry(h).or_default().extend(body_set);
            }
        }
    }

    let mut ctx = StructCtx {
        blocks,
        succs: &succs,
        preds: &preds,
        rpo_pos: &rpo_pos,
        ipdom: &ipdom,
        loops: &loops,
        visited: vec![false; n],
        referenced_labels: BTreeSet::new(),
        suppressed_branches: Vec::new(),
    };

    let mut body = Vec::new();
    ctx.emit_region(0, None, None, &mut body, 0);

    // Emit any remaining reachable blocks (for disconnected islands / fallback paths)
    for b in &rpo {
        if !ctx.visited[*b] {
            ctx.emit_region(*b, None, None, &mut body, 0);
        }
    }

    StructuredFunc {
        body,
        referenced_labels: ctx.referenced_labels,
    }
}

pub(super) struct StructCtx<'a> {
    pub(super) blocks: &'a [LiftedBlock],
    pub(super) succs: &'a [Vec<usize>],
    pub(super) preds: &'a [Vec<usize>],
    pub(super) rpo_pos: &'a [Option<usize>],
    pub(super) ipdom: &'a [Option<usize>],
    pub(super) loops: &'a BTreeMap<usize, BTreeSet<usize>>,
    pub(super) visited: Vec<bool>,
    pub(super) referenced_labels: BTreeSet<usize>,
    /// While emitting one loop body, the blocks whose `CondBranch`
    /// term has been hoisted into the loop header (`while (cond)`) or
    /// the loop footer (`do... while (cond)`): their branch is not
    /// printed as an `if`. `continue_to` is the block the region
    /// continues at (`Some` for a header test, `None` for a latch test,
    /// which ends the body). A stack because loop bodies nest; each
    /// entry is popped once its loop body is emitted.
    pub(super) suppressed_branches: Vec<SuppressedBranch>,
}

#[derive(Clone, Copy)]
pub(super) struct SuppressedBranch {
    pub(super) block: usize,
    pub(super) continue_to: Option<usize>,
}

/// What shape a natural loop takes, decided from its header/latch
/// terminators.
pub(super) enum LoopForm {
    /// No provable condition: `while (1) {... }` with `break`/`goto`.
    Plain,
    /// Header block is a two-way branch: one successor stays in the
    /// loop, the other is the primary exit.
    WhileCond { cond: Expr, inside: usize },
    /// Unique latch block is a two-way branch back to the header or
    /// out to the primary exit; `latch` is that block.
    DoWhile { cond: Expr, latch: usize },
}

#[derive(Clone, Copy)]
pub(super) struct LoopScope<'a> {
    pub(super) header: usize,
    pub(super) nodes: &'a BTreeSet<usize>,
    pub(super) break_target: Option<usize>,
}

