use super::*;
use super::run::*;

impl<'a> StructCtx<'a> {
    pub(super) fn in_same_loop(&self, b: usize, active_loop: Option<LoopScope<'a>>) -> bool {
        match active_loop {
            Some(lp) => lp.nodes.contains(&b),
            None => true,
        }
    }

    /// Every block outside `loop_nodes` that a loop edge can reach
    /// (a loop may have several exits, not just one).
    pub(super) fn loop_exit_blocks(&self, loop_nodes: &BTreeSet<usize>) -> BTreeSet<usize> {
        let mut exits = BTreeSet::new();
        for &u in loop_nodes {
            for &v in &self.succs[u] {
                if !loop_nodes.contains(&v) {
                    exits.insert(v);
                }
            }
        }
        exits
    }

    /// The primary loop exit: the single exit, else the header's
    /// immediate post-dominator when it is an exit, else the earliest
    /// exit in reverse-postorder (deterministic). The old code fell back
    /// to any non-loop post-dominator, which need not be an exit at all.
    pub(super) fn choose_primary_exit(&self, header: usize, exits: &BTreeSet<usize>) -> Option<usize> {
        if exits.len() == 1 {
            return exits.iter().next().copied();
        }
        if exits.is_empty() {
            return None;
        }
        if let Some(m) = self.ipdom.get(header).copied().flatten() {
            if m < self.blocks.len() && exits.contains(&m) {
                return Some(m);
            }
        }
        exits
            .iter()
            .min_by_key(|b| {
                self.rpo_pos
                    .get(**b)
                    .copied()
                    .flatten()
                    .unwrap_or(usize::MAX)
            })
            .copied()
    }

    /// Whether `blk` belongs to the region bounded by `stop_blk` (its
    /// merge block): every path from `blk` to the function exit must
    /// pass through `stop_blk`. Secondary loop exits are only emitted
    /// adjacently when they are in scope — an exit past the merge must
    /// not be printed inside the region. With no bound (`None`,
    /// top-level region) everything is in scope.
    pub(super) fn in_region_scope(&self, blk: usize, stop_blk: Option<usize>) -> bool {
        let Some(stop) = stop_blk else {
            return true;
        };
        let mut cur = Some(blk);
        for _ in 0..self.blocks.len().saturating_add(2) {
            match cur {
                Some(b) if b == stop => return true,
                Some(b) if b < self.blocks.len() => {
                    cur = self.ipdom.get(b).copied().flatten();
                }
                _ => return false,
            }
        }
        false
    }

    /// Decides the loop shape from the header/latch terminators.
    pub(super) fn detect_loop_form(
        &self,
        header: usize,
        loop_nodes: &BTreeSet<usize>,
        break_target: Option<usize>,
    ) -> LoopForm {
        let Some(bt) = break_target else {
            return LoopForm::Plain;
        };
        // (a) `while (cond)`: the header itself tests the loop
        // condition. One successor stays in the loop, the other is the
        // primary exit. The header must have no statements of its own:
        // they run before the test on every iteration in the CFG, but
        // `while (cond) { <stmts>... }` tests first — reordering them
        // would change the first iteration whenever a statement feeds
        // the condition. A header that only tests (`cmp` / `cbz`
        // produce no statement) is the common case and is exactly
        // equivalent.
        if self.blocks[header].stmts.is_empty() {
            if let BlockTerm::CondBranch {
                cond,
                true_block,
                false_block,
                ..
            } = &self.blocks[header].term
            {
                let t_in = matches!(true_block, Some(b) if loop_nodes.contains(b));
                let f_in = matches!(false_block, Some(b) if loop_nodes.contains(b));
                match (t_in, f_in) {
                    (true, false) if *false_block == Some(bt) => {
                        if let Some(inside) = *true_block {
                            return LoopForm::WhileCond {
                                cond: cond.clone(),
                                inside,
                            };
                        }
                    }
                    (false, true) if *true_block == Some(bt) => {
                        if let Some(inside) = *false_block {
                            return LoopForm::WhileCond {
                                cond: cond.clone().invert_condition(),
                                inside,
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
        // (b) `do... while (cond)`: a unique latch block (the only
        // non-header block with an edge back to the header) tests the
        // loop condition. The header must not also loop back on itself
        // — that shape belongs to (a) — and the latch must not itself
        // be a loop header. The latch statements stay in the body, so
        // they still run before the test, exactly as in the CFG.
        if !self.preds[header].contains(&header) {
            let back_sources: Vec<usize> = self.preds[header]
                .iter()
                .copied()
                .filter(|p| *p != header && loop_nodes.contains(p))
                .collect();
            if back_sources.len() == 1 {
                let latch = back_sources[0];
                if !self.loops.contains_key(&latch) {
                    if let BlockTerm::CondBranch {
                        cond,
                        true_block,
                        false_block,
                        ..
                    } = &self.blocks[latch].term
                    {
                        let t_hdr = *true_block == Some(header);
                        let f_hdr = *false_block == Some(header);
                        match (t_hdr, f_hdr) {
                            (true, false) if *false_block == Some(bt) => {
                                return LoopForm::DoWhile {
                                    cond: cond.clone(),
                                    latch,
                                };
                            }
                            (false, true) if *true_block == Some(bt) => {
                                return LoopForm::DoWhile {
                                    cond: cond.clone().invert_condition(),
                                    latch,
                                };
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        LoopForm::Plain
    }
}
}

pub(super) fn collect_natural_loop(
    header: usize,
    latch: usize,
    preds: &[Vec<usize>],
    idom: &[Option<usize>],
) -> BTreeSet<usize> {
    let mut body = BTreeSet::new();
    body.insert(header);
    if header == latch {
        return body;
    }
    let mut queue = VecDeque::new();
    body.insert(latch);
    queue.push_back(latch);
    while let Some(u) = queue.pop_front() {
        for &p in &preds[u] {
            if !body.contains(&p) && dominates(idom, header, p) {
                body.insert(p);
                queue.push_back(p);
            }
        }
    }
    body
}

/// Induction-variable identity for counted-loop detection: a
/// cross-block SSA `Var` id, or a machine register (`Reg` and `Arg`
/// name the same register, so both map to `Reg`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IndVar {
    Var(u32),
    Reg(u8),
}

pub(super) fn ind_var_of_expr(e: &Expr) -> Option<IndVar> {
    match e {
        Expr::Var { id, .. } => Some(IndVar::Var(*id)),
        Expr::Reg { reg, .. } => Some(IndVar::Reg(*reg)),
        Expr::Arg { index, .. } => Some(IndVar::Reg(*index)),
        _ => None,
    }
}

pub(super) fn ind_var_of_lval(l: &LVal) -> Option<IndVar> {
    match l {
        LVal::Var { id, .. } => Some(IndVar::Var(*id)),
        LVal::Reg { reg, .. } => Some(IndVar::Reg(*reg)),
        _ => None,
    }
}

