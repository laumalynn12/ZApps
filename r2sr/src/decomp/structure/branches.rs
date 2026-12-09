use super::*;
use super::run::*;

impl<'a> StructCtx<'a> {
    pub(super) fn resolve_next_or_jump(
        &mut self,
        tb: usize,
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
    ) -> Option<usize> {
        if Some(tb) == stop_blk {
            return None;
        }
        if let Some(lp) = active_loop {
            if tb == lp.header {
                out.push(StructuredItem::Continue);
                return None;
            }
            if !lp.nodes.contains(&tb) {
                if Some(tb) == lp.break_target {
                    out.push(StructuredItem::Break);
                } else if tb < self.blocks.len() {
                    self.referenced_labels.insert(tb);
                    out.push(StructuredItem::Goto {
                        target_block: Some(tb),
                        target_va: self.blocks[tb].start_va,
                    });
                }
                return None;
            }
        }
        if tb < self.blocks.len() && !self.visited[tb] {
            Some(tb)
        } else if tb < self.blocks.len() {
            self.referenced_labels.insert(tb);
            out.push(StructuredItem::Goto {
                target_block: Some(tb),
                target_va: self.blocks[tb].start_va,
            });
            None
        } else {
            None
        }
    }

    pub(super) fn emit_edge_jump(
        &mut self,
        tb: usize,
        t_va: u64,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
    ) {
        if let Some(lp) = active_loop {
            if tb == lp.header {
                out.push(StructuredItem::Continue);
                return;
            }
            if !lp.nodes.contains(&tb) && Some(tb) == lp.break_target {
                out.push(StructuredItem::Break);
                return;
            }
        }
        if tb < self.blocks.len() {
            self.referenced_labels.insert(tb);
        }
        out.push(StructuredItem::Goto {
            target_block: if tb < self.blocks.len() {
                Some(tb)
            } else {
                None
            },
            target_va: t_va,
        });
    }

    pub(super) fn try_take_for_parts(
        &self,
        header: usize,
        loop_nodes: &BTreeSet<usize>,
        cond: &Expr,
        loop_body: &mut Vec<StructuredItem>,
        out: &mut Vec<StructuredItem>,
    ) -> Option<(Stmt, Stmt)> {
        // 1. Header comparison over one induction variable.
        let (lhs, rhs) = match cond {
            Expr::Binary(op, lhs, rhs) if op.is_cmp() => (lhs, rhs),
            _ => return None,
        };
        let iv = ind_var_of_expr(lhs)?;
        if ind_var_of_expr(rhs) == Some(iv) {
            return None;
        }
        // 2. Unique latch with an unconditional back-edge.
        let back_sources: Vec<usize> = self.preds[header]
            .iter()
            .copied()
            .filter(|p| *p != header && loop_nodes.contains(p))
            .collect();
        if back_sources.len() != 1 {
            return None;
        }
        let latch = back_sources[0];
        let latch_back_edge = match &self.blocks[latch].term {
            BlockTerm::Jump {
                target_block: Some(t),
                ..
            } => *t == header,
            BlockTerm::Fallthrough { next_block } => *next_block == header,
            _ => false,
        };
        if !latch_back_edge {
            return None;
        }
        // 3. The latch block's statements — the last statement group in
        // the emitted body — end with the step `iv = iv ± k`.
        let mut idx = loop_body.len();
        let mut step_idx = None;
        while idx > 0 {
            idx -= 1;
            match &loop_body[idx] {
                StructuredItem::BlockStmts { block_id, .. } if *block_id == latch => {
                    step_idx = Some(idx);
                    break;
                }
                StructuredItem::BlockStmts { .. } => break,
                StructuredItem::Continue
                | StructuredItem::Break
                | StructuredItem::Goto { .. }
                | StructuredItem::Comment { .. } => continue,
                _ => break,
            }
        }
        let step_idx = step_idx?;
        let step_stmt = match loop_body.get(step_idx) {
            Some(StructuredItem::BlockStmts { stmts, .. }) => stmts.last().cloned(),
            _ => None,
        }?;
        let (dst, src) = match &step_stmt {
            Stmt::Assign { dst, src, .. } => (dst, src),
            _ => return None,
        };
        if ind_var_of_lval(dst) != Some(iv) {
            return None;
        }
        let nonzero_const = |e: &Expr| {
            matches!(e, Expr::Imm(k) if *k != 0) || matches!(e, Expr::SImm(k) if *k != 0)
        };
        let step_ok = match src {
            Expr::Binary(BinOp::Add, a, b) => {
                (ind_var_of_expr(a) == Some(iv) && nonzero_const(b))
                    || (ind_var_of_expr(b) == Some(iv) && nonzero_const(a))
            }
            Expr::Binary(BinOp::Sub, a, b) => ind_var_of_expr(a) == Some(iv) && nonzero_const(b),
            _ => false,
        };
        if !step_ok {
            return None;
        }
        // 4. The statement right before the loop assigns the same
        // variable a constant.
        let init_ok = matches!(out.last(), Some(StructuredItem::BlockStmts { stmts, .. })
            if matches!(stmts.last(), Some(Stmt::Assign { dst, src, .. })
                if ind_var_of_lval(dst) == Some(iv)
                    && matches!(src, Expr::Imm(_) | Expr::SImm(_))));
        if !init_ok {
            return None;
        }
        // All checks passed: take the init out of `out`...
        let init_stmt = match out.last_mut() {
            Some(StructuredItem::BlockStmts { stmts, .. }) => stmts.pop(),
            _ => None,
        }?;
        if let Some(StructuredItem::BlockStmts { stmts, .. }) = out.last() {
            if stmts.is_empty() {
                out.pop();
            }
        }
        // ... and the step out of `loop_body`.
        match &mut loop_body[step_idx] {
            StructuredItem::BlockStmts { stmts, .. } => {
                stmts.pop();
            }
            _ => return None,
        }
        if let Some(StructuredItem::BlockStmts { stmts, .. }) = loop_body.get(step_idx) {
            if stmts.is_empty() {
                loop_body.remove(step_idx);
            }
        }
        Some((init_stmt, step_stmt))
    }

    /// Merge of consecutive two-way branches that all jump to
    /// the same target
    /// `T` — each test falling through to the next — folds into one
    /// `if (c1 || c2 ||...) { <jump to T> }`, and the region continues
    /// at the final fall-through destination. Returns `Some(next)` when
    /// a chain was emitted (`next` is the region continuation) and
    /// `None` when no chain matched (caller uses the normal `if`).
    ///
    /// Only provably safe chains merge: every link after the first must
    /// have no statements of its own (its test is its terminator), must
    /// be reachable only from the previous link, and must not be a loop
    /// header. Evaluation order and short-circuiting are unchanged
    /// (`||` tests the conditions in the same order).
    // The branch's full context is the argument list: cond plus
    // both successors plus the region state (10 args).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_emit_branch_chain(
        &mut self,
        bid: usize,
        cond: &Expr,
        true_block: Option<usize>,
        true_va: u64,
        false_block: Option<usize>,
        false_va: u64,
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
    ) -> Option<Option<usize>> {
        // (block, condition under which control jumps to the target)
        let mut chain: Vec<(usize, Expr)> = Vec::new();
        // Common target: (block, va); the block may be `None` for an
        // address outside the function.
        let mut target: Option<(Option<usize>, u64)> = None;
        let mut cur = bid;
        let mut cur_cond = cond.clone();
        let mut cur_t = (true_block, true_va);
        let mut cur_f = (false_block, false_va);
        loop {
            if cur != bid {
                // Hard failures: already emitted, the region merge, a
                // loop header, or outside the loop scope — the chain
                // can neither continue nor end here.
                if self.visited[cur]
                    || Some(cur) == stop_blk
                    || self.loops.contains_key(&cur)
                    || !self.in_same_loop(cur, active_loop)
                {
                    return None;
                }
                // A later link must be an empty two-way branch with a
                // single predecessor (the previous link): anything it
                // computes would be skipped by the merge.
                let prev = chain.last().map(|(b, _)| *b).unwrap_or(bid);
                let is_link = self.blocks[cur].stmts.is_empty()
                    && matches!(self.blocks[cur].term, BlockTerm::CondBranch { .. })
                    && self.preds[cur].len() == 1
                    && self.preds[cur][0] == prev;
                if !is_link {
                    // Not a link — but it can still be the chain's
                    // destination: the merged `if (c1 || c2 ||...)`
                    // falls through to it, and its statements are
                    // emitted right after (never skipped). This is the
                    // common real-world shape: a run of empty test
                    // blocks followed by the block that does the work
                    // (e.g. BuyAmmoPistol's cbz/cbnz chain at
                    // 0x32BB088, whose fourth test block loads v6/v7).
                    // A single link is not a merge, and the
                    // destination must not be one of the chain blocks.
                    let tgt = target?;
                    if chain.len() < 2 || chain.iter().any(|(b, _)| *b == cur) {
                        return None;
                    }
                    return Some(self.emit_branch_chain(
                        chain,
                        tgt,
                        (Some(cur), self.blocks[cur].start_va),
                        stop_blk,
                        active_loop,
                        out,
                    ));
                }
                match &self.blocks[cur].term {
                    BlockTerm::CondBranch {
                        cond: c,
                        true_block: t,
                        true_va: tv,
                        false_block: f,
                        false_va: fv,
                        ..
                    } => {
                        cur_cond = c.clone();
                        cur_t = (*t, *tv);
                        cur_f = (*f, *fv);
                    }
                    _ => return None,
                }
            }
            let t_link = self.chain_link(cur_t.0, stop_blk, active_loop);
            let f_link = self.chain_link(cur_f.0, stop_blk, active_loop);
            match (t_link, f_link) {
                (true, false) => {
                    // True side continues the chain; false side is T.
                    if !Self::chain_check_target(&mut target, cur_f) {
                        return None;
                    }
                    chain.push((cur, cur_cond.clone().invert_condition()));
                    let next = cur_t.0?;
                    cur = next;
                }
                (false, true) => {
                    // False side continues the chain; true side is T.
                    if !Self::chain_check_target(&mut target, cur_t) {
                        return None;
                    }
                    chain.push((cur, cur_cond.clone()));
                    let next = cur_f.0?;
                    cur = next;
                }
                (false, false) => {
                    // Last link: one side is T, the other the destination.
                    let tgt = target?;
                    let (dest, exit_cond) = if cur_t == tgt {
                        (cur_f, cur_cond.clone())
                    } else if cur_f == tgt {
                        (cur_t, cur_cond.clone().invert_condition())
                    } else {
                        return None;
                    };
                    // Neither end may point back into the chain itself.
                    if chain.iter().any(|(b, _)| Some(*b) == dest.0)
                        || chain.iter().any(|(b, _)| Some(*b) == tgt.0)
                    {
                        return None;
                    }
                    chain.push((cur, exit_cond));
                    if chain.len() < 2 {
                        return None;
                    }
                    return Some(self.emit_branch_chain(
                        chain,
                        tgt,
                        dest,
                        stop_blk,
                        active_loop,
                        out,
                    ));
                }
                (true, true) => return None,
            }
            if chain.len() > 64 {
                return None;
            }
        }
    }

    /// Whether `b` can be the next link of a branch chain: an unvisited
    /// two-way-branch block in the same loop scope, not a loop header
    /// and not the region merge.
    pub(super) fn chain_link(
        &self,
        b: Option<usize>,
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
    ) -> bool {
        match b {
            Some(b) => {
                b < self.blocks.len()
                    && !self.visited[b]
                    && Some(b) != stop_blk
                    && !self.loops.contains_key(&b)
                    && self.in_same_loop(b, active_loop)
                    && matches!(self.blocks[b].term, BlockTerm::CondBranch { .. })
            }
            None => false,
        }
    }

    /// The non-chain side of a link must be the same target on every
    /// link (the common jump target `T`). The first link establishes it.
    pub(super) fn chain_check_target(
        target: &mut Option<(Option<usize>, u64)>,
        side: (Option<usize>, u64),
    ) -> bool {
        match *target {
            None => {
                *target = Some(side);
                true
            }
            Some(t) => t == side,
        }
    }

    /// Emits a collected branch chain and returns the region
    /// continuation after the final destination.
    pub(super) fn emit_branch_chain(
        &mut self,
        chain: Vec<(usize, Expr)>,
        target: (Option<usize>, u64),
        dest: (Option<usize>, u64),
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
    ) -> Option<usize> {
        for (b, _) in &chain {
            self.visited[*b] = true;
        }
        let mut merged: Option<Expr> = None;
        for (_, exit_cond) in &chain {
            merged = Some(match merged {
                None => exit_cond.clone(),
                Some(m) => Expr::Binary(BinOp::Or, Box::new(m), Box::new(exit_cond.clone())),
            });
        }
        let merged = merged?;
        let mut then_body = Vec::new();
        match target.0 {
            Some(tb) => self.emit_edge_jump(tb, target.1, active_loop, &mut then_body),
            None => then_body.push(StructuredItem::Goto {
                target_block: None,
                target_va: target.1,
            }),
        }
        out.push(StructuredItem::If {
            cond: merged,
            then_body,
            else_body: Vec::new(),
        });
        match dest.0 {
            Some(d) => self.resolve_next_or_jump(d, stop_blk, active_loop, out),
            None => {
                out.push(StructuredItem::Goto {
                    target_block: None,
                    target_va: dest.1,
                });
                None
            }
        }
    }

    /// Whether a `switch` case body needs a trailing `break` :
    /// only when its last item does not already leave the switch. An
    /// empty body falls through to the next case, so it needs none.
    pub(super) fn case_needs_break(cbody: &[StructuredItem]) -> bool {
        match cbody.last() {
            None => false,
            Some(StructuredItem::Return { .. })
            | Some(StructuredItem::TailCall { .. })
            | Some(StructuredItem::Goto { .. })
            | Some(StructuredItem::Break)
            | Some(StructuredItem::Continue)
            | Some(StructuredItem::IndirectJump { .. }) => false,
            Some(StructuredItem::BlockStmts { stmts, .. }) => {
                !matches!(stmts.last(), Some(Stmt::Return { .. }))
            }
            Some(_) => true,
        }
    }
}
