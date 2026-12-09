use super::*;
use super::run::*;

impl<'a> StructCtx<'a> {
    pub(super) fn emit_region(
        &mut self,
        start_blk: usize,
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
        depth: usize,
    ) {
        let mut cur = Some(start_blk);
        let max_depth = self.blocks.len().saturating_add(8);
        if depth > max_depth {
            if let Some(blk) = self.blocks.get(start_blk) {
                self.referenced_labels.insert(start_blk);
                out.push(StructuredItem::Goto {
                    target_block: Some(start_blk),
                    target_va: blk.start_va,
                });
            }
            return;
        }

        while let Some(bid) = cur {
            if Some(bid) == stop_blk || bid >= self.blocks.len() {
                break;
            }
            if let Some(lp) = active_loop {
                if !lp.nodes.contains(&bid) {
                    if Some(bid) == lp.break_target {
                        out.push(StructuredItem::Break);
                    } else {
                        self.referenced_labels.insert(bid);
                        out.push(StructuredItem::Goto {
                            target_block: Some(bid),
                            target_va: self.blocks[bid].start_va,
                        });
                    }
                    break;
                }
            }
            if self.visited[bid] {
                if let Some(lp) = active_loop {
                    if bid == lp.header {
                        out.push(StructuredItem::Continue);
                        break;
                    }
                }
                self.referenced_labels.insert(bid);
                out.push(StructuredItem::Goto {
                    target_block: Some(bid),
                    target_va: self.blocks[bid].start_va,
                });
                break;
            }

            // Check if `bid` starts a natural loop that we are not yet inside
            let entering_new_loop = self
                .loops
                .get(&bid)
                .filter(|_| active_loop.map(|l| l.header != bid).unwrap_or(true));
            if let Some(loop_nodes) = entering_new_loop {
                // All blocks outside the loop reachable from it.
                // `break_target` is the primary exit: the single exit, or
                // the header's post-dominator when it is an exit, or the
                // earliest exit in reverse-postorder otherwise.
                let exits = self.loop_exit_blocks(loop_nodes);
                let break_target = self.choose_primary_exit(bid, &exits);
                let inner_loop = LoopScope {
                    header: bid,
                    nodes: loop_nodes,
                    break_target,
                };
                let mut loop_body = Vec::new();
                // Hoist the loop condition out of the header (`while (c)`)
                // or the latch (`do... while (c)`); otherwise `while (1)`.
                // The header block alone used to be emitted here and the
                // rest of the body was left to become an island — the
                // continuation below now emits the whole body in order.
                match self.detect_loop_form(bid, loop_nodes, break_target) {
                    LoopForm::WhileCond { cond, inside } => {
                        self.suppressed_branches.push(SuppressedBranch {
                            block: bid,
                            continue_to: Some(inside),
                        });
                        let next = self.emit_single_block_and_step(
                            bid,
                            stop_blk,
                            Some(inner_loop),
                            &mut loop_body,
                            depth + 1,
                        );
                        if let Some(n) = next {
                            self.emit_region(
                                n,
                                stop_blk,
                                Some(inner_loop),
                                &mut loop_body,
                                depth + 1,
                            );
                        }
                        self.suppressed_branches.pop();
                        // Counted loop: `i = 0; while (i < N) {...; i++ }`
                        // folds to `for (i = 0; i < N; i++)` when the
                        // induction variable is provably the same one.
                        match self.try_take_for_parts(bid, loop_nodes, &cond, &mut loop_body, out) {
                            Some((init, step)) => {
                                out.push(StructuredItem::For {
                                    init,
                                    cond,
                                    step,
                                    body: loop_body,
                                });
                            }
                            None => {
                                out.push(StructuredItem::While {
                                    cond: Some(cond),
                                    body: loop_body,
                                });
                            }
                        }
                    }
                    LoopForm::DoWhile { cond, latch } => {
                        self.suppressed_branches.push(SuppressedBranch {
                            block: latch,
                            continue_to: None,
                        });
                        let next = self.emit_single_block_and_step(
                            bid,
                            stop_blk,
                            Some(inner_loop),
                            &mut loop_body,
                            depth + 1,
                        );
                        if let Some(n) = next {
                            self.emit_region(
                                n,
                                stop_blk,
                                Some(inner_loop),
                                &mut loop_body,
                                depth + 1,
                            );
                        }
                        self.suppressed_branches.pop();
                        out.push(StructuredItem::DoWhile {
                            cond,
                            body: loop_body,
                        });
                    }
                    LoopForm::Plain => {
                        let next = self.emit_single_block_and_step(
                            bid,
                            stop_blk,
                            Some(inner_loop),
                            &mut loop_body,
                            depth + 1,
                        );
                        if let Some(n) = next {
                            self.emit_region(
                                n,
                                stop_blk,
                                Some(inner_loop),
                                &mut loop_body,
                                depth + 1,
                            );
                        }
                        out.push(StructuredItem::While {
                            cond: None,
                            body: loop_body,
                        });
                    }
                }
                // The primary exit continues this region; every other
                // exit is emitted right after it (in scope, in order)
                // instead of becoming a far-away island reached only by
                // `goto`. Exits outside this region's merge are
                // left to the island sweep — emitting them here would
                // put them under the wrong scope.
                match break_target {
                    Some(bt) => {
                        self.emit_region(bt, stop_blk, active_loop, out, depth + 1);
                        for &ex in &exits {
                            if Some(ex) == break_target
                                || Some(ex) == stop_blk
                                || ex >= self.blocks.len()
                                || self.visited[ex]
                            {
                                continue;
                            }
                            if !self.in_region_scope(ex, stop_blk) {
                                continue;
                            }
                            self.emit_region(ex, stop_blk, active_loop, out, depth + 1);
                        }
                    }
                    None => {
                        // No exit at all: infinite loop, nothing follows.
                    }
                }
                break;
            }

            cur = self.emit_single_block_and_step(bid, stop_blk, active_loop, out, depth);
        }
    }

    pub(super) fn emit_single_block_and_step(
        &mut self,
        bid: usize,
        stop_blk: Option<usize>,
        active_loop: Option<LoopScope<'a>>,
        out: &mut Vec<StructuredItem>,
        depth: usize,
    ) -> Option<usize> {
        self.visited[bid] = true;
        let blk = &self.blocks[bid];
        out.push(StructuredItem::Label {
            block_id: bid,
            va: blk.start_va,
        });
        if !blk.stmts.is_empty() {
            out.push(StructuredItem::BlockStmts {
                block_id: bid,
                stmts: blk.stmts.clone(),
            });
        }

        match &blk.term {
            BlockTerm::Fallthrough { next_block } => Some(*next_block),
            BlockTerm::Jump {
                target_block,
                target_va,
            } => {
                if let Some(tb) = *target_block {
                    self.resolve_next_or_jump(tb, stop_blk, active_loop, out)
                } else {
                    out.push(StructuredItem::Goto {
                        target_block: None,
                        target_va: *target_va,
                    });
                    None
                }
            }
            BlockTerm::Return { va, value } => {
                out.push(StructuredItem::Return {
                    va: *va,
                    value: value.clone(),
                });
                None
            }
            BlockTerm::TailCall {
                va,
                target_va,
                target,
                args,
            } => {
                out.push(StructuredItem::TailCall {
                    va: *va,
                    target_va: *target_va,
                    target: target.clone(),
                    args: args.clone(),
                });
                None
            }
            BlockTerm::NoreturnCall { va } => {
                out.push(StructuredItem::Comment {
                    text: format!("noreturn call at 0x{va:X}"),
                });
                None
            }
            BlockTerm::IndirectJump { va, target } => {
                out.push(StructuredItem::IndirectJump {
                    va: *va,
                    target: target.clone(),
                });
                None
            }
            BlockTerm::Truncated { va } => {
                out.push(StructuredItem::Comment {
                    text: format!("end / truncated at 0x{va:X}"),
                });
                None
            }
            BlockTerm::CondBranch {
                cond,
                true_block,
                true_va,
                false_block,
                false_va,
                ..
            } => {
                // The loop condition was hoisted into `while (cond)` /
                // `do... while (cond)`: this branch is that condition,
                // not an `if` — just continue into the loop body (or end
                // it, for a latch test).
                if let Some(sup) = self.suppressed_branches.iter().find(|s| s.block == bid) {
                    return sup.continue_to;
                }
                // A run of branches to the same target folds into one
                // `if (c1 || c2 ||...)`.
                if let Some(next) = self.try_emit_branch_chain(
                    bid,
                    cond,
                    *true_block,
                    *true_va,
                    *false_block,
                    *false_va,
                    stop_blk,
                    active_loop,
                    out,
                ) {
                    return next;
                }
                // Switch bounds check (`cmp; b.hi default` in
                // this block, fallthrough into a `Switch` block whose
                // default is the branch target). For a dense switch
                // the check *is* the default semantics, so emitting
                // it as an `if` would swallow the default block and
                // `default:` could never print. Skip the `if` and
                // continue into the switch; its `Switch` arm prints
                // the default body under `default:`.
                if let Some(next) = self.switch_bounds_check_next(*true_block, *false_block) {
                    return Some(next);
                }
                let merge = self
                    .ipdom
                    .get(bid)
                    .copied()
                    .flatten()
                    .filter(|&m| m < self.blocks.len() && m != bid);
                let inner_stop = merge.or(stop_blk);

                let tb_avail = true_block.filter(|&b| {
                    b < self.blocks.len()
                        && !self.visited[b]
                        && Some(b) != inner_stop
                        && self.in_same_loop(b, active_loop)
                });
                let fb_avail = false_block.filter(|&b| {
                    b < self.blocks.len()
                        && !self.visited[b]
                        && Some(b) != inner_stop
                        && self.in_same_loop(b, active_loop)
                });

                match (tb_avail, fb_avail) {
                    (Some(tb), Some(fb)) => {
                        let mut then_body = Vec::new();
                        self.emit_region(tb, inner_stop, active_loop, &mut then_body, depth + 1);
                        let mut else_body = Vec::new();
                        self.emit_region(fb, inner_stop, active_loop, &mut else_body, depth + 1);
                        out.push(StructuredItem::If {
                            cond: cond.clone(),
                            then_body,
                            else_body,
                        });
                        merge
                    }
                    (Some(tb), None) => {
                        let mut then_body = Vec::new();
                        self.emit_region(tb, inner_stop, active_loop, &mut then_body, depth + 1);
                        let else_body = Vec::new();
                        out.push(StructuredItem::If {
                            cond: cond.clone(),
                            then_body,
                            else_body,
                        });
                        if let Some(fb) = *false_block {
                            self.resolve_next_or_jump(fb, stop_blk, active_loop, out)
                        } else {
                            out.push(StructuredItem::Goto {
                                target_block: None,
                                target_va: *false_va,
                            });
                            None
                        }
                    }
                    (None, Some(fb)) => {
                        // Prefer inverted if so fallthrough body stays clean inline or nested cleanly
                        let mut then_jump = Vec::new();
                        if let Some(tb) = *true_block {
                            self.emit_edge_jump(tb, *true_va, active_loop, &mut then_jump);
                        } else {
                            then_jump.push(StructuredItem::Goto {
                                target_block: None,
                                target_va: *true_va,
                            });
                        }
                        if then_jump.is_empty() {
                            Some(fb)
                        } else {
                            out.push(StructuredItem::If {
                                cond: cond.clone(),
                                then_body: then_jump,
                                else_body: Vec::new(),
                            });
                            Some(fb)
                        }
                    }
                    (None, None) => {
                        let mut then_jump = Vec::new();
                        if let Some(tb) = *true_block {
                            self.emit_edge_jump(tb, *true_va, active_loop, &mut then_jump);
                        } else {
                            then_jump.push(StructuredItem::Goto {
                                target_block: None,
                                target_va: *true_va,
                            });
                        }
                        if !then_jump.is_empty() {
                            out.push(StructuredItem::If {
                                cond: cond.clone(),
                                then_body: then_jump,
                                else_body: Vec::new(),
                            });
                        }
                        if let Some(fb) = *false_block {
                            self.resolve_next_or_jump(fb, stop_blk, active_loop, out)
                        } else {
                            out.push(StructuredItem::Goto {
                                target_block: None,
                                target_va: *false_va,
                            });
                            None
                        }
                    }
                }
            }
            BlockTerm::Switch {
                index,
                cases,
                default_block,
                ..
            } => {
                let merge = self
                    .ipdom
                    .get(bid)
                    .copied()
                    .flatten()
                    .filter(|&m| m < self.blocks.len() && m != bid);
                let inner_stop = merge.or(stop_blk);
                // Emit the default body FIRST. A case target
                // that shares the default block (Tick: cases 4 and 9
                // == default) must then become a `goto` to the
                // default label (via `emit_edge_jump`, since the block
                // is already visited) instead of duplicating the
                // default code under a `case:` — and emitting cases
                // first would swallow the default body entirely.
                let mut def_body = Vec::new();
                if let Some(db) = *default_block {
                    if !self.visited[db] && Some(db) != inner_stop {
                        self.emit_region(db, inner_stop, active_loop, &mut def_body, depth + 1);
                    }
                }
                let mut rendered_cases = Vec::with_capacity(cases.len());
                for (nums, tb_opt, t_va) in cases {
                    let mut cbody = Vec::new();
                    if let Some(tb) = *tb_opt {
                        if !self.visited[tb] && Some(tb) != inner_stop {
                            self.emit_region(tb, inner_stop, active_loop, &mut cbody, depth + 1);
                            // `break` only when the case does not
                            // already leave the switch (return / tail-call
                            // / goto / break / continue / indirect jump,
                            // or an empty body that falls through to the
                            // next case). A `break` after one of those is
                            // dead code.
                            if Self::case_needs_break(&cbody) {
                                cbody.push(StructuredItem::Break);
                            }
                        } else {
                            self.emit_edge_jump(tb, *t_va, active_loop, &mut cbody);
                        }
                    } else {
                        cbody.push(StructuredItem::Goto {
                            target_block: None,
                            target_va: *t_va,
                        });
                    }
                    rendered_cases.push((nums.clone(), cbody));
                }
                out.push(StructuredItem::Switch {
                    expr: index.clone(),
                    cases: rendered_cases,
                    default_body: def_body,
                });
                merge
            }
        }
    }

    /// When a `CondBranch` is a switch bounds check — one side
    /// is a `Switch` block and the other side is exactly that switch's
    /// `default_block` — returns the switch block to continue into
    /// (skipping the `if` that would otherwise swallow the default).
    /// Returns `None` when either side is already visited (the switch
    /// or its default was emitted elsewhere, so the normal `if` path
    /// still applies).
    pub(super) fn switch_bounds_check_next(
        &self,
        true_block: Option<usize>,
        false_block: Option<usize>,
    ) -> Option<usize> {
        let (tb, fb) = (true_block?, false_block?);
        if self.visited[tb] || self.visited[fb] {
            return None;
        }
        if fb < self.blocks.len() {
            if let BlockTerm::Switch { default_block, .. } = &self.blocks[fb].term {
                if *default_block == Some(tb) {
                    return Some(fb);
                }
            }
        }
        if tb < self.blocks.len() {
            if let BlockTerm::Switch { default_block, .. } = &self.blocks[tb].term {
                if *default_block == Some(fb) {
                    return Some(tb);
                }
            }
        }
        None
    }
}
