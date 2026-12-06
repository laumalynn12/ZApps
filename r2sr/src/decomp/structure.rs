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
    /// variable (see `try_take_for_parts`).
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

struct StructCtx<'a> {
    blocks: &'a [LiftedBlock],
    succs: &'a [Vec<usize>],
    preds: &'a [Vec<usize>],
    rpo_pos: &'a [Option<usize>],
    ipdom: &'a [Option<usize>],
    loops: &'a BTreeMap<usize, BTreeSet<usize>>,
    visited: Vec<bool>,
    referenced_labels: BTreeSet<usize>,
    /// While emitting one loop body, the blocks whose `CondBranch`
    /// term has been hoisted into the loop header (`while (cond)`) or
    /// the loop footer (`do ... while (cond)`): their branch is not
    /// printed as an `if`. `continue_to` is the block the region
    /// continues at (`Some` for a header test, `None` for a latch test,
    /// which ends the body). A stack because loop bodies nest; each
    /// entry is popped once its loop body is emitted.
    suppressed_branches: Vec<SuppressedBranch>,
}

#[derive(Clone, Copy)]
struct SuppressedBranch {
    block: usize,
    continue_to: Option<usize>,
}

/// What shape a natural loop takes, decided from its header/latch
/// terminators (Ghidra `ruleBlockWhileDo` / `ruleBlockDoWhile`).
enum LoopForm {
    /// No provable condition: `while (1) { ... }` with `break`/`goto`.
    Plain,
    /// Header block is a two-way branch: one successor stays in the
    /// loop, the other is the primary exit.
    WhileCond { cond: Expr, inside: usize },
    /// Unique latch block is a two-way branch back to the header or
    /// out to the primary exit; `latch` is that block.
    DoWhile { cond: Expr, latch: usize },
}

#[derive(Clone, Copy)]
struct LoopScope<'a> {
    header: usize,
    nodes: &'a BTreeSet<usize>,
    break_target: Option<usize>,
}

impl<'a> StructCtx<'a> {
    fn emit_region(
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
                // All blocks outside the loop reachable from it (F-3.2).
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
                // or the latch (`do ... while (c)`); otherwise `while (1)`.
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
                        // Counted loop: `i = 0; while (i < N) { ...; i++ }`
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
                // `goto` (F-3.2). Exits outside this region's merge are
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

    fn emit_single_block_and_step(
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
                // `do ... while (cond)`: this branch is that condition,
                // not an `if` — just continue into the loop body (or end
                // it, for a latch test).
                if let Some(sup) = self.suppressed_branches.iter().find(|s| s.block == bid) {
                    return sup.continue_to;
                }
                // Ghidra `ConditionalJoin`-style: a run of branches to
                // the same target folds into one `if (c1 || c2 || ...)`.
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
                // F-3.3: switch bounds check (`cmp; b.hi default` in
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
                // F-3.3: emit the default body FIRST. A case target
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
                            // F-3.4: `break` only when the case does not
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

    /// F-3.3: when a `CondBranch` is a switch bounds check — one side
    /// is a `Switch` block and the other side is exactly that switch's
    /// `default_block` — returns the switch block to continue into
    /// (skipping the `if` that would otherwise swallow the default).
    /// Returns `None` when either side is already visited (the switch
    /// or its default was emitted elsewhere, so the normal `if` path
    /// still applies).
    fn switch_bounds_check_next(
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

    fn resolve_next_or_jump(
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

    fn emit_edge_jump(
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

    fn try_take_for_parts(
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
        // All checks passed: take the init out of `out` ...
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

    /// Ghidra `ConditionalJoin`-style merge (F-3.1d): a run of
    /// consecutive two-way branches that all jump to the same target
    /// `T` — each test falling through to the next — folds into one
    /// `if (c1 || c2 || ...) { <jump to T> }`, and the region continues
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
    fn try_emit_branch_chain(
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
                    // destination: the merged `if (c1 || c2 || ...)`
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
    fn chain_link(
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
    fn chain_check_target(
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

    /// Emits a collected branch chain (see `try_emit_branch_chain`) and
    /// returns the region continuation after the final destination.
    fn emit_branch_chain(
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

    /// Whether a `switch` case body needs a trailing `break` (F-3.4):
    /// only when its last item does not already leave the switch. An
    /// empty body falls through to the next case, so it needs none.
    fn case_needs_break(cbody: &[StructuredItem]) -> bool {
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

    fn in_same_loop(&self, b: usize, active_loop: Option<LoopScope<'a>>) -> bool {
        match active_loop {
            Some(lp) => lp.nodes.contains(&b),
            None => true,
        }
    }

    /// Every block outside `loop_nodes` that a loop edge can reach
    /// (F-3.2: a loop may have several exits, not just one).
    fn loop_exit_blocks(&self, loop_nodes: &BTreeSet<usize>) -> BTreeSet<usize> {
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
    fn choose_primary_exit(&self, header: usize, exits: &BTreeSet<usize>) -> Option<usize> {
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
    fn in_region_scope(&self, blk: usize, stop_blk: Option<usize>) -> bool {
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

    /// Decides the loop shape from the header/latch terminators
    /// (Ghidra `ruleBlockWhileDo` / `ruleBlockDoWhile`).
    fn detect_loop_form(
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
        // `while (cond) { <stmts> ... }` tests first — reordering them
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
        // (b) `do ... while (cond)`: a unique latch block (the only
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

fn compute_rpo(entry: usize, succs: &[Vec<usize>]) -> (Vec<usize>, Vec<Option<usize>>) {
    let n = succs.len();
    let mut visited = vec![false; n];
    let mut post = Vec::with_capacity(n);
    // Iterative DFS postorder to prevent stack overflow on big CFGs
    let mut stack: Vec<(usize, usize)> = vec![(entry, 0)];
    visited[entry] = true;
    while let Some((node, edge_idx)) = stack.pop() {
        if edge_idx < succs[node].len() {
            stack.push((node, edge_idx + 1));
            let next = succs[node][edge_idx];
            if next < n && !visited[next] {
                visited[next] = true;
                stack.push((next, 0));
            }
        } else {
            post.push(node);
        }
    }
    post.reverse();
    let mut pos = vec![None; n];
    for (idx, &node) in post.iter().enumerate() {
        pos[node] = Some(idx);
    }
    (post, pos)
}

fn compute_idom(
    n: usize,
    entry: usize,
    rpo: &[usize],
    rpo_pos: &[Option<usize>],
    preds: &[Vec<usize>],
) -> Vec<Option<usize>> {
    let mut idom = vec![None; n];
    idom[entry] = Some(entry);
    let intersect = |mut b1: usize, mut b2: usize, idom: &[Option<usize>]| -> usize {
        while b1 != b2 {
            while rpo_pos[b1].unwrap_or(usize::MAX) > rpo_pos[b2].unwrap_or(usize::MAX) {
                let Some(next) = idom[b1] else {
                    break;
                };
                if next == b1 {
                    break;
                }
                b1 = next;
            }
            while rpo_pos[b2].unwrap_or(usize::MAX) > rpo_pos[b1].unwrap_or(usize::MAX) {
                let Some(next) = idom[b2] else {
                    break;
                };
                if next == b2 {
                    break;
                }
                b2 = next;
            }
            if idom[b1] == Some(b1) && idom[b2] == Some(b2) {
                break;
            }
        }
        b1
    };

    for _iter in 0..32 {
        let mut changed = false;
        for &b in rpo {
            if b == entry {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            for &p in &preds[b] {
                if idom[p].is_some() {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom),
                    });
                }
            }
            if new_idom.is_some() && idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    idom
}

fn compute_ipdom(n: usize, succs: &[Vec<usize>], _blocks: &[LiftedBlock]) -> Vec<Option<usize>> {
    let exit_node = n;
    let total = n + 1;
    // Reverse CFG adjacency: rev_preds[v] = original succs of v (connecting sinks to virtual exit)
    let mut rev_succs = vec![Vec::new(); total];
    let mut rev_preds = vec![Vec::new(); total];
    for u in 0..n {
        if succs[u].is_empty() {
            rev_succs[exit_node].push(u);
            rev_preds[u].push(exit_node);
        } else {
            for &v in &succs[u] {
                rev_succs[v].push(u);
                rev_preds[u].push(v);
            }
        }
    }
    let (rpo, rpo_pos) = compute_rpo(exit_node, &rev_succs);
    compute_idom(total, exit_node, &rpo, &rpo_pos, &rev_preds)
}

fn dominates(idom: &[Option<usize>], a: usize, mut b: usize) -> bool {
    let limit = idom.len();
    for _ in 0..limit {
        if b == a {
            return true;
        }
        match idom.get(b).copied().flatten() {
            Some(parent) if parent != b => b = parent,
            _ => break,
        }
    }
    false
}

fn collect_natural_loop(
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
enum IndVar {
    Var(u32),
    Reg(u8),
}

fn ind_var_of_expr(e: &Expr) -> Option<IndVar> {
    match e {
        Expr::Var { id, .. } => Some(IndVar::Var(*id)),
        Expr::Reg { reg, .. } => Some(IndVar::Reg(*reg)),
        Expr::Arg { index, .. } => Some(IndVar::Reg(*index)),
        _ => None,
    }
}

fn ind_var_of_lval(l: &LVal) -> Option<IndVar> {
    match l {
        LVal::Var { id, .. } => Some(IndVar::Var(*id)),
        LVal::Reg { reg, .. } => Some(IndVar::Reg(*reg)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::cfg::{CfgEdge, CfgEdgeKind, FunctionCfg};
    use crate::decomp::ir::ValType;
    use crate::decomp::print::render_function;
    use crate::decomp::prop::{ParamKind, PropResult};
    use std::collections::{HashMap, HashSet};

    fn blk(id: usize, va: u64, stmts: Vec<Stmt>, term: BlockTerm) -> LiftedBlock {
        LiftedBlock {
            id,
            start_va: va,
            end_va: va + 4,
            stmts,
            term,
            regs_read: 0,
            regs_written: 0,
        }
    }

    fn assign(va: u64, id: u32, src: Expr) -> Stmt {
        Stmt::Assign {
            va,
            dst: LVal::Var {
                id,
                ty: ValType::I64,
            },
            src,
            ty: ValType::I64,
        }
    }

    fn var(id: u32) -> Expr {
        Expr::Var { id, bits: 64 }
    }

    fn cmp(op: BinOp, id: u32, rhs: u64) -> Expr {
        Expr::Binary(op, Box::new(var(id)), Box::new(Expr::Imm(rhs)))
    }

    fn ret(va: u64) -> BlockTerm {
        BlockTerm::Return { va, value: None }
    }

    fn cond_branch(va: u64, cond: Expr, true_block: usize, false_block: usize) -> BlockTerm {
        BlockTerm::CondBranch {
            va,
            cond,
            true_block: Some(true_block),
            true_va: 0x1000 + (true_block as u64) * 0x10,
            false_block: Some(false_block),
            false_va: 0x1000 + (false_block as u64) * 0x10,
        }
    }

    fn cfg_of(edges: &[(usize, usize)]) -> FunctionCfg {
        FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1100,
            truncated: false,
            switch_tables: 0,
            switch_defaults: Vec::new(),
            blocks: vec![],
            edges: edges
                .iter()
                .map(|(f, t)| CfgEdge {
                    from_block: *f,
                    to_block: Some(*t),
                    to_va: 0x1000 + (*t as u64) * 0x10,
                    kind: CfgEdgeKind::Fallthrough,
                    switch_case: None,
                })
                .collect(),
        }
    }

    fn render(blocks: &[LiftedBlock], cfg: &FunctionCfg) -> String {
        let structured = structure_cfg(cfg, blocks);
        let prop = PropResult {
            param_count: 0,
            param_kinds: [ParamKind::Int64; 8],
            returns_value: false,
            var_types: HashMap::new(),
            single_def_vars: HashSet::new(),
        };
        render_function(0x1000, "test", &prop, &structured, false, false)
    }

    #[test]
    fn while_cond_synthesized_from_header() {
        // 0: header (empty, `if (v1 < 10) goto 1 else goto 3`)
        // 1: body -> 2 ; 2: latch, jump -> 0 ; 3: exit, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                cond_branch(0x1000, cmp(BinOp::SLt, 1, 10), 1, 3),
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                BlockTerm::Jump {
                    target_block: Some(0),
                    target_va: 0x1000,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 3), (1, 2), (2, 0)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("while (v1 < 10) {"),
            "header condition must become while(cond):\n{out}"
        );
        assert!(!out.contains("while (1)"), "no while(1) fallback:\n{out}");
        let loop_pos = out.find("while (v1 < 10)").unwrap();
        let body_pos = out.find("v2 = 7").expect("body stmt present");
        assert!(loop_pos < body_pos, "body inside the loop:\n{out}");
    }

    #[test]
    fn while_cond_not_synthesized_when_header_has_stmts() {
        // Same shape, but the header computes the tested value
        // (`v1 = ...` before the test). Hoisting the test above those
        // statements would change the first iteration, so the loop
        // must stay `while (1)` with the test inside.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 1, Expr::Imm(0))],
                cond_branch(0x1000, cmp(BinOp::SLt, 1, 10), 1, 3),
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                BlockTerm::Jump {
                    target_block: Some(0),
                    target_va: 0x1000,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 3), (1, 2), (2, 0)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("while (1) {"),
            "header with statements must stay while(1):\n{out}"
        );
        assert!(
            out.contains("if (v1 < 10)"),
            "the header test stays inside as an if:\n{out}"
        );
    }

    #[test]
    fn do_while_synthesized_from_latch() {
        // 0: header -> 1 ; 1: body -> 2 ; 2: latch
        // (`if (v1 != 0) goto 0 else goto 3`) ; 3: exit, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 2, Expr::Imm(1))],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 3, Expr::Imm(2))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                cond_branch(0x1020, cmp(BinOp::Ne, 1, 0), 0, 3),
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 2), (2, 0), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("do {"),
            "latch test must become do-while:\n{out}"
        );
        assert!(
            out.contains("} while (v1 != 0);"),
            "latch condition is the do-while test:\n{out}"
        );
        assert!(!out.contains("while (1)"), "no while(1) fallback:\n{out}");
        // Latch-block statements stay in the body, before the test.
        let body_end = out.find("} while (v1 != 0);").unwrap();
        assert!(
            out.find("v2 = 1").unwrap() < body_end && out.find("v3 = 2").unwrap() < body_end,
            "body statements inside the do-while:\n{out}"
        );
    }

    #[test]
    fn for_loop_synthesized_from_counted_pattern() {
        // 0: `v1 = 0` -> 1 ; 1: header (`if (v1 < 10) goto 2 else 4`)
        // 2: body -> 3 ; 3: latch (`v1 = v1 + 1`) -> 1 ; 4: exit.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 1, Expr::Imm(0))],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(
                1,
                0x1010,
                vec![],
                cond_branch(0x1010, cmp(BinOp::SLt, 1, 10), 2, 4),
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 3 },
            ),
            blk(
                3,
                0x1030,
                vec![assign(
                    0x1030,
                    1,
                    Expr::Binary(BinOp::Add, Box::new(var(1)), Box::new(Expr::Imm(1))),
                )],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(4, 0x1040, vec![], ret(0x1040)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 2), (1, 4), (2, 3), (3, 1)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("for (v1 = 0; v1 < 10; v1 = v1 + 1) {"),
            "counted loop must become a for:\n{out}"
        );
        assert_eq!(
            out.matches("v1 = 0").count(),
            1,
            "init appears only in the for header:\n{out}"
        );
        assert_eq!(
            out.matches("v1 = v1 + 1").count(),
            1,
            "step appears only in the for header:\n{out}"
        );
        assert!(out.contains("v2 = 7"), "body statement kept:\n{out}");
    }

    #[test]
    fn branch_chain_merges_to_or() {
        // BuyAmmoPistol shape (0x32BB0A0-0x32BB0B8): four branches to
        // the same target 5, each falling through to the next test.
        // 0: entry -> 1 ; 1: `x0 == 0 -> 5 else 2`
        // 2: `x1 != 0 -> 5 else 3` ; 3: `x2 == 0 -> 5 else 4`
        // 4: `x3 != 0 -> 5 else 6` ; 5: target ; 6: fall-through.
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(3, 0x1030, vec![], cond_branch(0x1030, eq0(2), 5, 4)),
            blk(4, 0x1040, vec![], cond_branch(0x1040, ne0(3), 5, 6)),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("if (x0 == 0 || x1 != 0 || x2 == 0 || x3 != 0) {"),
            "four branches must merge into one || condition:\n{out}"
        );
        assert_eq!(
            out.matches("if (").count(),
            1,
            "exactly one if for the whole chain:\n{out}"
        );
        assert!(
            out.contains("goto label_1050;"),
            "merged if jumps to the common target:\n{out}"
        );
        assert!(out.contains("v10 = 1"), "target block kept:\n{out}");
        assert!(out.contains("v11 = 2"), "fall-through block kept:\n{out}");
    }

    #[test]
    fn branch_chain_not_merged_when_later_link_has_stmts() {
        // Same chain, but the third link computes something first:
        // its statements would be skipped by a full merge, so the
        // four-way merge must not happen. (A shorter merge starting
        // at a later link is fine — its first link's statements were
        // already emitted — so this asserts on the full chain only.)
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(
                3,
                0x1030,
                vec![assign(0x1030, 9, Expr::Imm(3))],
                cond_branch(0x1030, eq0(2), 5, 4),
            ),
            blk(4, 0x1040, vec![], cond_branch(0x1040, ne0(3), 5, 6)),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            !out.contains("x0 == 0 || x1 != 0 || x2 == 0 || x3 != 0"),
            "full chain must not merge past a link with statements:\n{out}"
        );
        assert!(
            out.contains("v9 = 3"),
            "the link's statements must still be emitted:\n{out}"
        );
    }

    #[test]
    fn branch_chain_merges_to_statement_block_destination() {
        // The BuyAmmoPistol shape (0x32BB088 chain): a run of empty
        // test blocks followed by a block that does work. The empty
        // links merge into one `if (c1 || c2 || c3) goto T;` and the
        // work block is the fall-through destination — its statements
        // are emitted right after, in order, never skipped.
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(3, 0x1030, vec![], cond_branch(0x1030, eq0(2), 5, 4)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 9, Expr::Imm(3))],
                cond_branch(0x1040, ne0(3), 5, 6),
            ),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("x0 == 0 || x1 != 0 || x2 == 0"),
            "three empty links merge, work block is the destination:\n{out}"
        );
        assert!(
            out.find("x0 == 0 || x1 != 0 || x2 == 0").unwrap() < out.find("v9 = 3").unwrap(),
            "merged if comes before the destination's statements:\n{out}"
        );
        assert!(
            out.contains("v9 = 3"),
            "destination statements kept:\n{out}"
        );
        assert!(
            out.contains("x3 != 0"),
            "the destination's own branch still runs:\n{out}"
        );
    }

    #[test]
    fn multi_exit_loop_emits_exits_in_order() {
        // Loop {0,1,2} with two exits: 3 (via the latch test) and 4
        // (via a branch in the body). Both exit blocks fall through
        // to 5 (return). Exit 3 is the primary exit; exit 4 must be
        // emitted right after it, not as a far-away island.
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(
                1,
                0x1010,
                vec![],
                cond_branch(0x1010, cmp(BinOp::Eq, 1, 0), 4, 2),
            ),
            blk(
                2,
                0x1020,
                vec![],
                cond_branch(0x1020, cmp(BinOp::Eq, 2, 0), 3, 0),
            ),
            blk(
                3,
                0x1030,
                vec![assign(0x1030, 10, Expr::Imm(1))],
                BlockTerm::Fallthrough { next_block: 5 },
            ),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 11, Expr::Imm(2))],
                BlockTerm::Fallthrough { next_block: 5 },
            ),
            blk(5, 0x1050, vec![], ret(0x1050)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 4), (1, 2), (2, 3), (2, 0), (3, 5), (4, 5)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("do {") && out.contains("} while (v2 != 0);"),
            "latch test must become do-while:\n{out}"
        );
        let pos10 = out.find("v10 = 1").expect("exit 1 kept");
        let pos11 = out.find("v11 = 2").expect("exit 2 kept");
        assert!(pos10 < pos11, "primary exit before secondary exit:\n{out}");
        assert!(
            out.contains("goto label_1040;"),
            "branch to the second exit stays a goto inside the loop:\n{out}"
        );
        assert!(
            out.contains("label_1040:"),
            "second exit label is printed adjacently:\n{out}"
        );
        let loop_end = out.find("} while (v2 != 0);").unwrap();
        assert!(
            out.find("goto label_1040;").unwrap() < loop_end,
            "goto to second exit is inside the loop:\n{out}"
        );
    }

    #[test]
    fn switch_case_break_added_when_body_falls_through() {
        // All three cases flow to the merge block 3: each needs a
        // `break` (falling through would run the merge twice — once
        // via the case, once after the switch).
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                BlockTerm::Switch {
                    va: 0x1000,
                    index: var(9),
                    cases: vec![
                        (vec![0], Some(1), 0x1010),
                        (vec![1], Some(2), 0x1020),
                        (vec![2], Some(4), 0x1040),
                    ],
                    default_block: None,
                    default_va: None,
                },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 10, Expr::Imm(1))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 11, Expr::Imm(2))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 12, Expr::Imm(3))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 2), (0, 4), (1, 3), (2, 3), (4, 3)]);
        let out = render(&blocks, &cfg);
        assert_eq!(
            out.matches("break;").count(),
            3,
            "each fall-through case needs a break:\n{out}"
        );
    }

    #[test]
    fn switch_case_break_omitted_after_return_or_goto() {
        // Cases ending in `return` (or a goto, via the merge block
        // already visited) must not get a dead `break` after them.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                BlockTerm::Switch {
                    va: 0x1000,
                    index: var(9),
                    cases: vec![
                        (vec![0], Some(1), 0x1010),
                        (vec![1], Some(2), 0x1020),
                        (vec![2], Some(4), 0x1040),
                    ],
                    default_block: None,
                    default_va: None,
                },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 10, Expr::Imm(1))],
                ret(0x1010),
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 11, Expr::Imm(2))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 12, Expr::Imm(3))],
                ret(0x1040),
            ),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 2), (0, 4), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert_eq!(
            out.matches("break;").count(),
            0,
            "no dead break after return/goto cases:\n{out}"
        );
        assert!(out.contains("v10 = 1"), "case 0 kept:\n{out}");
        assert!(out.contains("v11 = 2"), "case 1 kept:\n{out}");
        assert!(out.contains("v12 = 3"), "case 2 kept:\n{out}");
    }

    #[test]
    fn switch_bounds_check_does_not_swallow_default() {
        // F-3.3: a bounds check `if (v9 > 12) goto default else goto
        // switch` must not be emitted as an `if` that swallows the
        // default block — the switch must print its `default:` arm.
        // 0: bounds check (true -> 2 default, false -> 1 switch)
        // 1: switch (case 0 -> 3, default -> 2)
        // 2: default body -> 3 ; 3: merge, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                cond_branch(0x1000, cmp(BinOp::UGt, 9, 12), 2, 1),
            ),
            blk(
                1,
                0x1010,
                vec![],
                BlockTerm::Switch {
                    va: 0x1010,
                    index: var(9),
                    cases: vec![(vec![0], Some(3), 0x1030)],
                    default_block: Some(2),
                    default_va: Some(0x1020),
                },
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 10, Expr::Imm(9))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 2), (0, 1), (1, 3), (1, 2), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("switch (v9)"),
            "switch must be printed:\n{out}"
        );
        assert!(
            out.contains("default:"),
            "default arm must be printed:\n{out}"
        );
        assert!(
            out.contains("v10 = 9"),
            "default body must be printed:\n{out}"
        );
        assert!(
            !out.contains("if ("),
            "bounds check must not be emitted as an if:\n{out}"
        );
    }
}
