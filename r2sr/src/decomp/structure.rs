//! Control-flow structuring via Dominators + Post-Dominators into AST nodes with goto fallback.

use crate::analysis::cfg::FunctionCfg;
use crate::decomp::ir::{BlockTerm, Expr, LiftedBlock, Stmt};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone)]
pub enum StructuredItem {
    Label { block_id: usize, va: u64 },
    BlockStmts { stmts: Vec<Stmt> },
    Return { va: u64, value: Option<Expr> },
    TailCall { va: u64, target_va: Option<u64>, target: String, args: Vec<Expr> },
    IndirectJump { va: u64, target: Expr },
    Comment { text: String },
    Goto { target_block: Option<usize>, target_va: u64 },
    Break,
    Continue,
    If {
        cond: Expr,
        then_body: Vec<StructuredItem>,
        else_body: Vec<StructuredItem>,
    },
    While {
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
    for u in 0..n {
        for &h in &succs[u] {
            if dominates(&idom, h, u) {
                let body_set = collect_natural_loop(h, u, &preds, &idom);
                loops.entry(h).or_default().extend(body_set);
            }
        }
    }

    let mut ctx = StructCtx {
        blocks,
        succs: &succs,
        idom: &idom,
        ipdom: &ipdom,
        loops: &loops,
        visited: vec![false; n],
        referenced_labels: BTreeSet::new(),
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
    idom: &'a [Option<usize>],
    ipdom: &'a [Option<usize>],
    loops: &'a BTreeMap<usize, BTreeSet<usize>>,
    visited: Vec<bool>,
    referenced_labels: BTreeSet<usize>,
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
                let break_target = self.find_single_loop_exit(bid, loop_nodes);
                let inner_loop = LoopScope {
                    header: bid,
                    nodes: loop_nodes,
                    break_target,
                };
                let mut loop_body = Vec::new();
                self.emit_single_block_and_step(bid, stop_blk, Some(inner_loop), &mut loop_body, depth + 1);
                out.push(StructuredItem::While { body: loop_body });
                cur = break_target;
                continue;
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
                let merge = self
                    .ipdom
                    .get(bid)
                    .copied()
                    .flatten()
                    .filter(|&m| m < self.blocks.len() && m != bid);
                let inner_stop = merge.or(stop_blk);

                let tb_avail = true_block
                    .filter(|&b| b < self.blocks.len() && !self.visited[b] && Some(b) != inner_stop && self.in_same_loop(b, active_loop));
                let fb_avail = false_block
                    .filter(|&b| b < self.blocks.len() && !self.visited[b] && Some(b) != inner_stop && self.in_same_loop(b, active_loop));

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
                        } else if Some(fb) == stop_blk {
                            out.push(StructuredItem::If {
                                cond: cond.clone(),
                                then_body: then_jump,
                                else_body: Vec::new(),
                            });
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
                let mut rendered_cases = Vec::with_capacity(cases.len());
                for (nums, tb_opt, t_va) in cases {
                    let mut cbody = Vec::new();
                    if let Some(tb) = *tb_opt {
                        if !self.visited[tb] && Some(tb) != inner_stop {
                            self.emit_region(tb, inner_stop, active_loop, &mut cbody, depth + 1);
                            cbody.push(StructuredItem::Break);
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
                let mut def_body = Vec::new();
                if let Some(db) = *default_block {
                    if !self.visited[db] && Some(db) != inner_stop {
                        self.emit_region(db, inner_stop, active_loop, &mut def_body, depth + 1);
                    }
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
            target_block: if tb < self.blocks.len() { Some(tb) } else { None },
            target_va: t_va,
        });
    }

    fn in_same_loop(&self, b: usize, active_loop: Option<LoopScope<'a>>) -> bool {
        match active_loop {
            Some(lp) => lp.nodes.contains(&b),
            None => true,
        }
    }

    fn find_single_loop_exit(&self, header: usize, loop_nodes: &BTreeSet<usize>) -> Option<usize> {
        let mut exits = BTreeSet::new();
        for &u in loop_nodes {
            for &v in &self.succs[u] {
                if !loop_nodes.contains(&v) {
                    exits.insert(v);
                }
            }
        }
        if exits.len() == 1 {
            return exits.into_iter().next();
        }
        self.ipdom
            .get(header)
            .copied()
            .flatten()
            .filter(|m| *m < self.blocks.len() && !loop_nodes.contains(m))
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
                let Some(next) = idom[b1] else { break; };
                if next == b1 { break; }
                b1 = next;
            }
            while rpo_pos[b2].unwrap_or(usize::MAX) > rpo_pos[b1].unwrap_or(usize::MAX) {
                let Some(next) = idom[b2] else { break; };
                if next == b2 { break; }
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
