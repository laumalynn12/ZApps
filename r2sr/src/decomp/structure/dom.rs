use super::*;

pub(super) fn compute_rpo(entry: usize, succs: &[Vec<usize>]) -> (Vec<usize>, Vec<Option<usize>>) {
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

pub(super) fn compute_idom(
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

pub(super) fn compute_ipdom(n: usize, succs: &[Vec<usize>], _blocks: &[LiftedBlock]) -> Vec<Option<usize>> {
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

pub(super) fn dominates(idom: &[Option<usize>], a: usize, mut b: usize) -> bool {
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
