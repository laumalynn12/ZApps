use super::*;

pub struct SignIndex {
    items: Vec<SignItem>,
    by_hash: HashMap<[u8; 32], Vec<u32>>,
    by_graph: HashMap<SignGraph, Vec<u32>>,
    by_bbhash: HashMap<String, Vec<u32>>,
}

impl SignIndex {
    pub fn build(items: Vec<SignItem>) -> Self {
        let mut by_hash: HashMap<[u8; 32], Vec<u32>> = HashMap::new();
        let mut by_graph: HashMap<SignGraph, Vec<u32>> = HashMap::new();
        let mut by_bbhash: HashMap<String, Vec<u32>> = HashMap::new();
        for (i, item) in items.iter().enumerate() {
            let idx = i as u32;
            by_hash.entry(item.masked_hash()).or_default().push(idx);
            by_graph.entry(item.graph).or_default().push(idx);
            by_bbhash.entry(item.bbhash.clone()).or_default().push(idx);
        }
        SignIndex {
            items,
            by_hash,
            by_graph,
            by_bbhash,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn items(&self) -> &[SignItem] {
        &self.items
    }

    pub fn find_matches(
        &self,
        target: &SignItem,
        min_score: f64,
        limit: usize,
    ) -> Vec<SignMatch> {
        let mut seen: HashSet<u32> = HashSet::new();
        let mut candidates: Vec<u32> = Vec::new();
        let mut push_from = |list: Option<&Vec<u32>>, candidates: &mut Vec<u32>| {
            if let Some(list) = list {
                for &idx in list {
                    if seen.insert(idx) {
                        candidates.push(idx);
                    }
                }
            }
        };
        push_from(self.by_hash.get(&target.masked_hash()), &mut candidates);
        push_from(self.by_graph.get(&target.graph), &mut candidates);
        push_from(self.by_bbhash.get(&target.bbhash), &mut candidates);

        let mut out: Vec<SignMatch> = Vec::new();
        for idx in candidates {
            let cand = &self.items[idx as usize];
            let bscore = bytes_score(target, cand);
            let gscore = target.graph.score(&cand.graph);
            let score = (bscore + gscore) / 2.0;
            if score >= min_score {
                out.push(SignMatch {
                    name: cand.name.clone(),
                    addr: cand.addr,
                    score,
                    bytes_score: bscore,
                    graph_score: gscore,
                });
            }
        }
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.name.cmp(&b.name))
        });
        if limit > 0 {
            out.truncate(limit);
        }
        out
    }
}

