//! Function signatures for matching stripped functions across builds.
//!
//! A signature identifies a function independently of its address: the
//! masked instruction bytes (address immediates cleared), the CFG metric
//! tuple, a hash over the basic-block bytes, and the names of referenced
//! callees/strings plus callers. Signatures are generated from a library
//! that still has symbols and applied to a stripped build of (nearly) the
//! same code.

use crate::analysis::cfg::{CfgEdgeKind, FunctionCfg};
use crate::analysis::session::AnalysisSession;
use crate::analysis::xrefs::step_adrp_state;
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::Arch;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignGraph {
    pub cc: i32,
    pub nbbs: i32,
    pub edges: i32,
    pub ebbs: i32,
    pub bbsum: usize,
}

impl SignGraph {
    fn from_cfg(cfg: &FunctionCfg) -> Self {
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

    fn field_score(a: i64, b: i64) -> f64 {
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
    fn default() -> Self {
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

struct FlatInsn {
    va: u64,
    len: u8,
    raw: [u8; 16],
    mask: [u8; 16],
    adrp_reg: Option<u8>,
    add_rn: Option<u8>,
    sub_rn: Option<u8>,
    a64_written: u32,
    arm_movw: Option<u8>,
    arm_movt: Option<u8>,
}

fn mask_bits(mask: &mut [u8; 16], total_bytes: usize, is_le: bool, ranges: &[(u8, u8)]) {
    for &(lo, hi) in ranges {
        let mut bit = lo;
        while bit <= hi {
            let byte_idx = if is_le {
                (bit / 8) as usize
            } else {
                total_bytes.saturating_sub(1) - (bit / 8) as usize
            };
            if byte_idx < mask.len() {
                mask[byte_idx] &= !(1u8 << (bit % 8));
            }
            bit = bit.saturating_add(1);
        }
    }
}

fn apply_stateful_masks(flat: &mut [FlatInsn], arch: Arch, is_le: bool) {
    match arch {
        Arch::AArch64 => {
            let mut last_adrp: [Option<usize>; 32] = [None; 32];
            let mut last_movz: [Option<usize>; 32] = [None; 32];
            for i in 0..flat.len() {
                if is_le && (flat[i].len as usize) >= 4 {
                    let w = u32::from_le_bytes([
                        flat[i].raw[0],
                        flat[i].raw[1],
                        flat[i].raw[2],
                        flat[i].raw[3],
                    ]);
                    let opc = (w >> 29) & 0x3;
                    let rd = (w & 31) as usize;
                    if ((w >> 23) & 0x3F) == 0b100101 && opc >= 2 {
                        if opc == 2 {
                            last_movz[rd] = Some(i);
                        } else if let Some(pi) = last_movz[rd] {
                            if i - pi <= 6 {
                                mask_bits(&mut flat[pi].mask, 4, true, &[(5, 20)]);
                                mask_bits(&mut flat[i].mask, 4, true, &[(5, 20)]);
                            }
                            last_movz[rd] = None;
                        }
                    }
                }
                let pair_rn = flat[i].add_rn.or(flat[i].sub_rn);
                if let Some(rn) = pair_rn {
                    if let Some(pi) = last_adrp[(rn & 31) as usize] {
                        if i - pi <= 64 {
                            mask_bits(&mut flat[i].mask, flat[i].len as usize, is_le, &[(10, 21)]);
                        }
                    }
                }
                let mut written = flat[i].a64_written;
                while written != 0 {
                    let bit = written.trailing_zeros() as usize;
                    if bit < 32 {
                        last_adrp[bit] = None;
                    }
                    written &= written - 1;
                }
                if let Some(r) = flat[i].adrp_reg {
                    last_adrp[(r & 31) as usize] = Some(i);
                }
            }
        }
        Arch::Arm => {
            if !is_le {
                return;
            }
            let mut last_movw: [Option<usize>; 16] = [None; 16];
            for i in 0..flat.len() {
                if let Some(r) = flat[i].arm_movw {
                    last_movw[(r & 15) as usize] = Some(i);
                }
                if let Some(r) = flat[i].arm_movt {
                    if let Some(pi) = last_movw[(r & 15) as usize] {
                        if i - pi <= 6 {
                            let hw1 = u16::from_le_bytes([flat[i].raw[0], flat[i].raw[1]]);
                            let thumb2 = flat[i].len >= 4 && (hw1 >> 11) == 0b11110;
                            let masks: [u8; 4] = if thumb2 {
                                [0xF0, 0xFB, 0x00, 0x8F]
                            } else {
                                [0x00, 0xF0, 0xF0, 0xFF]
                            };
                            for k in 0..4 {
                                flat[pi].mask[k] &= masks[k];
                                flat[i].mask[k] &= masks[k];
                            }
                            last_movw[(r & 15) as usize] = None;
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn ref_label(
    session: &AnalysisSession,
    name_map: &HashMap<u64, String>,
    target: u64,
) -> Option<String> {
    if let Some(entry) = session.lookup_string_pub(target) {
        let preview = entry.read_preview(&session.mmap, 48);
        if !preview.is_empty() {
            return Some(format!("str:{preview}"));
        }
    }
    if let Some(name) = name_map.get(&target) {
        return Some(name.clone());
    }
    session.lookup_symbol_pub(target).map(|c| c.into_owned())
}

pub fn generate_signatures(
    session: &AnalysisSession,
    options: &SignOptions,
    cancel: &AtomicBool,
) -> Vec<SignItem> {
    let funcs = session.functions_arc();
    let mut scratch = DemangleScratch::default();
    let mut name_map: HashMap<u64, String> = HashMap::with_capacity(funcs.len());
    for f in funcs.iter() {
        name_map.insert(
            f.va,
            f.display_name(&session.mmap, &session.elf, &mut scratch),
        );
    }

    let mut items: Vec<SignItem> = Vec::new();
    let mut caller_map: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut seen_addrs: HashSet<u64> = HashSet::new();

    for f in funcs.iter() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if !seen_addrs.insert(f.va) {
            continue;
        }
        if f.va == 0 || (f.size as usize) < options.min_size {
            continue;
        }
        let raw_name = f
            .raw_name(&session.mmap, &session.elf)
            .map(|c| c.into_owned());
        if options.named_only && raw_name.is_none() {
            continue;
        }
        let demangled = name_map
            .get(&f.va)
            .cloned()
            .unwrap_or_else(|| format!("sub_{:X}", f.va));
        let cfg = session.get_or_build_cfg(f.va);
        if cfg.blocks.is_empty() {
            continue;
        }

        let mut sorted_blocks: Vec<&crate::analysis::cfg::BasicBlock> =
            cfg.blocks.iter().collect();
        sorted_blocks.sort_by_key(|b| b.start_va);

        let mut refs: BTreeSet<String> = BTreeSet::new();
        if options.include_refs {
            let mut pages: [Option<(u64, usize)>; 32] = [None; 32];
            let mut idx = 0usize;
            for block in &sorted_blocks {
                for insn in &block.insns {
                    if insn.decode_failed {
                        continue;
                    }
                    if insn.is_call {
                        if let Some(t) = insn.branch_target {
                            caller_map.entry(t).or_default().push(f.va);
                            if let Some(label) = ref_label(session, &name_map, t) {
                                refs.insert(label);
                            }
                        }
                    } else if insn.is_jump {
                        if let Some(t) = insn.branch_target {
                            if t != f.va && name_map.contains_key(&t) {
                                caller_map.entry(t).or_default().push(f.va);
                            }
                        }
                    }
                    if let Some(t) = insn.literal_va {
                        if let Some(label) = ref_label(session, &name_map, t) {
                            refs.insert(label);
                        }
                    }
                    if let Some((t, _kind)) = step_adrp_state(&mut pages, idx, insn) {
                        if let Some(label) = ref_label(session, &name_map, t) {
                            refs.insert(label);
                        }
                    }
                    idx += 1;
                }
            }
            for edge in &cfg.edges {
                if edge.kind == CfgEdgeKind::TailCall {
                    caller_map.entry(edge.to_va).or_default().push(f.va);
                }
            }
        }

        let mut flat: Vec<FlatInsn> = Vec::new();
        for block in &sorted_blocks {
            for insn in &block.insns {
                if insn.decode_failed || insn.len == 0 {
                    continue;
                }
                flat.push(FlatInsn {
                    va: insn.va,
                    len: insn.len,
                    raw: insn.raw,
                    mask: insn.addr_mask,
                    adrp_reg: insn.adrp_reg.map(|(r, _)| r),
                    add_rn: insn.add_imm_pair.map(|(_, rn, _)| rn),
                    sub_rn: insn.sub_imm_pair.map(|(_, rn, _)| rn),
                    a64_written: insn.a64_regs_written,
                    arm_movw: insn.arm_movw.map(|(r, _)| r),
                    arm_movt: insn.arm_movt.map(|(r, _)| r),
                });
            }
        }
        if flat.is_empty() {
            continue;
        }
        flat.sort_by_key(|i| i.va);
        apply_stateful_masks(&mut flat, session.elf.arch, session.elf.is_le);

        let start = flat.first().map(|i| i.va).unwrap_or(f.va);
        let end = flat
            .iter()
            .map(|i| i.va.saturating_add(i.len as u64))
            .max()
            .unwrap_or(start);
        let span = (end - start) as usize;
        if span == 0 || span > 0x10_0000 {
            continue;
        }
        let mut bytes = vec![0u8; span];
        let mut mask = vec![0u8; span];
        for insn in &flat {
            let off = (insn.va - start) as usize;
            let len = insn.len as usize;
            if off + len > span {
                continue;
            }
            bytes[off..off + len].copy_from_slice(&insn.raw[..len]);
            mask[off..off + len].copy_from_slice(&insn.mask[..len]);
        }

        let mut hasher = Sha256::new();
        for block in &sorted_blocks {
            for insn in &block.insns {
                if !insn.decode_failed {
                    hasher.update(&insn.raw[..insn.len as usize]);
                }
            }
        }
        let bbhash = hex_encode(&hasher.finalize());

        items.push(SignItem {
            name: demangled.clone(),
            raw_name: raw_name.unwrap_or_else(|| demangled.clone()),
            demangled,
            addr: f.va,
            size: span,
            bytes,
            mask,
            graph: SignGraph::from_cfg(&cfg),
            bbhash,
            refs: refs.into_iter().collect(),
            xrefs: Vec::new(),
            collisions: Vec::new(),
        });
    }

    for item in items.iter_mut() {
        if let Some(callers) = caller_map.get(&item.addr) {
            let mut names: BTreeSet<String> = BTreeSet::new();
            for caller in callers {
                if *caller != item.addr {
                    if let Some(n) = name_map.get(caller) {
                        names.insert(n.clone());
                    }
                }
            }
            item.xrefs = names.into_iter().collect();
        }
    }

    let mut groups: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for item in &items {
        groups
            .entry(item.masked_hash())
            .or_default()
            .push(item.name.clone());
    }
    for item in items.iter_mut() {
        if let Some(names) = groups.get(&item.masked_hash()) {
            if names.len() > 1 {
                let mut collisions: Vec<String> = names
                    .iter()
                    .filter(|n| *n != &item.name)
                    .cloned()
                    .collect();
                collisions.sort();
                collisions.dedup();
                item.collisions = collisions;
            }
        }
    }

    items
}

fn sha256_masked(bytes: &[u8], mask: &[u8]) -> [u8; 32] {
    let n = bytes.len().min(mask.len());
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 4096];
    let mut pos = 0usize;
    while pos < n {
        let take = (n - pos).min(buf.len());
        for j in 0..take {
            buf[j] = bytes[pos + j] & mask[pos + j];
        }
        hasher.update(&buf[..take]);
        pos += take;
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn bytes_score(a: &SignItem, b: &SignItem) -> f64 {
    let n = a.bytes.len().min(b.bytes.len());
    let denom = a.bytes.len().max(b.bytes.len());
    if denom == 0 {
        return 1.0;
    }
    let mut eq = 0usize;
    for i in 0..n {
        let m = a.mask[i] & b.mask[i];
        if a.bytes[i] & m == b.bytes[i] & m {
            eq += 1;
        }
    }
    eq as f64 / denom as f64
}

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

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(HEX_DIGITS[(b >> 4) as usize] as char);
        s.push(HEX_DIGITS[(b & 15) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("invalid hex digit".to_string()),
    }
}

fn esc(s: &str) -> String {
    if s.is_empty() {
        return "-".to_string();
    }
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_DIGITS[(b >> 4) as usize] as char);
            out.push(HEX_DIGITS[(b & 15) as usize] as char);
        }
    }
    out
}

fn unesc(s: &str) -> Result<String, String> {
    if s == "-" {
        return Ok(String::new());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated escape".to_string());
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn join_esc(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.iter().map(|s| esc(s)).collect::<Vec<_>>().join(",")
    }
}

fn split_esc(s: &str) -> Result<Vec<String>, String> {
    if s == "-" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        out.push(unesc(part)?);
    }
    Ok(out)
}

pub fn serialize_signatures(items: &[SignItem]) -> String {
    let mut out = String::from("zapp-sign-v1\n");
    for item in items {
        out.push_str(&format!(
            "@ {} {} {} {} {} {},{},{},{},{} {} {}\n",
            esc(&item.name),
            esc(&item.raw_name),
            esc(&item.demangled),
            item.addr,
            item.size,
            item.graph.cc,
            item.graph.nbbs,
            item.graph.edges,
            item.graph.ebbs,
            item.graph.bbsum,
            item.bbhash,
            join_esc(&item.collisions)
        ));
        out.push_str(&format!("bytes {}\n", hex_encode(&item.bytes)));
        out.push_str(&format!("mask {}\n", hex_encode(&item.mask)));
        out.push_str(&format!("refs {}\n", join_esc(&item.refs)));
        out.push_str(&format!("xrefs {}\n", join_esc(&item.xrefs)));
    }
    out
}

pub fn parse_signatures(text: &str) -> Result<Vec<SignItem>, String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().copied() != Some("zapp-sign-v1") {
        return Err("missing zapp-sign-v1 header".to_string());
    }
    let mut items = Vec::new();
    let mut idx = 1usize;
    while idx < lines.len() {
        let line = lines[idx];
        if line.is_empty() {
            idx += 1;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 9 || fields[0] != "@" {
            return Err(format!("line {}: malformed item header", idx + 1));
        }
        let addr: u64 = fields[4]
            .parse()
            .map_err(|_| format!("line {}: bad addr", idx + 1))?;
        let size: usize = fields[5]
            .parse()
            .map_err(|_| format!("line {}: bad size", idx + 1))?;
        let graph_parts: Vec<&str> = fields[6].split(',').collect();
        if graph_parts.len() != 5 {
            return Err(format!("line {}: bad graph", idx + 1));
        }
        let mut nums = [0i64; 5];
        for (k, part) in graph_parts.iter().enumerate() {
            nums[k] = part
                .parse()
                .map_err(|_| format!("line {}: bad graph number", idx + 1))?;
        }
        let graph = SignGraph {
            cc: nums[0] as i32,
            nbbs: nums[1] as i32,
            edges: nums[2] as i32,
            ebbs: nums[3] as i32,
            bbsum: nums[4] as usize,
        };
        let name = unesc(fields[1])?;
        let raw_name = unesc(fields[2])?;
        let demangled = unesc(fields[3])?;
        let bbhash = fields[7].to_string();
        let collisions = split_esc(fields[8])?;

        let bytes_line = lines
            .get(idx + 1)
            .ok_or_else(|| "truncated item".to_string())?;
        let mask_line = lines
            .get(idx + 2)
            .ok_or_else(|| "truncated item".to_string())?;
        let refs_line = lines
            .get(idx + 3)
            .ok_or_else(|| "truncated item".to_string())?;
        let xrefs_line = lines
            .get(idx + 4)
            .ok_or_else(|| "truncated item".to_string())?;
        let bytes_hex = bytes_line
            .strip_prefix("bytes ")
            .ok_or_else(|| format!("line {}: expected bytes", idx + 2))?;
        let mask_hex = mask_line
            .strip_prefix("mask ")
            .ok_or_else(|| format!("line {}: expected mask", idx + 3))?;
        let refs_part = refs_line
            .strip_prefix("refs ")
            .ok_or_else(|| format!("line {}: expected refs", idx + 4))?;
        let xrefs_part = xrefs_line
            .strip_prefix("xrefs ")
            .ok_or_else(|| format!("line {}: expected xrefs", idx + 5))?;
        let bytes = hex_decode(bytes_hex)?;
        let mask = hex_decode(mask_hex)?;
        if bytes.len() != mask.len() || bytes.len() != size {
            return Err(format!("line {}: size mismatch", idx + 1));
        }
        items.push(SignItem {
            name,
            raw_name,
            demangled,
            addr,
            size,
            bytes,
            mask,
            graph,
            bbhash,
            refs: split_esc(refs_part)?,
            xrefs: split_esc(xrefs_part)?,
            collisions,
        });
        idx += 5;
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> SignGraph {
        SignGraph {
            cc: 3,
            nbbs: 4,
            edges: 5,
            ebbs: 3,
            bbsum: 64,
        }
    }

    fn item(name: &str, bytes: &[u8], mask: &[u8]) -> SignItem {
        SignItem {
            name: name.to_string(),
            raw_name: name.to_string(),
            demangled: name.to_string(),
            addr: 0x1000,
            size: bytes.len(),
            bytes: bytes.to_vec(),
            mask: mask.to_vec(),
            graph: graph(),
            bbhash: "bb".to_string(),
            refs: vec!["str:hello world".to_string()],
            xrefs: vec![],
            collisions: vec![],
        }
    }

    #[test]
    fn masked_duplicates_score_one() {
        let a = item("f", &[1, 2, 3, 4], &[0xFF, 0x00, 0xFF, 0xFF]);
        let b = item("f", &[1, 9, 3, 4], &[0xFF, 0x00, 0xFF, 0xFF]);
        assert_eq!(bytes_score(&a, &b), 1.0);
        assert_eq!(a.masked_hash(), b.masked_hash());
        assert!(a.masked_equal(&b));
    }

    #[test]
    fn graph_score_exact_is_one() {
        assert_eq!(graph().score(&graph()), 1.0);
        let other = SignGraph {
            cc: 9,
            ..graph()
        };
        assert!(other.score(&graph()) < 1.0);
    }

    #[test]
    fn find_matches_prefers_exact() {
        let db = vec![
            item("alpha", &[1, 2, 3, 4], &[0xFF; 4]),
            item("beta", &[9, 9, 9, 9], &[0xFF; 4]),
        ];
        let index = SignIndex::build(db);
        let target = item("sub_1000", &[1, 2, 3, 4], &[0xFF; 4]);
        let matches = index.find_matches(&target, 0.5, 0);
        assert!(!matches.is_empty());
        assert_eq!(matches[0].name, "alpha");
        assert_eq!(matches[0].score, 1.0);
    }

    #[test]
    fn serialize_roundtrip() {
        let mut original = item("some func (int)", &[0xAA, 0xBB], &[0xFF, 0x0F]);
        original.raw_name = "_Z3fooi".to_string();
        original.demangled = "foo(int)".to_string();
        original.xrefs = vec!["caller, one".to_string()];
        original.collisions = vec!["other".to_string()];
        let text = serialize_signatures(&[original.clone()]);
        let parsed = parse_signatures(&text).expect("parse");
        assert_eq!(parsed.len(), 1);
        let got = &parsed[0];
        assert_eq!(got.name, original.name);
        assert_eq!(got.raw_name, original.raw_name);
        assert_eq!(got.demangled, original.demangled);
        assert_eq!(got.bytes, original.bytes);
        assert_eq!(got.mask, original.mask);
        assert_eq!(got.graph, original.graph);
        assert_eq!(got.refs, original.refs);
        assert_eq!(got.xrefs, original.xrefs);
        assert_eq!(got.collisions, original.collisions);
    }
}
