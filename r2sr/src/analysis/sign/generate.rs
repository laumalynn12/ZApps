use super::*;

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

pub(super) fn sha256_masked(bytes: &[u8], mask: &[u8]) -> [u8; 32] {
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

