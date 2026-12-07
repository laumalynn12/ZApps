use r2sr::analysis::session::AnalysisSession;
use r2sr::analysis::sign::{generate_signatures, SignIndex, SignOptions};
use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

fn main() {
    let args: Vec<String> = env::args().collect();
    let (Some(orig_path), Some(stripped_path)) = (args.get(1), args.get(2)) else {
        eprintln!("Usage: zign_bench <orig.so> <stripped.so> [--no-refs] [--threshold F]");
        std::process::exit(2);
    };
    let mut include_refs = true;
    let mut threshold = 0.8f64;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--no-refs" => include_refs = false,
            "--threshold" => {
                threshold = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(threshold);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let cancel = AtomicBool::new(false);

    let t0 = Instant::now();
    let orig = AnalysisSession::open(orig_path).expect("open orig");
    orig.run_enrichment();
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;

    {
        let near: Vec<String> = orig
            .elf
            .arm_map
            .iter()
            .filter(|e| (0x2d0..0x320).contains(&e.va))
            .map(|e| format!("{:x}:{:?}p{}", e.va, e.mode, e.priority))
            .collect();
        println!(
            "[debug] orig arm_at_2e8={:?} near={near:?}",
            orig.elf.arm_mode_at(0x2e8)
        );
        if orig.elf.arch == r2sr::binary::elf::Arch::Arm {
            for (label, sess, va) in [("orig", &orig, 0x2e8u64)] {
                let cfg = sess.get_or_build_cfg(va);
                for b in &cfg.blocks {
                    println!(
                        "[debug] {label} blk {:x}..{:x} n={} tail={:?} first={} last={}",
                        b.start_va,
                        b.end_va,
                        b.insns.len(),
                        b.tail,
                        b.insns.first().map(|i| i.mnemonic.as_str()).unwrap_or(""),
                        b.insns.last().map(|i| i.mnemonic.as_str()).unwrap_or("")
                    );
                }
                for e in &cfg.edges {
                    println!(
                        "[debug] {label} edge {}->{:?} {:x} {:?}",
                        e.from_block, e.to_block, e.to_va, e.kind
                    );
                }
                for b in &cfg.blocks {
                    for i in &b.insns {
                        println!(
                            "[debug] {label} insn {:x} {} {}",
                            i.va, i.mnemonic, i.operands
                        );
                    }
                }
            }
        }
        if let Some(off) = orig.elf.va_to_offset(0x2e8) {
            let mut pos = off;
            let mut cur = 0x2e8u64;
            for _ in 0..6 {
                let Some(slice) = orig.mmap.get(pos..) else { break };
                let dec = r2sr::arch::decode_instruction_ex(
                    orig.elf.arch,
                    cur,
                    slice,
                    orig.elf.is_le,
                    false,
                );
                println!(
                    "[debug] orig-arm@{cur:x} {} {} len={} failed={}",
                    dec.mnemonic, dec.operands, dec.len, dec.decode_failed
                );
                if dec.len == 0 {
                    break;
                }
                pos += dec.len as usize;
                cur += dec.len as u64;
            }
        }
    }
    let t1 = Instant::now();
    let db_items = generate_signatures(
        &orig,
        &SignOptions {
            min_size: 16,
            named_only: true,
            include_refs,
        },
        &cancel,
    );
    let gen_db_s = t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    let stripped = AnalysisSession::open(stripped_path).expect("open stripped");
    stripped.run_enrichment();
    {
        let funcs = stripped.functions_arc();
        let interesting: Vec<String> = stripped
            .elf
            .sections
            .iter()
            .filter(|s| {
                s.name.contains("exidx")
                    || s.name.contains("extab")
                    || s.name.contains("eh_frame")
                    || s.name == ".text"
            })
            .map(|s| format!("{}@{:#x}+{:#x}", s.name, s.addr, s.size))
            .collect();
        println!(
            "[debug] stripped arm_map_len={} arm_map_first={:?} sections={interesting:?}",
            stripped.elf.arm_map.len(),
            stripped
                .elf
                .arm_map
                .iter()
                .take(5)
                .map(|e| format!("{:x}:{:?}", e.va, e.mode))
                .collect::<Vec<_>>()
        );
        println!(
            "[debug] stripped discovery funcs={} first={:?}",
            funcs.len(),
            funcs
                .iter()
                .take(8)
                .map(|f| format!("{:x}:{}:named={}", f.va, f.size, f.is_named))
                .collect::<Vec<_>>()
        );
        for f in funcs.iter().take(3) {
            let cfg = stripped.get_or_build_cfg(f.va);
            println!(
                "[debug] cfg {:x} blocks={} edges={}",
                f.va,
                cfg.blocks.len(),
                cfg.edges.len()
            );
            if f.va == funcs.first().map(|x| x.va).unwrap_or(u64::MAX) {
                for b in &cfg.blocks {
                    println!(
                        "[debug] stripped blk {:x}..{:x} n={} tail={:?} first={} last={}",
                        b.start_va,
                        b.end_va,
                        b.insns.len(),
                        b.tail,
                        b.insns.first().map(|i| i.mnemonic.as_str()).unwrap_or(""),
                        b.insns.last().map(|i| i.mnemonic.as_str()).unwrap_or("")
                    );
                }
                for e in &cfg.edges {
                    println!(
                        "[debug] stripped edge {}->{:?} {:x} {:?}",
                        e.from_block, e.to_block, e.to_va, e.kind
                    );
                }
            }
        }
        if let Some(f) = funcs.iter().find(|f| !f.is_named) {
            if let Some(off) = stripped.elf.va_to_offset(f.va) {
                let bytes = &stripped.mmap[off..(off + 24).min(stripped.mmap.len())];
                println!(
                    "[debug] first_func {:x} bytes={}",
                    f.va,
                    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
                );
                let mut pos = off;
                let mut cur = f.va;
                for _ in 0..8 {
                    let Some(slice) = stripped.mmap.get(pos..) else { break };
                    let dec = r2sr::arch::decode_instruction_ex(
                        stripped.elf.arch,
                        cur,
                        slice,
                        stripped.elf.is_le,
                        true,
                    );
                    println!(
                        "[debug] thumb@{cur:x} {} {} len={} failed={}",
                        dec.mnemonic, dec.operands, dec.len, dec.decode_failed
                    );
                    if dec.len == 0 {
                        break;
                    }
                    pos += dec.len as usize;
                    cur += dec.len as u64;
                }
            }
        }
    }
    let stripped_items = generate_signatures(
        &stripped,
        &SignOptions {
            min_size: 16,
            named_only: false,
            include_refs,
        },
        &cancel,
    );
    let gen_stripped_s = t2.elapsed().as_secs_f64();

    let t3 = Instant::now();
    let db_names: HashSet<String> = db_items.iter().map(|i| i.name.clone()).collect();
    let by_addr: HashMap<u64, String> = db_items
        .iter()
        .map(|i| (i.addr, i.name.clone()))
        .collect();
    let index = SignIndex::build(db_items);
    let index_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let mut targets: Vec<_> = stripped_items
        .iter()
        .filter(|i| i.name.starts_with("sub_"))
        .collect();
    targets.sort_by_key(|i| i.addr);
    let mut db_func_addrs: Vec<u64> = index
        .items()
        .iter()
        .filter(|i| !i.name.contains("@plt"))
        .map(|i| i.addr)
        .collect();
    db_func_addrs.sort_unstable();
    let addr_delta = match (targets.first(), db_func_addrs.first()) {
        (Some(first_target), Some(first_db)) => {
            first_target.addr.wrapping_sub(*first_db)
        }
        _ => 0,
    };

    let mut db_sorted: Vec<_> = index.items().iter().collect();
    db_sorted.sort_by_key(|i| i.addr);
    let db_first: Vec<String> = db_sorted
        .iter()
        .take(10)
        .map(|i| format!("{}@{:#x}", i.name, i.addr))
        .collect();
    let mut stripped_sorted: Vec<_> = stripped_items.iter().collect();
    stripped_sorted.sort_by_key(|i| i.addr);
    let stripped_first: Vec<String> = stripped_sorted
        .iter()
        .take(10)
        .map(|i| format!("{}@{:#x}", i.name, i.addr))
        .collect();
    println!("[debug] db_first={db_first:?}");
    println!("[debug] stripped_first={stripped_first:?}");

    let t4 = Instant::now();
    let (mut correct, mut wrong, mut missed, mut exact) = (0usize, 0usize, 0usize, 0usize);
    let mut debug_left = 3usize;
    for (pos, target) in targets.iter().enumerate() {
        let _ = pos;
        let expected = by_addr.get(&target.addr.wrapping_sub(addr_delta));
        let matches = index.find_matches(target, threshold, 1);
        let best = matches.first();
        let is_correct = match (expected, best) {
            (Some(name), Some(best)) => best.name.as_str() == name.as_str(),
            (None, Some(best)) => db_names.contains(&best.name),
            _ => false,
        };
        if !is_correct && debug_left > 0 {
            debug_left -= 1;
            let any = index.find_matches(target, 0.0, 1);
            println!(
                "[debug] target={}@{:#x} expected={:?} best={:?}",
                target.name,
                target.addr,
                expected,
                any.first()
            );
            if let Some(expected_name) = expected {
                if let Some(exp_item) = index.items().iter().find(|i| &i.name == expected_name) {
                    println!(
                        "[debug] cmp target_size={} exp_size={} tgraph={:?} egraph={:?} tbb={} ebb={} bscore={:.3} thash_eq={}",
                        target.size,
                        exp_item.size,
                        target.graph,
                        exp_item.graph,
                        &target.bbhash[..8],
                        &exp_item.bbhash[..8],
                        r2sr::analysis::sign::bytes_score(target, exp_item),
                        target.masked_hash() == exp_item.masked_hash()
                    );
                    let mdiffs: Vec<String> = (0..target
                        .bytes
                        .len()
                        .min(exp_item.bytes.len()))
                        .filter(|&o| target.mask[o] != exp_item.mask[o])
                        .take(16)
                        .map(|o| {
                            format!(
                                "{o:#x}:t{:02x}/e{:02x}@{:02x}",
                                target.mask[o], exp_item.mask[o], target.bytes[o]
                            )
                        })
                        .collect();
                    println!("[debug] mask_diffs={mdiffs:?} nmask_diff={}", (0..target.bytes.len().min(exp_item.bytes.len())).filter(|&o| target.mask[o] != exp_item.mask[o]).count());
                    let mut shown = 0;
                    for off in 0..target.bytes.len().min(exp_item.bytes.len()) {
                        let m = target.mask[off] & exp_item.mask[off];
                        if target.bytes[off] & m != exp_item.bytes[off] & m && shown < 8 {
                            println!(
                                "[debug] diff@{off:#x} target={:02x} cand={:02x} mask={:02x} graph_t={:?} graph_e={:?}",
                                target.bytes[off], exp_item.bytes[off], m, target.graph, exp_item.graph
                            );
                            shown += 1;
                        }
                    }
                }
            }
        }
        let Some(best) = best else {
            missed += 1;
            continue;
        };
        if best.score >= 0.999 {
            exact += 1;
        }
        match expected {
            Some(name) if best.name.as_str() == name.as_str() => correct += 1,
            Some(_) => wrong += 1,
            None => {
                if db_names.contains(&best.name) {
                    correct += 1;
                } else {
                    wrong += 1;
                }
            }
        }
    }
    let match_ms = t4.elapsed().as_secs_f64() * 1000.0;
    let evaluated = targets.len();
    let accuracy = if evaluated > 0 {
        correct as f64 / evaluated as f64 * 100.0
    } else {
        0.0
    };

    println!(
        "[stage] open_orig_ms={open_ms:.2} generate_db_ms={:.2} db_funcs={} ({:.0} funcs/s)",
        gen_db_s * 1000.0,
        index.len(),
        index.len() as f64 / gen_db_s.max(0.001)
    );
    println!(
        "[stage] generate_stripped_ms={:.2} stripped_funcs={} ({:.0} funcs/s)",
        gen_stripped_s * 1000.0,
        stripped_items.len(),
        stripped_items.len() as f64 / gen_stripped_s.max(0.001)
    );
    println!(
        "[stage] index_build_ms={index_ms:.2} match_ms={match_ms:.2} targets={} correct={correct} wrong={wrong} missed={missed} exact={exact} accuracy={accuracy:.1}%",
        targets.len()
    );

    if targets.is_empty() {
        let sample: Vec<&str> = stripped_items
            .iter()
            .take(8)
            .map(|i| i.name.as_str())
            .collect();
        eprintln!("zign_bench: no sub_ targets; stripped sample={sample:?}");
    }
    if evaluated == 0 || targets.len() < 40 || accuracy < 80.0 {
        eprintln!("zign_bench: accuracy check failed");
        std::process::exit(1);
    }
}
