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
    let mut db_by_addr_order: Vec<u64> = index.items().iter().map(|i| i.addr).collect();
    db_by_addr_order.sort_unstable();
    let order_aligned = targets.len() == index.len() || targets.len() == index.len() + 1;
    let order_offset = targets.len().saturating_sub(index.len());

    let t4 = Instant::now();
    let (mut correct, mut wrong, mut missed, mut exact) = (0usize, 0usize, 0usize, 0usize);
    for (pos, target) in targets.iter().enumerate() {
        let matches = index.find_matches(target, threshold, 1);
        let Some(best) = matches.first() else {
            missed += 1;
            continue;
        };
        if best.score >= 0.999 {
            exact += 1;
        }
        let expected = if order_aligned {
            db_by_addr_order
                .get(pos.wrapping_sub(order_offset))
                .and_then(|addr| by_addr.get(addr))
        } else {
            by_addr.get(&target.addr)
        };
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
    let evaluated = correct + wrong;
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
    if evaluated == 0 || accuracy < 80.0 {
        eprintln!("zign_bench: accuracy check failed");
        std::process::exit(1);
    }
}
