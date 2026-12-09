use r2sr::analysis::session::AnalysisSession;
use r2sr::binary::demangle::DemangleScratch;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: pseudo_dump <so_path> [--limit N | --sample N | --list | --va 0x...]");
        std::process::exit(2);
    };
    let mut limit = usize::MAX;
    let mut sample = 0usize;
    let mut list_only = false;
    let mut only_va: Option<u64> = None;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--va" {
            if let Some(v) = args.get(i + 1) {
                only_va = u64::from_str_radix(v.trim().trim_start_matches("0x"), 16).ok();
            }
            i += 2;
        } else if args[i] == "--list" {
            list_only = true;
            i += 1;
        } else if args[i] == "--limit" {
            if let Some(v) = args.get(i + 1) {
                limit = v.parse().unwrap_or(usize::MAX);
            }
            i += 2;
        } else if args[i] == "--sample" {
            if let Some(v) = args.get(i + 1) {
                sample = v.parse().unwrap_or(0);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    // Enrichment is deferred in open(); run it so discovery matches the app.
    session.run_enrichment();
    let funcs = session.functions_arc();
    let mut sorted: Vec<_> = funcs.iter().collect();
    sorted.sort_by_key(|f| f.va);
    // --sample N: stride evenly across all functions instead of taking the
    // first N by VA (which biases to PLT/init stubs on large stripped libs).
    let stride = if sample > 0 && !sorted.is_empty() {
        (sorted.len() + sample - 1) / sample
    } else {
        1
    };
    let mut taken = 0usize;
    let mut scratch = DemangleScratch::default();
    for (idx, f) in sorted.into_iter().enumerate() {
        if let Some(t) = only_va {
            if f.va != t {
                continue;
            }
        }
        if idx % stride != 0 {
            continue;
        }
        if sample > 0 && taken >= sample {
            break;
        }
        if sample == 0 && taken >= limit {
            break;
        }
        taken += 1;
        let name = f.display_name(&session.mmap, &session.elf, &mut scratch);
        println!("<<<FUNC 0x{:x} 0x{:x} {}", f.va, f.va + f.size, name);
        if list_only {
            println!("<<<END");
            continue;
        }
        match session.decompile_function(f.va, 0) {
            Ok(code) => print!("{code}"),
            Err(e) => println!("// decompile error: {e}"),
        }
        println!("<<<END");
    }
}
