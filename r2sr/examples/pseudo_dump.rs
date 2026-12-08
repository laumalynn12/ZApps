use r2sr::analysis::session::AnalysisSession;
use r2sr::binary::demangle::DemangleScratch;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: pseudo_dump <so_path> [--limit N]");
        std::process::exit(2);
    };
    let mut limit = usize::MAX;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--limit" {
            if let Some(v) = args.get(i + 1) {
                limit = v.parse().unwrap_or(usize::MAX);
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
    let mut scratch = DemangleScratch::default();
    for f in sorted.into_iter().take(limit) {
        let name = f.display_name(&session.mmap, &session.elf, &mut scratch);
        println!("<<<FUNC 0x{:x} 0x{:x} {}", f.va, f.va + f.size, name);
        match session.decompile_function(f.va, 0) {
            Ok(code) => print!("{code}"),
            Err(e) => println!("// decompile error: {e}"),
        }
        println!("<<<END");
    }
}
