//! TEMPORARY profiling scratch for the open() path (opt baseline).
//! Replicates `AnalysisSession::open` step-by-step with per-step timers.
//! Read-only w.r.t. the library: no instrumentation inside src/.
//! Usage: opt_profile <so_path> [iters]
//!
//! Steps timed (mirroring `AnalysisSession::open_file_range`):
//!   1. File::open + metadata
//!   2. Mmap::map + advise(WillNeed)
//!   3. ElfBinary::parse_fast
//!   4. parallel scope: scan_strings || discover_layer1_functions
//!      (each thread timed separately; wall = max)
//! Plus drill-downs (run once per iteration, after the open replica):
//!   D1. ElfBinary::parse (eager: + .eh_frame + relocs) vs parse_fast
//!   D2. lazy elf.unwinds() + elf.relocs() after a parse_fast
//!   D3. bare symbol loop (count STT_FUNC/PLT, no alloc) vs full
//!       discover_layer1_functions -> sort/dedup/size-fill cost estimate
//!   D4. real AnalysisSession::open for cross-check (sum of steps vs open)

use r2sr::analysis::functions::discover_layer1_functions;
use r2sr::analysis::session::AnalysisSession;
use r2sr::analysis::strings::scan_strings;
use r2sr::binary::elf::{ElfBinary, SymbolKind};
use std::env;
use std::fs::File;
use std::time::{Duration, Instant};

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: opt_profile <so_path> [iters]");
        std::process::exit(2);
    };
    let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);

    for it in 0..iters {
        // --- replicate open() ---
        let t0 = Instant::now();
        let file = File::open(path).expect("open");
        let meta = file.metadata().expect("metadata");
        let _file_size = meta.len();
        let t_open_file = t0.elapsed();

        let t0 = Instant::now();
        let mmap = unsafe { memmap2::Mmap::map(&file).expect("mmap") };
        #[cfg(unix)]
        {
            let _ = mmap.advise(memmap2::Advice::WillNeed);
        }
        let t_mmap = t0.elapsed();

        let t0 = Instant::now();
        let elf = ElfBinary::parse_fast(&mmap).expect("parse_fast");
        let t_parse_fast = t0.elapsed();

        let t0 = Instant::now();
        let (t_strings, n_strings, t_layer1, n_layer1) = std::thread::scope(|scope| {
            let s_handle = scope.spawn(|| {
                let t = Instant::now();
                let r = scan_strings(&mmap, &elf);
                (t.elapsed(), r.len())
            });
            let f_handle = scope.spawn(|| {
                let t = Instant::now();
                let r = discover_layer1_functions(&elf);
                (t.elapsed(), r.len())
            });
            let (ts, ns) = s_handle.join().unwrap();
            let (tf, nf) = f_handle.join().unwrap();
            (ts, ns, tf, nf)
        });
        let t_parallel_wall = t0.elapsed();
        let t_replica_total = t_open_file + t_mmap + t_parse_fast + t_parallel_wall;

        // --- drill-down D1: eager parse ---
        let t0 = Instant::now();
        let elf_eager = ElfBinary::parse(&mmap).expect("parse eager");
        let t_parse_eager = t0.elapsed();
        let _ = elf_eager;

        // --- drill-down D2: lazy unwinds + relocs after parse_fast ---
        let t0 = Instant::now();
        let n_unw = elf.unwinds(&mmap).len();
        let t_unwinds = t0.elapsed();
        let t0 = Instant::now();
        let n_relocs = elf.relocs(&mmap).len();
        let t_relocs = t0.elapsed();

        // --- drill-down D3: bare symbol loop vs full layer1 ---
        // black_box the count so LLVM cannot eliminate the loop.
        let t0 = Instant::now();
        let mut bare_count = 0usize;
        for sym in elf.symbols.iter() {
            if sym.va != 0 && (sym.sym_type == 2 || sym.kind == SymbolKind::PltStub) {
                bare_count += 1;
            }
        }
        std::hint::black_box(bare_count);
        let t_bare_loop = t0.elapsed();

        // --- drill-down D5: parse_fast a 2nd time on the SAME mmap ---
        // (pages already faulted in -> isolates CPU cost from page-in cost)
        let t0 = Instant::now();
        let _elf2 = ElfBinary::parse_fast(&mmap).expect("parse_fast warm");
        let t_parse_fast_warm = t0.elapsed();

        // --- drill-down D4: real open() cross-check ---
        let t0 = Instant::now();
        let session = AnalysisSession::open(path).expect("real open");
        let t_real_open = t0.elapsed();
        let n_funcs = session.functions_arc().len();
        drop(session);

        println!(
            "[iter {it}] open_file={:.2} mmap={:.2} parse_fast={:.2} \
             strings={:.2}({n_strings}) layer1={:.2}({n_layer1}) par_wall={:.2} \
             replica_total={:.2} real_open={:.2}(funcs={n_funcs})",
            ms(t_open_file),
            ms(t_mmap),
            ms(t_parse_fast),
            ms(t_strings),
            ms(t_layer1),
            ms(t_parallel_wall),
            ms(t_replica_total),
            ms(t_real_open),
        );
        println!(
            "    [drill] parse_eager={:.2} (delta_vs_fast={:+.2}) unwinds_lazy={:.2}({n_unw}) \
             relocs_lazy={:.2}({n_relocs}) bare_sym_loop={:.2}(count={bare_count}) layer1_sort_dedup_est={:.2} \
             parse_fast_warm2nd={:.2}",
            ms(t_parse_eager),
            ms(t_parse_eager) - ms(t_parse_fast),
            ms(t_unwinds),
            ms(t_relocs),
            ms(t_bare_loop),
            ms(t_layer1) - ms(t_bare_loop),
            ms(t_parse_fast_warm),
        );
    }
}
