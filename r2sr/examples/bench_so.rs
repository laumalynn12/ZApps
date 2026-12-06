use r2sr::analysis::functions::{discover_functions, FunctionSource};
use r2sr::analysis::session::AnalysisSession;
use r2sr::analysis::strings::scan_strings;
use r2sr::analysis::xrefs::{find_xrefs_to, inspect_function_flow};
use r2sr::binary::elf::ElfBinary;
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

fn fmt_mb_per_s(bytes: usize, secs: f64) -> f64 {
    if secs <= 0.0 {
        return 0.0;
    }
    (bytes as f64 / (1024.0 * 1024.0)) / secs
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: bench_so <so_path> [--fuzz N]");
        std::process::exit(2);
    };

    let mut fuzz_iters: usize = 0;
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--fuzz" {
            fuzz_iters = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(16);
            i += 2;
        } else {
            i += 1;
        }
    }

    let t_total = Instant::now();
    let file = File::open(path).expect("failed to open binary");
    let file_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mmap = unsafe { memmap2::Mmap::map(&file).expect("mmap failed") };
    let text_bytes_len = {
        let t0 = Instant::now();
        let elf = ElfBinary::parse(&mmap).expect("ElfBinary::parse failed");
        let elf_s = t0.elapsed().as_secs_f64();
        let text_len = elf.text_range().map(|(_, _, l)| l).unwrap_or(0);

        println!(
            "[file] path={path} size={:.2} MiB arch={} bits={} sections={} symbols={} relocs={} text={:.2} MiB",
            file_size as f64 / (1024.0 * 1024.0),
            elf.arch.display_name(),
            if elf.is_64 { 64 } else { 32 },
            elf.sections.len(),
            elf.symbols.len(),
            elf.relocs(&mmap).len(),
            text_len as f64 / (1024.0 * 1024.0),
        );
        println!(
            "[stage] elf_parse_ms={:.2} ({:.1} MiB/s)",
            elf_s * 1000.0,
            fmt_mb_per_s(file_size as usize, elf_s)
        );

        let t1 = Instant::now();
        let strings = scan_strings(&mmap, &elf);
        let str_s = t1.elapsed().as_secs_f64();
        println!(
            "[stage] scan_strings_ms={:.2} count={}",
            str_s * 1000.0,
            strings.len()
        );

        let t2 = Instant::now();
        let funcs = discover_functions(&mmap, &elf);
        let fn_s = t2.elapsed().as_secs_f64();
        let (mut c_sym, mut c_plt, mut c_unw, mut c_call, mut c_pro) = (0usize, 0, 0, 0, 0);
        for f in &funcs {
            match f.source {
                FunctionSource::Symbol => c_sym += 1,
                FunctionSource::Plt => c_plt += 1,
                FunctionSource::Unwind => c_unw += 1,
                FunctionSource::CallTarget => c_call += 1,
                FunctionSource::Prologue => c_pro += 1,
            }
        }
        println!(
            "[stage] discover_functions_ms={:.2} ({:.1} MiB/s .text) total={} [SYM={} PLT={} UNW={} SUB={} PRO={}]",
            fn_s * 1000.0,
            fmt_mb_per_s(text_len, fn_s),
            funcs.len(),
            c_sym,
            c_plt,
            c_unw,
            c_call,
            c_pro
        );
        text_len
    };
    drop(mmap);

    let t_open = Instant::now();
    let session = AnalysisSession::open(path).expect("AnalysisSession::open failed");
    let open_s = t_open.elapsed().as_secs_f64();
    let initial_funcs = session.functions_arc().len();
    let t_enr = Instant::now();
    session.run_enrichment();
    let enrich_ms = t_enr.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[session] open_ms={:.2} ({:.1} MiB/s) initial_funcs={} enrich_ms={:.2} total_bench_so_far_ms={:.2}",
        open_s * 1000.0,
        fmt_mb_per_s(file_size as usize, open_s),
        initial_funcs,
        enrich_ms,
        t_total.elapsed().as_secs_f64() * 1000.0
    );

    let t_qf = Instant::now();
    let _ = session.query_functions_tsv("", 0, 0, 200);
    let qf_all_ms = t_qf.elapsed().as_secs_f64() * 1000.0;

    let t_qfs = Instant::now();
    let _ = session.query_functions_tsv("ctor", 0, 0, 200);
    let qf_search_ms = t_qfs.elapsed().as_secs_f64() * 1000.0;

    let t_qs = Instant::now();
    let _ = session.query_strings_tsv("ue4", 0, 200);
    let qs_ms = t_qs.elapsed().as_secs_f64() * 1000.0;

    println!(
        "[query] query_funcs_page_ms={:.2} query_funcs_search_ms={:.2} query_strings_search_ms={:.2}",
        qf_all_ms, qf_search_ms, qs_ms
    );

    let funcs = session.functions_arc();
    if !funcs.is_empty() {
        let mut str_map: HashMap<u64, _> = HashMap::with_capacity(session.strings.len());
        for s in &session.strings {
            str_map.insert(s.va, s);
        }
        let mut sym_own: HashMap<u64, String> = HashMap::with_capacity(session.elf.symbols.len());
        for s in &session.elf.symbols {
            if s.va != 0 {
                sym_own.insert(s.va, s.raw_name(&session.mmap, &session.elf).into_owned());
            }
        }
        let sym_map: HashMap<u64, &str> = sym_own.iter().map(|(&k, v)| (k, v.as_str())).collect();

        let n = funcs.len();
        let indices = [0, n / 4, n / 2, (n * 3) / 4, n.saturating_sub(1)];
        let mut flow_sum_ms = 0.0;
        let mut xref_sum_ms = 0.0;
        let mut disasm_sum_ms = 0.0;

        for &idx in &indices {
            let f = &funcs[idx];
            let tf = Instant::now();
            let flow = inspect_function_flow(
                &session.mmap,
                &session.elf,
                &funcs,
                &str_map,
                &sym_map,
                f.va,
            );
            let flow_ms = tf.elapsed().as_secs_f64() * 1000.0;
            flow_sum_ms += flow_ms;

            let tx = Instant::now();
            let (_, callers_total) =
                find_xrefs_to(&session.mmap, &session.elf, &funcs, f.va);
            let xref_ms = tx.elapsed().as_secs_f64() * 1000.0;
            xref_sum_ms += xref_ms;

            let td = Instant::now();
            let _ = session.disasm_window_tsv(f.va, 200);
            let disasm_ms = td.elapsed().as_secs_f64() * 1000.0;
            disasm_sum_ms += disasm_ms;

            println!(
                "[sample idx={idx} va=0x{:X} size={}] flow_ms={:.2} (callees={} data={}) xrefs_to_ms={:.2} (callers={}) disasm200_ms={:.2} (.text={:.1} MiB)",
                f.va,
                f.size,
                flow_ms,
                flow.callees.len(),
                flow.data_refs.len(),
                xref_ms,
                callers_total,
                disasm_ms,
                text_bytes_len as f64 / (1024.0 * 1024.0)
            );
        }

        let k = indices.len() as f64;
        println!(
            "[avg {} samples] inspect_flow_avg_ms={:.2} find_xrefs_to_avg_ms={:.2} disasm200_avg_ms={:.2}",
            indices.len(),
            flow_sum_ms / k,
            xref_sum_ms / k,
            disasm_sum_ms / k
        );
    }

    if fuzz_iters > 0 {
        let orig = session.mmap.to_vec();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let t_fuzz = Instant::now();
        for iter in 0..fuzz_iters {
            let mut mutated = orig.clone();
            if iter % 4 == 0 && !mutated.is_empty() {
                let cut = (next_u64() as usize) % (mutated.len() + 1);
                mutated.truncate(cut);
            }
            if !mutated.is_empty() {
                for _ in 0..32 {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] = (next_u64() & 0xFF) as u8;
                }
            }
            let r = catch_unwind(AssertUnwindSafe(|| {
                let _ = ElfBinary::parse(&mutated);
            }));
            if r.is_err() {
                eprintln!("PANIC on fuzz iter {iter}");
                std::process::exit(1);
            }
        }
        println!(
            "[fuzz] fuzz_panics=0 iterations={} elapsed_ms={:.2}",
            fuzz_iters,
            t_fuzz.elapsed().as_secs_f64() * 1000.0
        );
    }
}
