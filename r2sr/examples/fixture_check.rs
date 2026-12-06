use r2sr::analysis::session::AnalysisSession;
use r2sr::analysis::xrefs::{find_xrefs_to, inspect_function_flow};
use r2sr::arch::decode_instruction_ex;
use r2sr::binary::elf::ElfBinary;
use std::collections::HashMap;
use std::env;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: fixture_check <so_path> [--dump-text | --fuzz]");
        std::process::exit(2);
    };
    let mode = args.get(2).map(String::as_str).unwrap_or("--summary");

    let t0 = Instant::now();
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if mode == "--dump-text" {
        if let Some((text_va, start_off, len)) = session.elf.text_range() {
            let end_off = start_off.saturating_add(len).min(session.mmap.len());
            for (reg_va, s_off, e_off, is_thumb) in
                session.elf.code_regions(text_va, start_off, end_off)
            {
                let mut pos = s_off;
                while pos < e_off {
                    let va = reg_va.wrapping_add((pos - s_off) as u64);
                    let dec = decode_instruction_ex(
                        session.elf.arch,
                        va,
                        &session.mmap[pos..e_off],
                        session.elf.is_le,
                        is_thumb,
                    );
                    println!("0x{:x}\t{}", dec.va, dec.mnemonic);
                    pos += dec.len.max(1) as usize;
                }
            }
        }
        return;
    }

    if mode == "--fuzz" {
        let orig = session.mmap.to_vec();
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for iter in 0..64 {
            let mut mutated = orig.clone();
            if iter % 4 == 0 && !mutated.is_empty() {
                let cut = (next_u64() as usize) % (mutated.len() + 1);
                mutated.truncate(cut);
            }
            if !mutated.is_empty() {
                for _ in 0..16 {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] = (next_u64() & 0xFF) as u8;
                }
            }
            let r = catch_unwind(AssertUnwindSafe(|| {
                if let Ok(elf) = ElfBinary::parse(&mutated) {
                    let strs = r2sr::analysis::strings::scan_strings(&mutated, &elf);
                    let funcs = r2sr::analysis::functions::discover_functions(&mutated, &elf);
                    let str_map: HashMap<u64, _> = strs.iter().map(|s| (s.va, s)).collect();
                    let sym_own: HashMap<u64, String> = elf
                        .symbols
                        .iter()
                        .map(|s| (s.va, s.raw_name(&mutated, &elf).into_owned()))
                        .collect();
                    let sym_map: HashMap<u64, &str> =
                        sym_own.iter().map(|(&k, v)| (k, v.as_str())).collect();
                    if let Some(f) = funcs.first() {
                        let _ =
                            inspect_function_flow(&mutated, &elf, &funcs, &str_map, &sym_map, f.va);
                        let _ = find_xrefs_to(&mutated, &elf, &funcs, f.va);
                    }
                }
            }));
            if r.is_err() {
                eprintln!("PANIC detected on mutated fixture iter {iter}");
                std::process::exit(1);
            }
        }
        println!("fuzz_panics=0 iterations=64");
        return;
    }

    let funcs = session.functions_arc();
    println!(
        "open_ms={:.2} arch={} bits={} funcs={} strs={} relocs={}",
        open_ms,
        session.elf.arch.display_name(),
        if session.elf.is_64 { 64 } else { 32 },
        funcs.len(),
        session.strings.len(),
        session.elf.relocs(&session.mmap).len()
    );
}
