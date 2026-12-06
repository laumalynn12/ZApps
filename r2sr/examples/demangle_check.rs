//! Demangle ground-truth harness: demangle every `_Z` symbol in an ELF
//! and print TSV `raw\t<demangled-or-EMPTY>` to stdout.
//!
//! Usage: demangle_check <so_path>

use r2sr::binary::demangle::demangle_symbol;
use r2sr::binary::elf::ElfBinary;
use std::env;
use std::fs::File;

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: demangle_check <so_path>");
        std::process::exit(2);
    };
    let file = File::open(path).unwrap_or_else(|e| {
        eprintln!("failed to open {path}: {e}");
        std::process::exit(1);
    });
    let mmap = unsafe {
        memmap2::Mmap::map(&file).unwrap_or_else(|e| {
            eprintln!("mmap failed: {e}");
            std::process::exit(1);
        })
    };
    let elf = ElfBinary::parse(&mmap).unwrap_or_else(|e| {
        eprintln!("ElfBinary::parse failed: {e}");
        std::process::exit(1);
    });
    let mut count = 0usize;
    for sym in &elf.symbols {
        let raw = sym.raw_name(&mmap, &elf);
        if !raw.starts_with("_Z") {
            continue;
        }
        let dem = demangle_symbol(&raw);
        let out = if dem == raw { String::new() } else { dem };
        println!("{raw}\t{out}");
        count += 1;
    }
    eprintln!("[demangle_check] symbols={count}");
}
