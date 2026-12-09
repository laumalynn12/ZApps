use r2sr::analysis::session::AnalysisSession;
use r2sr::analysis::strings::scan_strings;
use r2sr::binary::demangle::DemangleScratch;
use std::env;

fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let (Some(path), Some(mode)) = (args.get(1), args.get(2)) else {
        eprintln!("Usage: elf_dump <so_path> <header|sections|segments|symbols|relocs|strings|functions>");
        std::process::exit(2);
    };
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    let elf = &session.elf;
    let data = &session.mmap[..];
    match mode.as_str() {
        "header" => {
            println!(
                "HDR\t{}\t{}\t{:?}\t{}\t0x{:x}\t{}",
                elf.is_64 as u8, elf.is_le as u8, elf.arch, elf.e_type, elf.entry_va,
                elf.stripped as u8
            );
        }
        "sections" => {
            for sec in &elf.sections {
                println!(
                    "SEC\t{}\t0x{:x}\t0x{:x}\t{}\t0x{:x}\t0x{:x}",
                    clean(&sec.name), sec.addr, sec.size, sec.sh_type, sec.flags, sec.offset
                );
            }
        }
        "segments" => {
            for seg in &elf.segments {
                println!(
                    "SEG\t{}\t0x{:x}\t0x{:x}\t0x{:x}\t0x{:x}\t{}",
                    seg.p_type, seg.offset, seg.vaddr, seg.filesz, seg.memsz, seg.flags
                );
            }
        }
        "symbols" => {
            let mut scratch = DemangleScratch::default();
            for sym in &elf.symbols {
                let raw = elf.sym_raw_name(data, sym);
                let dem = elf.sym_display_name(data, sym, &mut scratch);
                println!(
                    "SYM\t0x{:x}\t0x{:x}\t{}\t{}\t{}\t{}",
                    sym.va,
                    sym.size,
                    sym.sym_type,
                    sym.bind,
                    clean(&raw),
                    clean(&dem)
                );
            }
        }
        "relocs" => {
            let table = elf.relocs(data);
            for &(target, slot) in table.entries() {
                println!("SLOT\t0x{:x}\t0x{:x}", slot, target);
            }
            for &(slot, _) in table.got_imports() {
                match table.got_import(data, slot) {
                    Some(name) => println!("GOT\t0x{:x}\t{}", slot, clean(&name)),
                    None => println!("GOT\t0x{:x}\t", slot),
                }
            }
            let mut plt: Vec<(&u64, &String)> = elf.plt_by_va.iter().collect();
            plt.sort_by_key(|(va, _)| **va);
            for (va, name) in plt {
                println!("PLT\t0x{:x}\t{}", va, clean(name));
            }
        }
        "strings" => {
            for entry in scan_strings(data, elf) {
                let text = entry.read_preview(data, 1 << 20);
                println!(
                    "STR\t0x{:x}\t{}\t{}",
                    entry.va,
                    entry.encoding.label(),
                    clean(&text)
                );
            }
        }
        "functions" => {
            for f in session.functions_arc().iter() {
                println!(
                    "FUNC\t0x{:x}\t0x{:x}\t{:?}",
                    f.va,
                    f.va.wrapping_add(f.size),
                    f.source
                );
            }
            for u in &elf.unwind_funcs {
                println!("UNWIND\t0x{:x}\t0x{:x}", u.va, u.va.wrapping_add(u.size));
            }
        }
        "xrefcount" => {
            let va = u64::from_str_radix(
                args.get(3)
                    .map(|s| s.trim_start_matches("0x"))
                    .unwrap_or("0"),
                16,
            )
            .unwrap_or(0);
            let tsv = session.find_xrefs_to_tsv(va);
            println!("{}", tsv.lines().next().unwrap_or("0"));
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
