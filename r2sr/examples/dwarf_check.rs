use r2sr::analysis::session::AnalysisSession;
use std::env;

fn parse_va(s: &str) -> Option<u64> {
    let t = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
    u64::from_str_radix(t, 16).ok()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: dwarf_check <so_path> [--lookup 0xVA,0xVA,...]");
        std::process::exit(2);
    };
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    let info = session.dwarf_info();
    println!(
        "SUMMARY\thas={}\tcus={}\tfunctions={}\tlines={}\tfiles={}",
        info.has_dwarf as u8,
        info.cus.len(),
        info.functions.len(),
        info.line_row_count(),
        info.files.len()
    );
    for f in &info.functions {
        println!(
            "FUNC\t0x{:x}\t0x{:x}\t{}\t{}:{}",
            f.va, f.end, f.name, f.file, f.line
        );
    }
    let row_limit = if args.iter().any(|a| a == "--rows") {
        usize::MAX
    } else {
        20
    };
    for (addr, file, line, col, end_seq) in info.first_rows(row_limit) {
        println!("ROW\t0x{addr:x}\t{file}:{line}:{col}\tend={}", end_seq as u8);
    }
    let mut lookup_args = args.iter().skip(2);
    while let Some(arg) = lookup_args.next() {
        if arg == "--lookup" {
            if let Some(list) = lookup_args.next() {
                for part in list.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    match parse_va(part) {
                        Some(va) => match info.line_for(va) {
                            Some((file, line, col)) => {
                                println!("LINE\t0x{va:x}\t{file}:{line}:{col}");
                            }
                            None => println!("LINE\t0x{va:x}\tNONE"),
                        },
                        None => eprintln!("bad va: {part}"),
                    }
                }
            }
        }
    }
}
