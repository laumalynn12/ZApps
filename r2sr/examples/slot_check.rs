use r2sr::analysis::session::AnalysisSession;
use std::env;

fn sym_name(session: &AnalysisSession, va: u64) -> String {
    for sym in &session.elf.symbols {
        if sym.va == va {
            let raw = session.elf.sym_raw_bytes(&session.mmap, sym);
            return String::from_utf8_lossy(raw).into_owned();
        }
    }
    if let Some(f) = session
        .functions_arc()
        .iter()
        .find(|f| va >= f.va && va < f.va + f.size.max(1))
    {
        let mut scratch = r2sr::binary::demangle::DemangleScratch::default();
        return f.display_name(&session.mmap, &session.elf, &mut scratch);
    }
    String::new()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: slot_check <so_path> <Class> <slot_off_hex> [...]");
        std::process::exit(2);
    };
    let Some(class) = args.get(2) else {
        eprintln!("Usage: slot_check <so_path> <Class> <slot_off_hex> [...]");
        std::process::exit(2);
    };
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    let Some(zvt) = session.elf.vtable_va_for_class(&session.mmap, class) else {
        println!("{class}: no _ZTV found");
        return;
    };
    println!("{class} _ZTV va=0x{zvt:x}");
    for off_s in &args[3..] {
        let Ok(off) = u64::from_str_radix(off_s.trim().trim_start_matches("0x"), 16) else {
            continue;
        };
        // Print both interpretations: slot_off from the vtable symbol
        // base, and from the first function slot (+0x10 header).
        for delta in [off, off + 0x10] {
            let slot_va = zvt + delta;
            match session.elf.relocs(&session.mmap).relocated_value(slot_va) {
                Some(t) => println!(
                    "  +0x{delta:x} slot=0x{slot_va:x} -> 0x{t:x} {}",
                    sym_name(&session, t)
                ),
                None => println!("  +0x{delta:x} slot=0x{slot_va:x} -> (no reloc)"),
            }
        }
    }
}
