use r2sr::analysis::session::AnalysisSession;
use r2sr::arch::decode_instruction_ex;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("Usage: disasm_dump <so_path>");
        std::process::exit(2);
    };
    let session = match AnalysisSession::open(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open error: {e}");
            std::process::exit(1);
        }
    };
    // Walk every executable section (.text, .init, .plt, ...) not just .text:
    // PLT stubs and init code live in their own sections.
    for sec in &session.elf.sections {
        if sec.flags & 0x4 == 0 || sec.size == 0 {
            continue;
        }
        let start_off = sec.offset as usize;
        if start_off >= session.mmap.len() {
            continue;
        }
        let end_off = start_off
            .saturating_add(sec.size as usize)
            .min(session.mmap.len());
        if end_off <= start_off {
            continue;
        }
        for (reg_va, s_off, e_off, is_thumb) in
            session.elf.code_regions(sec.addr, start_off, end_off)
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
                println!(
                    "0x{:x}\t{}\t{}\t{}",
                    dec.va,
                    dec.len,
                    dec.display_mnemonic(),
                    dec.operands
                );
                pos += dec.len.max(1) as usize;
            }
        }
    }
}
