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
                println!(
                    "0x{:x}\t{}\t{}\t{}",
                    dec.va, dec.len, dec.mnemonic, dec.operands
                );
                pos += dec.len.max(1) as usize;
            }
        }
    }
}
