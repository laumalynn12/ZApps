//! WebAssembly binary loading.

use crate::cursor::Cursor;
use anyhow::{anyhow, Result};

#[derive(Debug, Clone, Default)]
pub struct WasmState {
    pub bss_start: u64,
}

/// WebAssembly parsing and memory creation.
pub fn parse_wasm(data: &[u8]) -> Result<(Vec<u8>, u64)> {
    let c = Cursor::new(data, true);
    let _magic = c.read_u32()?;
    let _version = c.read_i32()?;
    let mut sections: Vec<(u32, Vec<u8>)> = Vec::new();
    while c.position() < c.len() {
        let id = c.read_uleb128()?;
        let len = c.read_uleb128()?;
        if id == 11 {
            let count = c.read_uleb128()?;
            for _ in 0..count {
                let _index = c.read_uleb128()?;
                let op = c.read_u8()?;
                if op != 0x41 {
                    return Err(anyhow!(
                        "InvalidOperationException: wasm data section opcode"
                    ));
                }
                let offset = c.read_uleb128()?;
                let op2 = c.read_u8()?;
                if op2 != 0x0B {
                    return Err(anyhow!("InvalidOperationException: wasm data section end"));
                }
                let dlen = c.read_uleb128()?;
                let bytes = c.read_bytes(dlen as usize)?;
                sections.push((offset, bytes));
            }
            break;
        }
        c.set_position(c.position() + len as u64);
    }
    if sections.is_empty() {
        return Err(anyhow!("WASM: no data sections"));
    }
    let last = sections.last().unwrap();
    let bss_start = last.0 as u64 + last.1.len() as u64;
    let mut mem = vec![0u8; data.len()];
    for (offset, bytes) in &sections {
        let o = *offset as usize;
        if o + bytes.len() <= mem.len() {
            mem[o..o + bytes.len()].copy_from_slice(bytes);
        }
    }
    Ok((mem, bss_start))
}
