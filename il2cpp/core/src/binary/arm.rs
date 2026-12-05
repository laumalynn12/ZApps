//! ARM instruction decoding helpers.
//!
//! Bit order: the binary string is built by *prepending* each byte's
//! 8-bit representation, so the string is little-endian by byte: bit 0
//! of the string is the MSB of the *last* byte. All decode functions
//! below use that indexing.

/// Binary string for a single byte: 8 chars, MSB first.
pub fn hex_to_bin_byte(b: u8) -> String {
    format!("{b:08b}")
}

/// Binary string for a byte array: bytes are prepended, so the last byte is leftmost.
pub fn hex_to_bin(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 8);
    for b in bytes {
        s.insert_str(0, &hex_to_bin_byte(*b));
    }
    s
}

fn bin_chars(bytes: &[u8]) -> Vec<char> {
    hex_to_bin(bytes).chars().collect()
}

/// Decode a MOVW/MOVT pair: two 16-bit halves packed in 8 bytes.
pub fn decode_mov(asm: &[u8]) -> u32 {
    let low = (asm[2] as u16)
        + (((asm[3] & 0x70) as u16) << 4)
        + (((asm[1] & 0x04) as u16) << 9)
        + (((asm[0] & 0x0f) as u16) << 12);
    let high = (asm[6] as u16)
        + (((asm[7] & 0x70) as u16) << 4)
        + (((asm[5] & 0x04) as u16) << 9)
        + (((asm[4] & 0x0f) as u16) << 12);
    ((high as u32) << 16) + low as u32
}

fn sign_extend_64(bits: &str) -> u64 {
    // Pad on the left to 64 bits with the first character, then parse as u64 — i.e. sign extension.
    let first = bits.chars().next().unwrap_or('0');
    let mut s = bits.to_string();
    while s.len() < 64 {
        s.insert(0, first);
    }
    u64::from_str_radix(&s, 2).unwrap_or(0)
}

/// ADR: pc + sign-extended 21-bit immediate (immhi:immlo).
pub fn decode_adr(pc: u64, inst: &[u8]) -> u64 {
    let bin = bin_chars(inst);
    // bin[8..27] ++ bin[1..3]
    let mut bits = String::new();
    for &ch in &bin[8..27] {
        bits.push(ch);
    }
    for &ch in &bin[1..3] {
        bits.push(ch);
    }
    pc.wrapping_add(sign_extend_64(&bits))
}

/// ADRP: page-aligned pc + sign-extended 21-bit immediate << 12.
pub fn decode_adrp(pc: u64, inst: &[u8]) -> u64 {
    let pc = pc & 0xFFFF_FFFF_FFFF_F000;
    let bin = bin_chars(inst);
    let mut bits = String::new();
    for &ch in &bin[8..27] {
        bits.push(ch);
    }
    for &ch in &bin[1..3] {
        bits.push(ch);
    }
    for _ in 0..12 {
        bits.push('0');
    }
    pc.wrapping_add(sign_extend_64(&bits))
}

/// ADD (immediate): 12-bit imm, optionally shifted by 12 when bin[9] == '1'.
pub fn decode_add(inst: &[u8]) -> u64 {
    let bin = bin_chars(inst);
    let bits: String = bin[10..22].iter().collect();
    let mut v = u64::from_str_radix(&bits, 2).unwrap_or(0);
    if bin[9] == '1' {
        v <<= 12;
    }
    v
}

/// True when the bits encode an ADR instruction.
pub fn is_adr(inst: &[u8]) -> bool {
    let bin = bin_chars(inst);
    bin[0] == '0' && bin[3..8].iter().collect::<String>() == "10000"
}
