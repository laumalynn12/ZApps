//! Minimal zlib (RFC 1950) + deflate (RFC 1951) decompressor for
//! compressed DWARF sections. Total on malformed input: any bounds or
//! format error yields `None`. The Adler-32 trailer is not verified.

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    cnt: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            cnt: 0,
        }
    }

    fn fill(&mut self) -> Option<()> {
        while self.cnt < 25 {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            self.buf |= (b as u32) << self.cnt;
            self.cnt += 8;
        }
        Some(())
    }

    fn bit(&mut self) -> Option<u32> {
        if self.cnt == 0 {
            self.fill()?;
        }
        let v = self.buf & 1;
        self.buf >>= 1;
        self.cnt -= 1;
        Some(v)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        if self.cnt < n {
            self.fill()?;
        }
        if n > self.cnt {
            return None;
        }
        let v = if n == 32 { self.buf } else { self.buf & ((1u32 << n) - 1) };
        self.buf >>= n;
        self.cnt -= n;
        Some(v)
    }

    fn align_byte(&mut self) {
        let drop = self.cnt % 8;
        self.buf >>= drop;
        self.cnt -= drop;
    }
}

struct Huff {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huff {
    fn build(lengths: &[u8]) -> Option<Huff> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return None;
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Reject over-subscribed codes; incomplete codes are tolerated
        // only for the single-code case used by some encoders.
        let mut offs = [0u16; 16];
        for len in 1..16 {
            offs[len] = offs[len - 1] + counts[len - 1];
        }
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return None;
            }
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        let mut next = offs;
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[next[l as usize] as usize] = sym as u16;
                next[l as usize] += 1;
            }
        }
        Some(Huff { counts, symbols })
    }

    fn decode(&self, bits: &mut Bits) -> Option<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= bits.bit()? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn inflate_block(
    bits: &mut Bits,
    lit: &Huff,
    dist: &Huff,
    out: &mut Vec<u8>,
    cap: usize,
) -> Option<()> {
    loop {
        let sym = lit.decode(bits)?;
        match sym {
            256 => return Some(()),
            0..=255 => {
                out.push(sym as u8);
                if out.len() > cap {
                    return None;
                }
            }
            257..=285 => {
                let i = (sym - 257) as usize;
                if i >= 29 {
                    return None;
                }
                let len = LENGTH_BASE[i] + bits.bits(LENGTH_EXTRA[i])? as usize;
                let dsym = dist.decode(bits)? as usize;
                if dsym >= 30 {
                    return None;
                }
                let d = DIST_BASE[dsym] + bits.bits(DIST_EXTRA[dsym])? as usize;
                if d == 0 || d > out.len() || out.len() + len > cap {
                    return None;
                }
                let start = out.len() - d;
                for k in 0..len {
                    let b = out[start + k];
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
}

pub(super) fn zlib_decompress(data: &[u8], expected: Option<usize>) -> Option<Vec<u8>> {
    if data.len() < 2 {
        return None;
    }
    let cmf = data[0];
    if cmf & 0x0F != 8 {
        return None;
    }
    let hdr = ((cmf as u16) << 8) | data[1] as u16;
    if hdr % 31 != 0 || data[1] & 0x20 != 0 {
        return None; // bad FCHECK or preset dictionary unsupported
    }
    let cap = expected.unwrap_or(512 * 1024 * 1024);
    let mut out: Vec<u8> = Vec::with_capacity(cap.min(8 * 1024 * 1024));
    let mut bits = Bits::new(&data[2..]);
    loop {
        let bfinal = bits.bit()?;
        let btype = bits.bits(2)?;
        match btype {
            0 => {
                bits.align_byte();
                let mut hdr4 = [0u8; 4];
                for b in &mut hdr4 {
                    *b = bits.bits(8)? as u8;
                }
                let len = u16::from_le_bytes([hdr4[0], hdr4[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr4[2], hdr4[3]]) as usize;
                if len != (!nlen & 0xFFFF) || out.len() + len > cap {
                    return None;
                }
                for _ in 0..len {
                    out.push(bits.bits(8)? as u8);
                }
            }
            1 => {
                let mut lit_len = [0u8; 288];
                for (i, l) in lit_len.iter_mut().enumerate() {
                    *l = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huff::build(&lit_len)?;
                let dist = Huff::build(&[5u8; 30])?;
                inflate_block(&mut bits, &lit, &dist, &mut out, cap)?;
            }
            2 => {
                let hlit = bits.bits(5)? as usize + 257;
                let hdist = bits.bits(5)? as usize + 1;
                let hclen = bits.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 30 {
                    return None;
                }
                let mut clen = [0u8; 19];
                for &idx in CLEN_ORDER.iter().take(hclen) {
                    clen[idx] = bits.bits(3)? as u8;
                }
                let chuff = Huff::build(&clen)?;
                let mut lengths = vec![0u8; hlit + hdist];
                let mut i = 0;
                while i < lengths.len() {
                    let s = chuff.decode(&mut bits)?;
                    match s {
                        0..=15 => {
                            lengths[i] = s as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return None;
                            }
                            let prev = lengths[i - 1];
                            let rep = 3 + bits.bits(2)? as usize;
                            if i + rep > lengths.len() {
                                return None;
                            }
                            for _ in 0..rep {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                        17 => {
                            let rep = 3 + bits.bits(3)? as usize;
                            if i + rep > lengths.len() {
                                return None;
                            }
                            i += rep;
                        }
                        18 => {
                            let rep = 11 + bits.bits(7)? as usize;
                            if i + rep > lengths.len() {
                                return None;
                            }
                            i += rep;
                        }
                        _ => return None,
                    }
                }
                let lit = Huff::build(&lengths[..hlit])?;
                let dist = Huff::build(&lengths[hlit..])?;
                inflate_block(&mut bits, &lit, &dist, &mut out, cap)?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    if let Some(exp) = expected {
        if out.len() != exp {
            return None;
        }
    }
    Some(out)
}
