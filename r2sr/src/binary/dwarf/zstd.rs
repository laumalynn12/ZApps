//! Zstd frame decompression for ELFCOMPRESS_ZSTD DWARF sections
//! (NDK sysroot libraries), via the pinned pure-Rust `ruzstd`
//! decoder (no C toolchain needed for Android cross-builds).
//! Total on malformed input: any decode error yields `None`.

use std::io::Read;

pub(super) fn zstd_decompress(data: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut dec = ruzstd::streaming::Decoder::new(data).ok()?;
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(64 * 1024 * 1024));
    dec.read_to_end(&mut out).ok()?;
    if out.len() != expected {
        return None;
    }
    Some(out)
}
