//! Compact memory-efficient string scanner for ELF data sections.

use crate::binary::elf::ElfBinary;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

impl StringEncoding {
    pub fn label(self) -> &'static str {
        match self {
            StringEncoding::Ascii => "ASCII",
            StringEncoding::Utf16Le => "UTF-16",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StringEntry {
    pub va: u64,
    pub file_offset: u32,
    pub byte_len: u16,
    pub encoding: StringEncoding,
    pub section_idx: u16,
}

impl StringEntry {
    pub fn read_preview(&self, data: &[u8], max_chars: usize) -> String {
        let start = self.file_offset as usize;
        let end = start.saturating_add(self.byte_len as usize).min(data.len());
        if start >= end {
            return String::new();
        }
        let slice = &data[start..end];
        let raw = match self.encoding {
            StringEncoding::Ascii => String::from_utf8_lossy(slice).into_owned(),
            StringEncoding::Utf16Le => {
                let mut units = Vec::with_capacity(slice.len() / 2);
                let mut i = 0;
                while i + 1 < slice.len() {
                    units.push(u16::from_le_bytes([slice[i], slice[i + 1]]));
                    i += 2;
                }
                String::from_utf16_lossy(&units)
            }
        };
        let sanitized: String = raw
            .chars()
            .take(max_chars)
            .map(|c| match c {
                '\n' => ' ',
                '\r' => ' ',
                '\t' => ' ',
                other => other,
            })
            .collect();
        sanitized
    }
}

const MIN_STRING_CHARS: usize = 4;
const MAX_STRING_BYTES: usize = 512;

pub fn scan_strings(data: &[u8], elf: &ElfBinary) -> Vec<StringEntry> {
    let mut results = Vec::new();
    let target_sections: Vec<(u16, u64, usize, usize)> = if !elf.sections.is_empty() {
        elf.sections
            .iter()
            .enumerate()
            .filter(|(_, s)| is_string_section(&s.name, s.flags))
            .filter_map(|(idx, s)| {
                let start = usize::try_from(s.offset).ok()?;
                let len = usize::try_from(s.size).ok()?;
                let end = start.checked_add(len)?.min(data.len());
                if end > start {
                    Some((idx as u16, s.addr, start, end))
                } else {
                    None
                }
            })
            .collect()
    } else {
        // Sectionless stripped ELF fallback: scan non-executable readable PT_LOAD segments.
        elf.segments
            .iter()
            .enumerate()
            .filter(|(_, seg)| seg.p_type == 1 && (seg.flags & 1) == 0 && seg.filesz > 0)
            .filter_map(|(idx, seg)| {
                let start = usize::try_from(seg.offset).ok()?;
                let len = usize::try_from(seg.filesz).ok()?;
                let end = start.checked_add(len)?.min(data.len());
                if end > start {
                    Some((idx as u16, seg.vaddr, start, end))
                } else {
                    None
                }
            })
            .collect()
    };

    for (sec_idx, base_va, start, end) in target_sections {
        scan_ascii_range(data, sec_idx, base_va, start, end, &mut results);
    }
    results.sort_unstable_by_key(|s| s.va);
    results
}

fn is_string_section(name: &str, flags: u64) -> bool {
    // Only SHF_ALLOC non-executable sections or well-known string sections.
    let is_exec = (flags & 0x4) != 0;
    if is_exec {
        return false;
    }
    matches!(
        name,
        ".rodata" | ".data" | ".data.rel.ro" | ".cstring" | ".dynstr" | ".strtab"
    )
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n'
}

fn scan_ascii_range(
    data: &[u8],
    sec_idx: u16,
    base_va: u64,
    start: usize,
    end: usize,
    out: &mut Vec<StringEntry>,
) {
    let mut i = start;
    while i < end {
        if !is_printable_ascii(data[i]) {
            // Check for UTF-16LE ASCII run (e.g. 'H', 0, 'i', 0, ...).
            i += 1;
            continue;
        }
        let run_start = i;
        while i < end && is_printable_ascii(data[i]) && (i - run_start) < MAX_STRING_BYTES {
            i += 1;
        }
        let run_len = i - run_start;
        // Require either null terminator right after run or hitting MAX_STRING_BYTES.
        let null_terminated = i < end && data[i] == 0;
        if run_len >= MIN_STRING_CHARS && (null_terminated || run_len >= 8) {
            let delta = (run_start - start) as u64;
            out.push(StringEntry {
                va: base_va.wrapping_add(delta),
                file_offset: run_start as u32,
                byte_len: run_len.min(u16::MAX as usize) as u16,
                encoding: StringEncoding::Ascii,
                section_idx: sec_idx,
            });
        } else if run_len == 1 && i + 2 < end && data[run_start + 1] == 0 && is_printable_ascii(data[run_start + 2]) {
            if let Some((u16_bytes, next_i)) = scan_utf16le_run(data, run_start, end) {
                let delta = (run_start - start) as u64;
                out.push(StringEntry {
                    va: base_va.wrapping_add(delta),
                    file_offset: run_start as u32,
                    byte_len: u16_bytes as u16,
                    encoding: StringEncoding::Utf16Le,
                    section_idx: sec_idx,
                });
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_utf16le_run(data: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let mut i = start;
    let mut chars = 0usize;
    while i + 1 < end && (i - start) < MAX_STRING_BYTES {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && is_printable_ascii(lo) {
            chars += 1;
            i += 2;
        } else {
            break;
        }
    }
    if chars >= MIN_STRING_CHARS && i + 1 < end && data[i] == 0 && data[i + 1] == 0 {
        Some((i - start, i + 2))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::elf::{Arch, ElfBinary, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn scans_ascii_and_utf16le_strings() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\x00\x01\x02GodModeEnabled\x00\x00");
        // UTF-16LE "Boss"
        blob.extend_from_slice(b"B\x00o\x00s\x00s\x00\x00\x00");

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".rodata".to_string(),
                sh_type: 1,
                flags: 2,
                addr: 0x5000,
                offset: 0,
                size: blob.len() as u64,
                entsize: 1,
                link: 0,
            }],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            arm_map: vec![],
        };

        let items = scan_strings(&blob, &elf);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].read_preview(&blob, 64), "GodModeEnabled");
        assert_eq!(items[0].va, 0x5003);
        assert_eq!(items[1].read_preview(&blob, 64), "Boss");
        assert_eq!(items[1].encoding, StringEncoding::Utf16Le);
    }
}
