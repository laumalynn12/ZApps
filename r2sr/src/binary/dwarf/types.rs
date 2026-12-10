use super::*;

#[derive(Debug, Clone, Default)]
pub struct CuInfo {
    pub name: String,
    pub comp_dir: String,
    pub producer: String,
    pub version: u16,
    /// External debug-info file name for skeleton/split CUs
    /// (`DW_AT_dwo_name` / `DW_AT_GNU_dwo_name`); empty otherwise.
    pub dwo_name: String,
}

#[derive(Debug, Clone)]
pub struct DwarfFunction {
    pub name: String,
    pub va: u64,
    pub end: u64,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LineRow {
    pub(super) addr: u64,
    pub(super) file_idx: u32,
    pub(super) line: u32,
    pub(super) col: u32,
    pub(super) end_seq: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DwarfInfo {
    pub has_dwarf: bool,
    pub cus: Vec<CuInfo>,
    pub functions: Vec<DwarfFunction>,
    pub files: Vec<String>,
    pub(super) rows: Vec<LineRow>,
}

impl DwarfInfo {
    pub fn parse(data: &[u8], elf: &ElfBinary) -> Self {
        let secs = DwarfSections::from_elf(data, elf);
        Self::parse_sections(&secs, elf.is_le)
    }

    pub(crate) fn parse_sections(secs: &DwarfSections, le: bool) -> Self {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_inner(secs, le)))
            .unwrap_or_default()
    }

    // "Line row" excludes end_sequence terminators, matching
    // `llvm-dwarfdump --debug-line` data rows and `readelf --debug-dump=decodedline`.
    pub fn line_row_count(&self) -> usize {
        self.rows.iter().filter(|r| !r.end_seq).count()
    }

    pub fn first_rows(&self, n: usize) -> Vec<(u64, String, u32, u32, bool)> {
        self.rows
            .iter()
            .take(n)
            .map(|r| {
                (
                    r.addr,
                    self.files
                        .get(r.file_idx as usize)
                        .cloned()
                        .unwrap_or_default(),
                    r.line,
                    r.col,
                    r.end_seq,
                )
            })
            .collect()
    }

    pub fn line_for(&self, va: u64) -> Option<(&str, u32, u32)> {
        let idx = self.rows.partition_point(|r| r.addr <= va);
        if idx == 0 {
            return None;
        }
        let row = &self.rows[idx - 1];
        if row.end_seq {
            return None;
        }
        let file = self.files.get(row.file_idx as usize)?;
        Some((file.as_str(), row.line, row.col))
    }

    /// Merge a parsed split-DWARF `.dwo` unit set into this info
    /// (functions carry resolved file names; line rows get their
    /// file indices rebased onto the merged file table).
    pub fn merge_split(&mut self, other: DwarfInfo) {
        let file_base = self.files.len() as u32;
        self.files.extend(other.files.iter().cloned());
        for mut row in other.rows {
            row.file_idx += file_base;
            self.rows.push(row);
        }
        self.functions.extend(other.functions);
        self.cus.extend(other.cus);
        self.functions.sort_by_key(|f| f.va);
        self.rows.sort_by_key(|r| r.addr);
        if !self.cus.is_empty() {
            self.has_dwarf = true;
        }
    }

    pub fn function_at(&self, va: u64) -> Option<&DwarfFunction> {
        let idx = self.functions.partition_point(|f| f.va <= va);
        if idx == 0 {
            return None;
        }
        let f = &self.functions[idx - 1];
        if va < f.end || (f.end == f.va && va == f.va) {
            Some(f)
        } else {
            None
        }
    }
}

#[derive(Clone, Default)]
pub struct DwarfSections {
    pub info: Vec<u8>,
    pub abbrev: Vec<u8>,
    pub str_tab: Vec<u8>,
    pub line_str: Vec<u8>,
    pub str_offsets: Vec<u8>,
    pub line: Vec<u8>,
    pub ranges: Vec<u8>,
    pub rnglists: Vec<u8>,
    pub addr: Vec<u8>,
}

impl DwarfSections {
    pub fn from_elf(data: &[u8], elf: &ElfBinary) -> Self {
        Self {
            info: load_section(data, elf, ".debug_info"),
            abbrev: load_section(data, elf, ".debug_abbrev"),
            str_tab: load_section(data, elf, ".debug_str"),
            line_str: load_section(data, elf, ".debug_line_str"),
            str_offsets: load_section(data, elf, ".debug_str_offsets"),
            line: load_section(data, elf, ".debug_line"),
            ranges: load_section(data, elf, ".debug_ranges"),
            rnglists: load_section(data, elf, ".debug_rnglists"),
            addr: load_section(data, elf, ".debug_addr"),
        }
    }
}

/// One DWARF section's bytes, transparently decompressed when stored
/// compressed: legacy `.zdebug_*` (`ZLIB` + BE size header) or
/// `SHF_COMPRESSED` (ELFCOMPRESS_ZLIB). Any failure yields empty.
fn load_section(data: &[u8], elf: &ElfBinary, name: &str) -> Vec<u8> {
    let zname = format!(".z{}", &name[1..]);
    let (sec, legacy) = match elf.sections.iter().find(|s| s.name == name) {
        Some(s) => (s, false),
        None => match elf.sections.iter().find(|s| s.name == zname) {
            Some(s) => (s, true),
            None => return Vec::new(),
        },
    };
    let start = sec.offset as usize;
    let end = start.saturating_add(sec.size as usize).min(data.len());
    if start >= end {
        return Vec::new();
    }
    let raw = &data[start..end];
    if legacy {
        if raw.len() < 12 || &raw[..4] != b"ZLIB" {
            return Vec::new();
        }
        let size = u64::from_be_bytes(raw[4..12].try_into().unwrap_or([0; 8])) as usize;
        return zlib_decompress(&raw[12..], Some(size)).unwrap_or_default();
    }
    if sec.flags & 0x800 != 0 {
        let rd32 = |off: usize| -> u32 {
            let b = &raw[off..off + 4];
            if elf.is_le {
                u32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
            } else {
                u32::from_be_bytes(b.try_into().unwrap_or([0; 4]))
            }
        };
        let ch_type = rd32(0);
        if ch_type != 1 && ch_type != 2 {
            return Vec::new();
        }
        let (hdr_len, ch_size) = if elf.is_64 {
            if raw.len() < 24 {
                return Vec::new();
            }
            let b = &raw[8..16];
            let sz = if elf.is_le {
                u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))
            } else {
                u64::from_be_bytes(b.try_into().unwrap_or([0; 8]))
            };
            (24usize, sz)
        } else {
            if raw.len() < 12 {
                return Vec::new();
            }
            (12usize, rd32(4) as u64)
        };
        let payload = &raw[hdr_len..];
        return if ch_type == 1 {
            zlib_decompress(payload, Some(ch_size as usize)).unwrap_or_default()
        } else {
            zstd_decompress(payload, ch_size as usize).unwrap_or_default()
        };
    }
    raw.to_vec()
}

