use super::*;

#[derive(Debug, Clone, Default)]
pub struct CuInfo {
    pub name: String,
    pub comp_dir: String,
    pub producer: String,
    pub version: u16,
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

#[derive(Clone, Copy)]
pub struct DwarfSections<'a> {
    pub info: &'a [u8],
    pub abbrev: &'a [u8],
    pub str_tab: &'a [u8],
    pub line_str: &'a [u8],
    pub str_offsets: &'a [u8],
    pub line: &'a [u8],
    pub ranges: &'a [u8],
    pub rnglists: &'a [u8],
    pub addr: &'a [u8],
}

impl<'a> DwarfSections<'a> {
    pub fn from_elf(data: &'a [u8], elf: &ElfBinary) -> Self {
        fn sec<'x>(data: &'x [u8], elf: &ElfBinary, name: &str) -> &'x [u8] {
            elf.sections
                .iter()
                .find(|s| s.name == name)
                .map(|s| {
                    let start = s.offset as usize;
                    let end = start.saturating_add(s.size as usize).min(data.len());
                    if start < end {
                        &data[start..end]
                    } else {
                        &[]
                    }
                })
                .unwrap_or(&[])
        }
        Self {
            info: sec(data, elf, ".debug_info"),
            abbrev: sec(data, elf, ".debug_abbrev"),
            str_tab: sec(data, elf, ".debug_str"),
            line_str: sec(data, elf, ".debug_line_str"),
            str_offsets: sec(data, elf, ".debug_str_offsets"),
            line: sec(data, elf, ".debug_line"),
            ranges: sec(data, elf, ".debug_ranges"),
            rnglists: sec(data, elf, ".debug_rnglists"),
            addr: sec(data, elf, ".debug_addr"),
        }
    }
}

