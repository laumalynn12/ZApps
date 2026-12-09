use super::*;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringEntry {
    pub va: u64,
    pub file_offset: u32,
    /// Byte length of the string data (was `u16`, so any
    /// string over 65,535 bytes silently truncated; `u32` covers every
    /// realistically scannable section).
    pub byte_len: u32,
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
