use super::*;

impl AnalysisSession {
    pub fn summary_tsv(&self) -> String {
        let bits = if self.elf.is_64 { 64 } else { 32 };
        let elf_kind = match self.elf.e_type {
            3 => "Shared / PIE (DYN)",
            2 => "Executable (EXEC)",
            _ => "Relocatable",
        };
        let stripped = if self.elf.stripped {
            "Stripped"
        } else {
            "Symtab"
        };
        let text_size = self.elf.text_range().map(|(_, _, l)| l as u64).unwrap_or(0);
        let funcs = self.functions_arc();
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t0x{:X}",
            self.elf.arch.display_name(),
            bits,
            elf_kind,
            stripped,
            self.file_size,
            text_size,
            self.elf.sections.len(),
            self.strings.len(),
            funcs.len(),
            self.elf.symbols.len(),
            self.elf.entry_va
        )
    }

    pub fn query_sections_tsv(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "{}", self.elf.sections.len());
        for sec in &self.elf.sections {
            let mut perms = String::with_capacity(3);
            if (sec.flags & 2) != 0 {
                perms.push('R');
            } else {
                perms.push('-');
            }
            if (sec.flags & 1) != 0 {
                perms.push('W');
            } else {
                perms.push('-');
            }
            if (sec.flags & 4) != 0 {
                perms.push('X');
            } else {
                perms.push('-');
            }
            let name = sanitize(if sec.name.is_empty() {
                "<unnamed>"
            } else {
                &sec.name
            });
            let _ = writeln!(
                &mut out,
                "{name}\t{perms}\t0x{:X}\t0x{:X}\t{}",
                sec.addr, sec.offset, sec.size
            );
        }
        out
    }

    pub fn query_strings_tsv(&self, query: &str, offset: usize, limit: usize) -> String {
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let mut matched: Vec<(&StringEntry, String)> = Vec::new();
        let mut total = 0usize;

        for entry in &self.strings {
            let need_match = if needle_bytes.is_empty()
                || (check_hex && va_contains_hex_lower(entry.va, needle_bytes))
            {
                true
            } else if entry.encoding == StringEncoding::Ascii {
                let start = entry.file_offset as usize;
                let end = start
                    .saturating_add(entry.byte_len as usize)
                    .min(self.mmap.len());
                start < end && contains_ascii_icase(&self.mmap[start..end], needle_bytes)
            } else {
                let preview = entry.read_preview(&self.mmap, 120);
                contains_ascii_icase(preview.as_bytes(), needle_bytes)
            };
            if !need_match {
                continue;
            }
            if total >= offset && matched.len() < limit {
                matched.push((entry, entry.read_preview(&self.mmap, 120)));
            }
            total += 1;
        }

        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for (entry, preview) in matched {
            let sec_name = self
                .elf
                .sections
                .get(entry.section_idx as usize)
                .map(|s| s.name.as_str())
                .unwrap_or("data");
            let _ = writeln!(
                &mut out,
                "{}\t{} • {}\t0x{:X}\t0x{:X}",
                sanitize(&preview),
                entry.encoding.label(),
                sanitize(sec_name),
                entry.va,
                entry.file_offset
            );
        }
        out
    }

}
