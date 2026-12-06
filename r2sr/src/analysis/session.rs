//! Stateful mmap-backed RE analysis session with windowed TSV serialization.

use crate::analysis::functions::{discover_functions, find_containing_function, FunctionEntry};
use crate::analysis::strings::{scan_strings, StringEncoding, StringEntry};
use crate::analysis::xrefs::{
    describe_data_target_with, find_xrefs_to, inspect_function_flow_with, step_adrp_state,
    ArmPicState,
};
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::elf::{Arch, ArmMode, ElfBinary, SymbolInfo, SymbolKind};
use memmap2::Mmap;
use std::collections::HashMap;
use std::fmt::Write;
use std::fs::File;

pub struct AnalysisSession {
    pub mmap: Mmap,
    pub file_size: u64,
    pub elf: ElfBinary,
    pub strings: Vec<StringEntry>,
    pub functions: Vec<FunctionEntry>,
    string_index_by_va: HashMap<u64, usize>,
    symbol_by_va: HashMap<u64, usize>,
}

impl AnalysisSession {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("Failed to open library: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("Failed to stat library: {e}"))?;
        let file_size = meta.len();
        let mmap = unsafe { Mmap::map(&file).map_err(|e| format!("mmap failed: {e}"))? };

        let elf = ElfBinary::parse(&mmap)?;
        let (strings, functions) = std::thread::scope(|scope| {
            let s_handle = scope.spawn(|| scan_strings(&mmap, &elf));
            let f_handle = scope.spawn(|| discover_functions(&mmap, &elf));
            (s_handle.join().unwrap(), f_handle.join().unwrap())
        });

        let (string_index_by_va, symbol_by_va) = std::thread::scope(|scope| {
            let s_ref = &strings;
            let sym_ref = &elf.symbols;
            let sh = scope.spawn(move || {
                let mut map = HashMap::with_capacity(s_ref.len());
                for (i, s) in s_ref.iter().enumerate() {
                    map.entry(s.va).or_insert(i);
                }
                map
            });
            let syh = scope.spawn(move || {
                let mut map = HashMap::with_capacity(sym_ref.len());
                for (i, sym) in sym_ref.iter().enumerate() {
                    if sym.va != 0 {
                        map.entry(sym.va).or_insert(i);
                    }
                }
                map
            });
            (sh.join().unwrap(), syh.join().unwrap())
        });

        Ok(Self {
            mmap,
            file_size,
            elf,
            strings,
            functions,
            string_index_by_va,
            symbol_by_va,
        })
    }

    pub fn summary_tsv(&self) -> String {
        let bits = if self.elf.is_64 { 64 } else { 32 };
        let elf_kind = match self.elf.e_type {
            3 => "Shared / PIE (DYN)",
            2 => "Executable (EXEC)",
            _ => "Relocatable",
        };
        let stripped = if self.elf.stripped { "Stripped" } else { "Symtab" };
        let text_size = self.elf.text_range().map(|(_, _, l)| l as u64).unwrap_or(0);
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
            self.functions.len(),
            self.elf.symbols.len(),
            self.elf.entry_va
        )
    }

    pub fn query_sections_tsv(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "{}", self.elf.sections.len());
        for sec in &self.elf.sections {
            let mut perms = String::with_capacity(3);
            if (sec.flags & 2) != 0 { perms.push('R'); } else { perms.push('-'); }
            if (sec.flags & 1) != 0 { perms.push('W'); } else { perms.push('-'); }
            if (sec.flags & 4) != 0 { perms.push('X'); } else { perms.push('-'); }
            let name = sanitize(if sec.name.is_empty() { "<unnamed>" } else { &sec.name });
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
            let need_match = if needle_bytes.is_empty() {
                true
            } else if check_hex && va_contains_hex_lower(entry.va, needle_bytes) {
                true
            } else if entry.encoding == StringEncoding::Ascii {
                let start = entry.file_offset as usize;
                let end = start.saturating_add(entry.byte_len as usize).min(self.mmap.len());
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

    // filter: 0 = All, 1 = Named only, 2 = sub_* only
    pub fn query_functions_tsv(&self, query: &str, filter: i32, offset: usize, limit: usize) -> String {
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let mut matched: Vec<&FunctionEntry> = Vec::new();
        let mut total = 0usize;

        for func in &self.functions {
            match filter {
                1 if !func.is_named => continue,
                2 if func.is_named => continue,
                _ => {}
            }
            if !needle_bytes.is_empty() {
                let name_hit = contains_ascii_icase(func.name.as_bytes(), needle_bytes);
                if !name_hit && !(check_hex && va_contains_hex_lower(func.va, needle_bytes)) {
                    continue;
                }
            }
            if total >= offset && matched.len() < limit {
                matched.push(func);
            }
            total += 1;
        }

        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for f in matched {
            let file_off = self.elf.va_to_offset(f.va).unwrap_or(0);
            let _ = writeln!(
                &mut out,
                "{}\t{} • {} bytes\t0x{:X}\t0x{:X}",
                sanitize(&f.name),
                f.source.label(),
                f.size,
                f.va,
                file_off
            );
        }
        out
    }

    // filter: 0 = All, 1 = Imports/PLT, 2 = Exports
    pub fn query_symbols_tsv(&self, query: &str, filter: i32, offset: usize, limit: usize) -> String {
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let mut matched: Vec<&SymbolInfo> = Vec::new();
        let mut total = 0usize;

        for sym in &self.elf.symbols {
            match filter {
                1 if sym.kind != SymbolKind::Import && sym.kind != SymbolKind::PltStub => continue,
                2 if sym.kind != SymbolKind::Export => continue,
                _ => {}
            }
            if !needle_bytes.is_empty() {
                let name_hit = contains_ascii_icase(sym.display_name.as_bytes(), needle_bytes)
                    || contains_ascii_icase(sym.raw_name.as_bytes(), needle_bytes);
                if !name_hit && !(check_hex && va_contains_hex_lower(sym.va, needle_bytes)) {
                    continue;
                }
            }
            if total >= offset && matched.len() < limit {
                matched.push(sym);
            }
            total += 1;
        }

        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for s in matched {
            let file_off = if s.va > 0 { self.elf.va_to_offset(s.va).unwrap_or(0) } else { 0 };
            let _ = writeln!(
                &mut out,
                "{}\t{}\t0x{:X}\t0x{:X}",
                sanitize(&s.display_name),
                s.kind.label(),
                s.va,
                file_off
            );
        }
        out
    }

    pub fn find_xrefs_to_tsv(&self, target_va: u64) -> String {
        let (hits, total) = find_xrefs_to(&self.mmap, &self.elf, &self.functions, target_va);
        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for h in hits {
            let _ = writeln!(
                &mut out,
                "{}\t{} • {}\t0x{:X}\t0x{:X}",
                sanitize(&h.label),
                h.kind,
                h.op,
                h.site_va,
                h.target_va
            );
        }
        out
    }

    pub fn inspect_function_tsv(&self, target_va: u64) -> String {
        let flow = inspect_function_flow_with(
            &self.mmap,
            &self.elf,
            &self.functions,
            |va| self.lookup_string(va),
            |va| self.lookup_symbol(va),
            target_va,
        );
        // Callers are fetched asynchronously by UI via find_xrefs_to_tsv so opening Disasm is instant.
        let callers_total = 0usize;

        let mut out = String::new();
        let file_off = self.elf.va_to_offset(flow.start_va).unwrap_or(0);
        let _ = writeln!(
            &mut out,
            "{}\t0x{:X}\t0x{:X}\t0x{:X}\t{}\t{}\t{}",
            sanitize(&flow.func_name),
            flow.start_va,
            flow.end_va,
            file_off,
            callers_total,
            flow.callees.len(),
            flow.data_refs.len()
        );
        for c in &flow.callees {
            let _ = writeln!(
                &mut out,
                "CALL\t{}\t{}\t0x{:X}\t0x{:X}",
                sanitize(&c.label),
                c.op,
                c.site_va,
                c.target_va
            );
        }
        for d in &flow.data_refs {
            let _ = writeln!(
                &mut out,
                "DATA\t{}\t{}\t0x{:X}\t0x{:X}",
                sanitize(&d.label),
                d.op,
                d.site_va,
                d.target_va
            );
        }
        out
    }

    pub fn disasm_window_tsv(&self, start_va: u64, count: usize) -> String {
        let mut cur_va = start_va;
        let Some(start_off) = self.elf.va_to_offset(cur_va) else {
            return "0\n".to_string();
        };

        let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut arm_pic = ArmPicState::new();
        let mut lines = Vec::with_capacity(count);
        let mut pos = 0usize;
        let max_count = count.clamp(1, 250);

        for idx in 0..max_count {
            let Some(file_off) = start_off.checked_add(pos) else {
                break;
            };
            if file_off >= self.mmap.len() {
                break;
            }
            let arm_mode = self.elf.arm_mode_at(cur_va);
            let is_thumb = arm_mode == ArmMode::Thumb;
            let dec = if arm_mode == ArmMode::Data {
                let max_data = self
                    .elf
                    .next_arm_map_va(cur_va)
                    .map(|n| n.saturating_sub(cur_va) as usize)
                    .unwrap_or(4);
                DecodedInsn::data_item(cur_va, &self.mmap[file_off..], self.elf.is_le, max_data)
            } else {
                decode_instruction_ex(
                    self.elf.arch,
                    cur_va,
                    &self.mmap[file_off..],
                    self.elf.is_le,
                    is_thumb,
                )
            };

            let mut target_va = dec.branch_target.unwrap_or(0);
            let mut comment = String::new();
            let mut row_kind = if dec.is_call {
                1
            } else if dec.is_ret {
                2
            } else if dec.branch_target.is_some() {
                3
            } else {
                0
            };

            if let Some(bt) = dec.branch_target {
                let norm_bt = if self.elf.arch == Arch::Arm { bt & !1 } else { bt };
                if let Some(lbl) = self
                    .lookup_symbol(bt)
                    .or_else(|| self.lookup_symbol(norm_bt))
                    .map(|s| s.to_string())
                    .or_else(|| self.elf.plt_by_va.get(&bt).or_else(|| self.elf.plt_by_va.get(&norm_bt)).cloned())
                    .or_else(|| {
                        find_containing_function(&self.functions, norm_bt)
                            .filter(|f| f.va == norm_bt)
                            .map(|f| f.name.clone())
                    })
                {
                    comment = lbl;
                }
            } else {
                let mut eff_data = step_adrp_state(&mut adrp_pages, idx, &dec).map(|(va, _)| va);
                if eff_data.is_none() && self.elf.arch == Arch::Arm {
                    for (va, _) in arm_pic.step(&self.mmap, &self.elf, is_thumb, idx, &dec).into_iter().flatten() {
                        if describe_data_target_with(
                            &self.mmap,
                            &self.elf,
                            |v| self.lookup_string(v),
                            |v| self.lookup_symbol(v),
                            va,
                        )
                        .is_some()
                        {
                            eff_data = Some(va);
                            break;
                        }
                    }
                }
                if eff_data.is_none() {
                    eff_data = dec.literal_va;
                }

                if let Some(dva) = eff_data {
                    if let Some(desc) = describe_data_target_with(
                        &self.mmap,
                        &self.elf,
                        |v| self.lookup_string(v),
                        |v| self.lookup_symbol(v),
                        dva,
                    ) {
                        target_va = dva;
                        comment = desc;
                        row_kind = 4;
                    }
                }
            }

            if comment.is_empty() && cur_va > start_va {
                if let Some(fn_start) = find_containing_function(&self.functions, cur_va)
                    .filter(|f| f.va == cur_va)
                {
                    comment = format!("; fn {}", fn_start.name);
                }
            }

            let _ = lines.push(format!(
                "0x{:X}\t0x{:X}\t{}\t{}\t{}\t0x{:X}\t{}\t{}",
                dec.va,
                file_off,
                dec.raw_hex(),
                sanitize(&dec.mnemonic),
                sanitize(&dec.operands),
                target_va,
                sanitize(&comment),
                row_kind
            ));

            let step = dec.len.max(1) as usize;
            pos += step;
            cur_va = cur_va.wrapping_add(step as u64);
        }

        let mut out = String::new();
        let _ = writeln!(&mut out, "{}", lines.len());
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    #[inline]
    fn lookup_string(&self, va: u64) -> Option<&StringEntry> {
        self.string_index_by_va.get(&va).and_then(|&idx| self.strings.get(idx))
    }

    #[inline]
    fn lookup_symbol(&self, va: u64) -> Option<&str> {
        self.symbol_by_va
            .get(&va)
            .and_then(|&idx| self.elf.symbols.get(idx))
            .map(|sym| sym.display_name.as_str())
    }
}

#[inline]
fn contains_ascii_icase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let nlen = needle_lower.len();
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut j = 1usize;
            while j < nlen && haystack[i + j].to_ascii_lowercase() == needle_lower[j] {
                j += 1;
            }
            if j == nlen {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline]
fn is_hex_query(needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let s = needle_lower.strip_prefix(b"0x").unwrap_or(needle_lower);
    !s.is_empty() && s.len() <= 16 && s.iter().all(|b| b.is_ascii_hexdigit())
}

#[inline]
fn va_contains_hex_lower(va: u64, needle_lower: &[u8]) -> bool {
    let mut buf = [0u8; 20];
    buf[0] = b'0';
    buf[1] = b'x';
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut v = va;
    let mut tmp = [0u8; 16];
    let mut len = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v != 0 {
            tmp[len] = HEX[(v & 0xF) as usize];
            len += 1;
            v >>= 4;
        }
    }
    for k in 0..len {
        buf[2 + k] = tmp[len - 1 - k];
    }
    let hex_slice = &buf[..2 + len];
    contains_ascii_icase(hex_slice, needle_lower)
}

fn sanitize(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}
