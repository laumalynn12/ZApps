//! Stateful mmap-backed RE analysis session with windowed TSV serialization.

use crate::analysis::functions::{discover_functions, find_containing_function, FunctionEntry};
use crate::analysis::strings::{scan_strings, StringEntry};
use crate::analysis::xrefs::{
    describe_data_target, find_xrefs_to, inspect_function_flow, step_adrp_state, ArmPicState,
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
        let strings = scan_strings(&mmap, &elf);
        let functions = discover_functions(&mmap, &elf);

        let mut string_index_by_va = HashMap::with_capacity(strings.len());
        for (i, s) in strings.iter().enumerate() {
            string_index_by_va.entry(s.va).or_insert(i);
        }

        let mut symbol_by_va = HashMap::with_capacity(elf.symbols.len());
        for (i, sym) in elf.symbols.iter().enumerate() {
            if sym.va != 0 {
                symbol_by_va.entry(sym.va).or_insert(i);
            }
        }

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
        let needle = query.trim().to_lowercase();
        let mut matched: Vec<(&StringEntry, String)> = Vec::new();
        let mut total = 0usize;

        for entry in &self.strings {
            let preview = entry.read_preview(&self.mmap, 120);
            if !needle.is_empty() {
                let va_hex = format!("0x{:x}", entry.va);
                if !preview.to_lowercase().contains(&needle) && !va_hex.contains(&needle) {
                    continue;
                }
            }
            if total >= offset && matched.len() < limit {
                matched.push((entry, preview));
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
        let needle = query.trim().to_lowercase();
        let mut matched: Vec<&FunctionEntry> = Vec::new();
        let mut total = 0usize;

        for func in &self.functions {
            match filter {
                1 if !func.is_named => continue,
                2 if func.is_named => continue,
                _ => {}
            }
            if !needle.is_empty() {
                let va_hex = format!("0x{:x}", func.va);
                if !func.name.to_lowercase().contains(&needle) && !va_hex.contains(&needle) {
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
        let needle = query.trim().to_lowercase();
        let mut matched: Vec<&SymbolInfo> = Vec::new();
        let mut total = 0usize;

        for sym in &self.elf.symbols {
            match filter {
                1 if sym.kind != SymbolKind::Import && sym.kind != SymbolKind::PltStub => continue,
                2 if sym.kind != SymbolKind::Export => continue,
                _ => {}
            }
            if !needle.is_empty() {
                let va_hex = format!("0x{:x}", sym.va);
                if !sym.display_name.to_lowercase().contains(&needle)
                    && !sym.raw_name.to_lowercase().contains(&needle)
                    && !va_hex.contains(&needle)
                {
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
        let strings_map = self.string_va_map();
        let syms_map = self.symbol_va_map();
        let flow = inspect_function_flow(
            &self.mmap,
            &self.elf,
            &self.functions,
            &strings_map,
            &syms_map,
            target_va,
        );
        let (_, callers_total) = find_xrefs_to(&self.mmap, &self.elf, &self.functions, flow.start_va);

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
        let strings_map = self.string_va_map();
        let syms_map = self.symbol_va_map();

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
                if let Some(lbl) = syms_map
                    .get(&bt)
                    .or_else(|| syms_map.get(&norm_bt))
                    .map(|s| (*s).to_string())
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
                    for (va, _) in arm_pic.step(&self.mmap, &self.elf, is_thumb, idx, &dec) {
                        if describe_data_target(&self.mmap, &self.elf, &strings_map, &syms_map, va).is_some() {
                            eff_data = Some(va);
                            break;
                        }
                    }
                }
                if eff_data.is_none() {
                    eff_data = dec.literal_va;
                }

                if let Some(dva) = eff_data {
                    if let Some(desc) = describe_data_target(&self.mmap, &self.elf, &strings_map, &syms_map, dva) {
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

    fn string_va_map(&self) -> HashMap<u64, &StringEntry> {
        let mut map = HashMap::with_capacity(self.string_index_by_va.len());
        for (&va, &idx) in &self.string_index_by_va {
            if let Some(se) = self.strings.get(idx) {
                map.insert(va, se);
            }
        }
        map
    }

    fn symbol_va_map(&self) -> HashMap<u64, &str> {
        let mut map = HashMap::with_capacity(self.symbol_by_va.len());
        for (&va, &idx) in &self.symbol_by_va {
            if let Some(sym) = self.elf.symbols.get(idx) {
                map.insert(va, sym.display_name.as_str());
            }
        }
        map
    }
}

fn sanitize(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}
