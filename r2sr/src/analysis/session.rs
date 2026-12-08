//! Stateful mmap-backed RE analysis session with windowed TSV serialization.

use crate::analysis::cfg::{build_function_cfg, FunctionCfg};
use crate::analysis::dataflow::analyze_function_dataflow;
use crate::analysis::functions::{
    discover_functions, discover_layer1_functions, find_containing_function, FunctionEntry,
};
use crate::analysis::strings::{scan_strings, StringEncoding, StringEntry};
use crate::analysis::xrefs::{
    describe_data_target_with, find_xrefs_to, inspect_function_flow_with, step_adrp_state,
    ArmPicState,
};
use crate::arch::{decode_instruction_ex, DecodedInsn};
use crate::binary::demangle::DemangleScratch;
use crate::binary::dwarf::{DwarfInfo, DwarfSections};
use crate::binary::elf::{
    demangle_raw_with_scratch, Arch, ArmMode, ElfBinary, SymbolInfo, SymbolKind,
};
use memmap2::{Mmap, MmapOptions};
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write;
use std::fs::File;
use std::io::BufWriter;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

const DECOMP_CACHE_CAP: usize = 32;
const CFG_CACHE_CAP: usize = 16;

/// Builds the symbol VA index: `(va, priority-packed symbol idx)` sorted
/// by VA (ties broken by kind priority: Export < Local < PltStub <
/// Import). Sorted with the linear-time radix sort (see
/// `radix_sort_u64_pairs`): the comparison sort cost ~20 ms here on
/// libUE4.so. Extracted so the index can be built lazily on first use
/// instead of inside open().
fn build_symbol_va_index(syms: &[SymbolInfo]) -> Vec<(u64, u32)> {
    const SYM_IDX_MASK: u32 = (1u32 << 30) - 1;
    let mut pairs: Vec<(u64, u64)> = Vec::with_capacity(syms.len());
    for (i, sym) in syms.iter().enumerate() {
        if sym.va != 0 && (i as u32) <= SYM_IDX_MASK {
            let inv_prio: u32 = match sym.kind {
                SymbolKind::Export => 0,
                SymbolKind::Local => 1,
                SymbolKind::PltStub => 2,
                SymbolKind::Import => 3,
            };
            pairs.push((sym.va, ((inv_prio << 30) | (i as u32)) as u64));
        }
    }
    crate::binary::elf::radix_sort_u64_pairs(&mut pairs);
    pairs
        .into_iter()
        .map(|(va, packed)| (va, packed as u32))
        .collect()
}

/// Key for the decompiled-output cache: (function VA, include address
/// comments, max instructions).
type DecompCacheKey = (u64, bool, usize);

pub struct AnalysisSession {
    pub mmap: Mmap,
    pub file_size: u64,
    pub elf: ElfBinary,
    pub strings: Vec<StringEntry>,
    functions: RwLock<Arc<Vec<FunctionEntry>>>,
    // Lazily built on first use: the index is a pure cache over
    // `elf.symbols` (only `lookup_symbol_raw` /
    // `lookup_symbol_aliases` read it), and building it in open() costs
    // ~15 ms of CPU against the <100 ms open budget.
    symbol_va_index: OnceLock<Vec<(u64, u32)>>,
    // Lazily parsed on first DWARF query (absent on stripped binaries, then cheap).
    dwarf: OnceLock<DwarfInfo>,
    is_enriched: AtomicBool,
    enrich_started: AtomicBool,
    cfg_cache: Mutex<VecDeque<(u64, Arc<FunctionCfg>)>>,
    decomp_cache: Mutex<VecDeque<(DecompCacheKey, String)>>,
    export_cancel: AtomicBool,
    export_progress: AtomicUsize,
    /// Shared cancel flag for `decompile_function`. The
    /// previous code created a throwaway `AtomicBool` per call that no
    /// caller could ever set, so the only guard was the 1500 ms default
    /// timeout in `DecompOpts`. One decompile at a time is assumed (as with
    /// `export_cancel`); `cancel_decompile()` sets this flag.
    decomp_cancel: AtomicBool,
}

impl AnalysisSession {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("Failed to open library: {e}"))?;
        Self::open_file_range(file, 0, None)
    }

    #[cfg(unix)]
    pub fn open_fd(raw_fd: i32) -> Result<Self, String> {
        Self::open_fd_range(raw_fd, 0, None)
    }

    #[cfg(unix)]
    pub fn open_fd_range(raw_fd: i32, offset: u64, len: Option<u64>) -> Result<Self, String> {
        use std::os::fd::BorrowedFd;
        if raw_fd < 0 {
            return Err("Invalid file descriptor.".to_string());
        }
        let dup_fd = unsafe { BorrowedFd::borrow_raw(raw_fd) }
            .try_clone_to_owned()
            .map_err(|e| format!("Failed to duplicate fd {raw_fd}: {e}"))?;
        Self::open_file_range(File::from(dup_fd), offset, len)
    }

    fn open_file_range(file: File, offset: u64, map_len: Option<u64>) -> Result<Self, String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to stat library: {e}"))?;
        let total_file_len = meta.len();
        let file_size = match map_len {
            Some(l) => {
                if offset
                    .checked_add(l)
                    .map(|e| e > total_file_len)
                    .unwrap_or(true)
                {
                    return Err("Mapped range exceeds file size.".to_string());
                }
                l
            }
            None => total_file_len,
        };
        let mmap = unsafe {
            if let Some(len) = map_len {
                let len_usize =
                    usize::try_from(len).map_err(|_| "Mapped length overflow".to_string())?;
                MmapOptions::new()
                    .offset(offset)
                    .len(len_usize)
                    .map(&file)
                    .map_err(|e| format!("mmap range failed: {e}"))?
            } else {
                Mmap::map(&file).map_err(|e| format!("mmap failed: {e}"))?
            }
        };
        #[cfg(unix)]
        {
            let _ = mmap.advise(memmap2::Advice::WillNeed);
        }
        let mut elf = ElfBinary::parse_header(&mmap)?;
        // The string scan only needs sections/segments, so it runs on a
        // header-only copy while the symbol phase fills in this one.
        let scan_elf = elf.clone();
        let (strings, layer1_funcs) = std::thread::scope(|scope| {
            let s_handle = scope.spawn(|| scan_strings(&mmap, &scan_elf));
            elf.complete_symbols(&mmap, false);
            let layer1_funcs = discover_layer1_functions(&elf);
            // No vtable-map warmup here: the map build costs ~37 ms of
            // CPU (14k `_ZTV` names: allocations + demangle fallbacks),
            // which would come straight out of the <100 ms open budget.
            // It builds lazily on the first dataflow call that needs it
            // (one-time ~37 ms, cached in `elf.lazy`). Relocation tables
            // are likewise NOT warmed here, for the same reason.

            // A panicking worker yields empty partial results rather than
            // panicking open().
            (s_handle.join().unwrap_or_default(), layer1_funcs)
        });

        // Enrichment is always deferred : running full
        // discovery (Layer-3 sweep +.eh_frame parse) inside open() can
        // exceed the 100 ms open budget even for small.so files, and the
        // threshold cannot be time-budgeted because discovery is not
        // interruptible. The JNI bridge spawns a background thread that
        // calls run_enrichment() after open; other callers do the same.
        let eager_enrich = false;
        let final_funcs = if eager_enrich {
            discover_functions(&mmap, &elf)
        } else {
            layer1_funcs
        };

        Ok(Self {
            mmap,
            file_size,
            elf,
            strings,
            functions: RwLock::new(Arc::new(final_funcs)),
            symbol_va_index: OnceLock::new(),
            dwarf: OnceLock::new(),
            is_enriched: AtomicBool::new(eager_enrich),
            enrich_started: AtomicBool::new(eager_enrich),
            cfg_cache: Mutex::new(VecDeque::with_capacity(CFG_CACHE_CAP)),
            decomp_cache: Mutex::new(VecDeque::with_capacity(DECOMP_CACHE_CAP)),
            export_cancel: AtomicBool::new(false),
            export_progress: AtomicUsize::new(0),
            decomp_cancel: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn functions_arc(&self) -> Arc<Vec<FunctionEntry>> {
        // Recover from a poisoned lock instead of panicking.
        self.functions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// DWARF info, parsed lazily on first use and cached for the session.
    pub fn dwarf_info(&self) -> &DwarfInfo {
        self.dwarf.get_or_init(|| {
            let secs = DwarfSections::from_elf(&self.mmap, &self.elf);
            DwarfInfo::parse_sections(&secs, self.elf.is_le)
        })
    }

    pub fn dwarf_summary_tsv(&self) -> String {
        let d = self.dwarf_info();
        format!(
            "{}\t{}\t{}\t{}\t{}\n",
            d.has_dwarf as u8,
            d.cus.len(),
            d.functions.len(),
            d.line_row_count(),
            d.files.len()
        )
    }

    pub fn query_dwarf_functions_tsv(
        &self,
        query: &str,
        offset: usize,
        limit: usize,
    ) -> String {
        let d = self.dwarf_info();
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let mut total = 0usize;
        let mut out = String::new();
        let mut rows: Vec<String> = Vec::new();
        for f in &d.functions {
            let hit = needle_bytes.is_empty()
                || f.name.to_ascii_lowercase().contains(&needle)
                || (check_hex && va_contains_hex_lower(f.va, needle_bytes));
            if !hit {
                continue;
            }
            if total >= offset && rows.len() < limit {
                let location = if f.file.is_empty() {
                    String::new()
                } else if f.line > 0 {
                    format!("{}:{}", f.file, f.line)
                } else {
                    f.file.clone()
                };
                rows.push(format!(
                    "{}\t{}\t0x{:X}\t0x{:X}",
                    sanitize(&f.name),
                    sanitize(&location),
                    f.va,
                    f.end
                ));
            }
            total += 1;
        }
        let _ = writeln!(&mut out, "{total}");
        for row in rows {
            out.push_str(&row);
            out.push('\n');
        }
        out
    }

    pub fn lookup_dwarf_line_tsv(&self, va: u64) -> String {
        let d = self.dwarf_info();
        let Some((file, line, col)) = d.line_for(va) else {
            return String::new();
        };
        let func = d.function_at(va).map(|f| f.name.as_str()).unwrap_or("");
        format!(
            "{}\t{}\t{}\t{}\n",
            sanitize(file),
            line,
            col,
            sanitize(func)
        )
    }

    #[inline]
    pub fn is_enriched(&self) -> bool {
        self.is_enriched.load(Ordering::Acquire)
    }

    /// Completes deferred `.eh_frame` + `.text` Layer-3 function discovery.
    /// This is a blocking call on the calling thread (the old
    /// docstring said "in the background", but nothing is spawned here — the
    /// JNI bridge runs it on its own background thread). Guarded by
    /// `enrich_started` so it runs at most once; `is_enriched()` reports
    /// completion.
    pub fn run_enrichment(&self) {
        if self.enrich_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let full = discover_functions(&self.mmap, &self.elf);
        if let Ok(mut guard) = self.functions.write() {
            *guard = Arc::new(full);
        }
        self.is_enriched.store(true, Ordering::Release);
    }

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

    // filter: 0 = All, 1 = Named only, 2 = sub_* only
    pub fn query_functions_tsv(
        &self,
        query: &str,
        filter: i32,
        offset: usize,
        limit: usize,
    ) -> String {
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let needs_demangle = query_needs_demangle(needle_bytes);
        let prefilter = if needs_demangle {
            longest_ident_token(needle_bytes)
        } else {
            &[]
        };
        let funcs = self.functions_arc();
        let mut scratch = DemangleScratch::default();
        let mut matched: Vec<&FunctionEntry> = Vec::new();
        let total = if !needle_bytes.is_empty() && funcs.len() >= 16_384 && limit > 0 {
            let cap_per_thread = offset.saturating_add(limit);
            let n_threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4))
                .unwrap_or(1);
            let chunk_size = funcs.len().div_ceil(n_threads);
            let chunk_res: Vec<(usize, Vec<usize>)> = std::thread::scope(|scope| {
                let funcs_ref = &funcs;
                let mut handles = Vec::with_capacity(n_threads);
                for tid in 0..n_threads {
                    let start = tid * chunk_size;
                    if start >= funcs_ref.len() {
                        break;
                    }
                    let end = ((tid + 1) * chunk_size).min(funcs_ref.len());
                    handles.push(scope.spawn(move || {
                        let mut local_scratch = DemangleScratch::default();
                        let mut local_total = 0usize;
                        let mut local_hits = Vec::new();
                        for (rel_idx, func) in funcs_ref[start..end].iter().enumerate() {
                            if self.func_matches(
                                func,
                                filter,
                                needle_bytes,
                                check_hex,
                                needs_demangle,
                                prefilter,
                                &mut local_scratch,
                            ) {
                                if local_hits.len() < cap_per_thread {
                                    local_hits.push(start + rel_idx);
                                }
                                local_total += 1;
                            }
                        }
                        (local_total, local_hits)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });

            let mut sum = 0usize;
            for (ct, hits) in &chunk_res {
                let chunk_start = sum;
                let chunk_end = sum + ct;
                if chunk_end > offset && matched.len() < limit {
                    let skip = offset.saturating_sub(chunk_start);
                    for &gidx in hits.iter().skip(skip) {
                        if matched.len() >= limit {
                            break;
                        }
                        matched.push(&funcs[gidx]);
                    }
                }
                sum = chunk_end;
            }
            sum
        } else {
            let mut count = 0usize;
            for func in funcs.iter() {
                if !self.func_matches(
                    func,
                    filter,
                    needle_bytes,
                    check_hex,
                    needs_demangle,
                    prefilter,
                    &mut scratch,
                ) {
                    continue;
                }
                if count >= offset && matched.len() < limit {
                    matched.push(func);
                }
                count += 1;
            }
            count
        };

        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for f in matched {
            let file_off = self.elf.va_to_offset(f.va).unwrap_or(0);
            let name = f.display_name(&self.mmap, &self.elf, &mut scratch);
            let _ = writeln!(
                &mut out,
                "{}\t{} • {} bytes\t0x{:X}\t0x{:X}",
                sanitize(&name),
                f.source.label(),
                f.size,
                f.va,
                file_off
            );
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn func_matches(
        &self,
        func: &FunctionEntry,
        filter: i32,
        needle_bytes: &[u8],
        check_hex: bool,
        needs_demangle: bool,
        prefilter: &[u8],
        scratch: &mut DemangleScratch,
    ) -> bool {
        match filter {
            1 if !func.is_named => return false,
            2 if func.is_named => return false,
            _ => {}
        }
        if needle_bytes.is_empty() {
            return true;
        }
        let name_hit = if let Some(raw_bytes) = func.raw_bytes(&self.mmap, &self.elf) {
            if !needs_demangle {
                contains_ascii_icase(raw_bytes, needle_bytes)
            } else if prefilter.is_empty() || contains_ascii_icase(raw_bytes, prefilter) {
                let raw_str = String::from_utf8_lossy(raw_bytes);
                let dem = demangle_raw_with_scratch(&raw_str, scratch);
                contains_ascii_icase(dem.as_bytes(), needle_bytes)
            } else {
                false
            }
        } else {
            sub_va_contains_lower(func.va, needle_bytes)
        };
        name_hit || (check_hex && va_contains_hex_lower(func.va, needle_bytes))
    }

    // filter: 0 = All, 1 = Imports/PLT, 2 = Exports
    pub fn query_symbols_tsv(
        &self,
        query: &str,
        filter: i32,
        offset: usize,
        limit: usize,
    ) -> String {
        let needle = query.trim().to_ascii_lowercase();
        let needle_bytes = needle.as_bytes();
        let check_hex = is_hex_query(needle_bytes);
        let needs_demangle = query_needs_demangle(needle_bytes);
        let prefilter = if needs_demangle {
            longest_ident_token(needle_bytes)
        } else {
            &[]
        };
        let syms = &self.elf.symbols;
        let mut scratch = DemangleScratch::default();
        let mut matched: Vec<&SymbolInfo> = Vec::new();
        let total = if !needle_bytes.is_empty() && syms.len() >= 16_384 && limit > 0 {
            let cap_per_thread = offset.saturating_add(limit);
            let n_threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 4))
                .unwrap_or(1);
            let chunk_size = syms.len().div_ceil(n_threads);
            let chunk_res: Vec<(usize, Vec<usize>)> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(n_threads);
                for tid in 0..n_threads {
                    let start = tid * chunk_size;
                    if start >= syms.len() {
                        break;
                    }
                    let end = ((tid + 1) * chunk_size).min(syms.len());
                    handles.push(scope.spawn(move || {
                        let mut local_scratch = DemangleScratch::default();
                        let mut local_total = 0usize;
                        let mut local_hits = Vec::new();
                        for (rel_idx, sym) in syms[start..end].iter().enumerate() {
                            if self.sym_matches(
                                sym,
                                filter,
                                needle_bytes,
                                check_hex,
                                needs_demangle,
                                prefilter,
                                &mut local_scratch,
                            ) {
                                if local_hits.len() < cap_per_thread {
                                    local_hits.push(start + rel_idx);
                                }
                                local_total += 1;
                            }
                        }
                        (local_total, local_hits)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });

            let mut sum = 0usize;
            for (ct, hits) in &chunk_res {
                let chunk_start = sum;
                let chunk_end = sum + ct;
                if chunk_end > offset && matched.len() < limit {
                    let skip = offset.saturating_sub(chunk_start);
                    for &gidx in hits.iter().skip(skip) {
                        if matched.len() >= limit {
                            break;
                        }
                        matched.push(&syms[gidx]);
                    }
                }
                sum = chunk_end;
            }
            sum
        } else {
            let mut count = 0usize;
            for sym in syms {
                if !self.sym_matches(
                    sym,
                    filter,
                    needle_bytes,
                    check_hex,
                    needs_demangle,
                    prefilter,
                    &mut scratch,
                ) {
                    continue;
                }
                if count >= offset && matched.len() < limit {
                    matched.push(sym);
                }
                count += 1;
            }
            count
        };

        let mut out = String::new();
        let _ = writeln!(&mut out, "{total}");
        for s in matched {
            let file_off = if s.va > 0 {
                self.elf.va_to_offset(s.va).unwrap_or(0)
            } else {
                0
            };
            let name = s.display_name_with_scratch(&self.mmap, &self.elf, &mut scratch);
            let _ = writeln!(
                &mut out,
                "{}\t{}\t0x{:X}\t0x{:X}",
                sanitize(&name),
                s.kind.label(),
                s.va,
                file_off
            );
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn sym_matches(
        &self,
        sym: &SymbolInfo,
        filter: i32,
        needle_bytes: &[u8],
        check_hex: bool,
        needs_demangle: bool,
        prefilter: &[u8],
        scratch: &mut DemangleScratch,
    ) -> bool {
        match filter {
            1 if sym.kind != SymbolKind::Import && sym.kind != SymbolKind::PltStub => return false,
            2 if sym.kind != SymbolKind::Export => return false,
            _ => {}
        }
        if needle_bytes.is_empty() {
            return true;
        }
        let raw_bytes = sym.raw_bytes(&self.mmap, &self.elf);
        let name_hit = if !needs_demangle {
            contains_ascii_icase(raw_bytes, needle_bytes)
        } else if prefilter.is_empty() || contains_ascii_icase(raw_bytes, prefilter) {
            let dem = sym.display_name_with_scratch(&self.mmap, &self.elf, scratch);
            contains_ascii_icase(dem.as_bytes(), needle_bytes)
        } else {
            false
        };
        name_hit || (check_hex && va_contains_hex_lower(sym.va, needle_bytes))
    }

    pub fn find_xrefs_to_tsv(&self, target_va: u64) -> String {
        let funcs = self.functions_arc();
        let (hits, total) = find_xrefs_to(&self.mmap, &self.elf, &funcs, target_va);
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
        let funcs = self.functions_arc();
        let flow = inspect_function_flow_with(
            &self.mmap,
            &self.elf,
            &funcs,
            |va| self.lookup_string(va),
            |va| self.lookup_symbol_cow(va),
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

    pub fn get_or_build_cfg(&self, target_va: u64) -> Arc<FunctionCfg> {
        let funcs = self.functions_arc();
        let cache_key = find_containing_function(&funcs, target_va)
            .map(|f| f.va)
            .unwrap_or(target_va);
        if let Ok(mut guard) = self.cfg_cache.lock() {
            // True LRU : a hit promotes the entry to the back,
            // like decomp_cache, instead of the old FIFO behaviour where a
            // hit left the entry at the front to be evicted first.
            if let Some(pos) = guard.iter().position(|(k, _)| *k == cache_key) {
                if let Some(entry) = guard.remove(pos) {
                    let cfg = Arc::clone(&entry.1);
                    guard.push_back(entry);
                    return cfg;
                }
            }
        }
        let built = Arc::new(build_function_cfg(&self.mmap, &self.elf, &funcs, target_va));
        if let Ok(mut guard) = self.cfg_cache.lock() {
            if !guard.iter().any(|(k, _)| *k == cache_key) {
                if guard.len() >= CFG_CACHE_CAP {
                    guard.pop_front();
                }
                guard.push_back((cache_key, Arc::clone(&built)));
            }
        }
        built
    }

    pub fn inspect_cfg_tsv(&self, target_va: u64) -> String {
        let cfg = self.get_or_build_cfg(target_va);
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "CFG\t{}\t0x{:X}\t0x{:X}\t{}\t{}\t{}\t{}",
            sanitize(&cfg.func_name),
            cfg.start_va,
            cfg.end_va,
            cfg.blocks.len(),
            cfg.edges.len(),
            cfg.switch_tables,
            if cfg.truncated { 1 } else { 0 }
        );
        for blk in &cfg.blocks {
            let first = blk.insns.first().map(|i| i.mnemonic.as_str()).unwrap_or("");
            let last = blk.insns.last().map(|i| i.mnemonic.as_str()).unwrap_or("");
            let summary = if blk.insns.len() <= 1 || first == last {
                first.to_string()
            } else {
                format!("{first} .. {last}")
            };
            let _ = writeln!(
                &mut out,
                "BLK\t{}\t0x{:X}\t0x{:X}\t{}\t{}\t{}",
                blk.id,
                blk.start_va,
                blk.end_va,
                blk.insns.len(),
                blk.tail.label(),
                sanitize(&summary)
            );
        }
        for edge in &cfg.edges {
            let to_blk = edge.to_block.map(|id| id as isize).unwrap_or(-1);
            let sw = edge.switch_case.map(|c| c as isize).unwrap_or(-1);
            let _ = writeln!(
                &mut out,
                "EDG\t{}\t{}\t0x{:X}\t{}\t{}",
                edge.from_block,
                to_blk,
                edge.to_va,
                edge.kind.label(),
                sw
            );
        }
        out
    }

    pub fn inspect_dataflow_tsv(&self, target_va: u64) -> String {
        let funcs = self.functions_arc();
        let cfg = self.get_or_build_cfg(target_va);
        let df = analyze_function_dataflow(
            &self.mmap,
            &self.elf,
            &funcs,
            &cfg,
            |va| self.lookup_string(va),
            |va| self.lookup_symbol_cow(va),
        );
        let mut out = String::new();
        let ret = df.return_val.as_deref().unwrap_or("");
        // Last field is the dataflow `truncated` flag (1 = known-incomplete:
        // a block hit the visit cap or the abstract stack evicted a spill
        // slot, so call sites / struct accesses below may be missing).
        let _ = writeln!(
            &mut out,
            "DF\t{}\t0x{:X}\t0x{:X}\t{}\t{}\t{}\t{}\t{}",
            sanitize(&df.func_name),
            df.start_va,
            df.end_va,
            df.block_count,
            df.edge_count,
            df.switch_tables,
            sanitize(ret),
            if df.truncated { 1 } else { 0 }
        );
        for cs in &df.call_sites {
            let tva = cs.target_va.unwrap_or(0);
            let args_joined = cs.args.join(", ");
            let _ = writeln!(
                &mut out,
                "CALL\t0x{:X}\t{}\t{}\t0x{:X}\t{}\t{}\t{}\t{}",
                cs.site_va,
                cs.block_id,
                sanitize(&cs.mnemonic),
                tva,
                sanitize(&cs.target_label),
                if cs.is_indirect { 1 } else { 0 },
                cs.confidence.label(),
                sanitize(&args_joined)
            );
        }
        let mut unique_acc: BTreeMap<(u8, i64, bool, u8), u64> = BTreeMap::new();
        for acc in &df.struct_accesses {
            unique_acc
                .entry((acc.base_arg, acc.offset, acc.is_write, acc.width_bytes))
                .or_insert(acc.site_va);
        }
        for ((base_arg, offset, is_write, width), site_va) in unique_acc {
            let off_str = if offset >= 0 {
                format!("+0x{offset:X}")
            } else {
                format!("-0x{:X}", offset.wrapping_neg())
            };
            let _ = writeln!(
                &mut out,
                "ACC\t0x{:X}\targ{}\t{}\t{}\t{}",
                site_va,
                base_arg,
                off_str,
                width,
                if is_write { "W" } else { "R" }
            );
        }
        out
    }

    pub fn disasm_window_tsv(&self, start_va: u64, count: usize) -> String {
        let mut cur_va = start_va;
        let Some(start_off) = self.elf.va_to_offset(cur_va) else {
            return "0\n".to_string();
        };
        let funcs = self.functions_arc();

        let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut arm_pic = ArmPicState::new();
        let mut scratch = DemangleScratch::default();
        let mut prev_dwarf_loc: Option<(String, u32)> = None;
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
                let norm_bt = if self.elf.arch == Arch::Arm {
                    bt & !1
                } else {
                    bt
                };
                if let Some(lbl) = self
                    .lookup_symbol_with_scratch(bt, &mut scratch)
                    .or_else(|| self.lookup_symbol_with_scratch(norm_bt, &mut scratch))
                    .map(|s| s.into_owned())
                    .or_else(|| {
                        self.elf
                            .plt_by_va
                            .get(&bt)
                            .or_else(|| self.elf.plt_by_va.get(&norm_bt))
                            .map(|raw| demangle_raw_with_scratch(raw, &mut scratch).into_owned())
                    })
                    .or_else(|| {
                        find_containing_function(&funcs, norm_bt)
                            .filter(|f| f.va == norm_bt)
                            .map(|f| f.display_name(&self.mmap, &self.elf, &mut scratch))
                    })
                {
                    comment = lbl;
                }
            } else {
                let mut eff_data = step_adrp_state(&mut adrp_pages, idx, &dec).map(|(va, _)| va);
                if eff_data.is_none() && self.elf.arch == Arch::Arm {
                    for (va, _) in arm_pic
                        .step(&self.mmap, &self.elf, is_thumb, idx, &dec)
                        .into_iter()
                        .flatten()
                    {
                        if describe_data_target_with(
                            &self.mmap,
                            &self.elf,
                            |v| self.lookup_string(v),
                            |v| self.lookup_symbol_cow(v),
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
                        |v| self.lookup_symbol_cow(v),
                        dva,
                    ) {
                        target_va = dva;
                        comment = desc;
                        row_kind = 4;
                    }
                }
            }

            if comment.is_empty() && cur_va > start_va {
                if let Some(fn_start) =
                    find_containing_function(&funcs, cur_va).filter(|f| f.va == cur_va)
                {
                    comment = format!(
                        "; fn {}",
                        fn_start.display_name(&self.mmap, &self.elf, &mut scratch)
                    );
                }
            }

            // DWARF source location, annotated only where it changes.
            let dwarf_loc = if self.dwarf_info().has_dwarf {
                self.dwarf_info()
                    .line_for(cur_va)
                    .map(|(file, line, col)| (file.to_string(), line, col))
            } else {
                None
            };
            match &dwarf_loc {
                Some((file, line, col)) => {
                    let key = (file.clone(), *line);
                    if prev_dwarf_loc.as_ref() != Some(&key) {
                        let loc = format!("{file}:{line}:{col}");
                        if comment.is_empty() {
                            comment = loc;
                        } else {
                            comment = format!("{comment} ; {loc}");
                        }
                        prev_dwarf_loc = Some(key);
                    }
                }
                None => prev_dwarf_loc = None,
            }

            lines.push(format!(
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
        let idx = self.strings.binary_search_by_key(&va, |s| s.va).ok()?;
        self.strings.get(idx)
    }

    /// Symbol VA index, built lazily on first use.
    fn symbol_va_index(&self) -> &[(u64, u32)] {
        self.symbol_va_index
            .get_or_init(|| build_symbol_va_index(&self.elf.symbols))
    }

    #[inline]
    fn lookup_symbol_raw(&self, va: u64) -> Option<Cow<'_, str>> {
        let idx = self.symbol_va_index();
        let pos = idx.partition_point(|p| p.0 < va);
        let &(found_va, packed) = idx.get(pos)?;
        if found_va != va {
            return None;
        }
        let idx = (packed & ((1u32 << 30) - 1)) as usize;
        self.elf
            .symbols
            .get(idx)
            .map(|s| self.elf.sym_raw_name(&self.mmap, s))
    }

    pub fn lookup_symbol_aliases(&self, va: u64, scratch: &mut DemangleScratch) -> Vec<String> {
        let idx = self.symbol_va_index();
        let start = idx.partition_point(|p| p.0 < va);
        let mut out = Vec::new();
        for &(v, packed) in &idx[start..] {
            if v != va {
                break;
            }
            let idx = (packed & ((1u32 << 30) - 1)) as usize;
            if let Some(sym) = self.elf.symbols.get(idx) {
                let name = sym
                    .display_name_with_scratch(&self.mmap, &self.elf, scratch)
                    .into_owned();
                if !name.is_empty() && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    }

    #[inline]
    fn lookup_symbol_with_scratch<'a>(
        &'a self,
        va: u64,
        scratch: &mut DemangleScratch,
    ) -> Option<Cow<'a, str>> {
        let raw = self.lookup_symbol_raw(va)?;
        match raw {
            Cow::Borrowed(s) => Some(demangle_raw_with_scratch(s, scratch)),
            Cow::Owned(s) => Some(Cow::Owned(
                demangle_raw_with_scratch(&s, scratch).into_owned(),
            )),
        }
    }

    pub fn generate_signatures(
        &self,
        options: &crate::analysis::sign::SignOptions,
        cancel: &AtomicBool,
    ) -> Vec<crate::analysis::sign::SignItem> {
        crate::analysis::sign::generate_signatures(self, options, cancel)
    }

    #[inline]
    pub(crate) fn lookup_string_pub(&self, va: u64) -> Option<&StringEntry> {
        self.lookup_string(va)
    }

    #[inline]
    pub(crate) fn lookup_symbol_pub(&self, va: u64) -> Option<Cow<'_, str>> {
        self.lookup_symbol_cow(va)
    }

    pub(crate) fn get_cached_decomp(
        &self,
        va: u64,
        addr_comments: bool,
        max_insns: usize,
    ) -> Option<String> {
        let key = (va, addr_comments, max_insns);
        let mut guard = self.decomp_cache.lock().ok()?;
        let pos = guard.iter().position(|(k, _)| *k == key)?;
        let entry = guard.remove(pos)?;
        guard.push_back(entry);
        guard.back().map(|(_, s)| s.clone())
    }

    pub(crate) fn put_cached_decomp(
        &self,
        va: u64,
        addr_comments: bool,
        max_insns: usize,
        code: String,
    ) {
        let key = (va, addr_comments, max_insns);
        if let Ok(mut guard) = self.decomp_cache.lock() {
            if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
                guard.remove(pos);
            } else if guard.len() >= DECOMP_CACHE_CAP {
                guard.pop_front();
            }
            guard.push_back((key, code));
        }
    }

    pub fn decompile_function(&self, va: u64, flags: i32) -> Result<String, String> {
        let opts = crate::decomp::DecompOpts {
            addr_comments: (flags & 1) != 0,
            ..Default::default()
        };
        // Real cancel handle : the flag is cleared here and
        // `cancel_decompile()` sets it, so a caller can abort an in-progress
        // decompile instead of relying only on the 1500 ms default timeout.
        self.decomp_cancel.store(false, Ordering::Release);
        crate::decomp::decompile(self, va, &opts, &self.decomp_cancel)
    }

    /// Cancels an in-progress `decompile_function` call.
    #[inline]
    pub fn cancel_decompile(&self) {
        self.decomp_cancel.store(true, Ordering::Release);
    }

    #[cfg(unix)]
    pub fn export_all_fd(
        &self,
        raw_fd: i32,
        flags: i32,
        filter_kind: i32,
        range_start: u64,
        range_end: u64,
    ) -> i32 {
        use std::os::fd::FromRawFd;
        if raw_fd < 0 {
            return -1;
        }
        // Take ownership of detached fd so OS descriptor always closes on drop.
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        let opts = crate::decomp::DecompOpts {
            addr_comments: (flags & 1) != 0,
            ..Default::default()
        };
        let filter = match filter_kind {
            1 => crate::decomp::ExportFilter::NamedOnly,
            2 => crate::decomp::ExportFilter::Range(range_start, range_end),
            _ => crate::decomp::ExportFilter::All,
        };
        self.export_cancel.store(false, Ordering::Release);
        self.export_progress.store(0, Ordering::Release);
        match crate::decomp::export_all(
            self,
            &mut writer,
            &opts,
            &self.export_cancel,
            &self.export_progress,
            filter,
        ) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }

    #[cfg(not(unix))]
    pub fn export_all_fd(
        &self,
        _raw_fd: i32,
        _flags: i32,
        _filter_kind: i32,
        _range_start: u64,
        _range_end: u64,
    ) -> i32 {
        -3
    }

    #[inline]
    pub fn export_progress(&self) -> usize {
        self.export_progress.load(Ordering::Acquire)
    }

    #[inline]
    pub fn export_cancel(&self) {
        self.export_cancel.store(true, Ordering::Release);
    }

    #[inline]
    fn lookup_symbol_cow(&self, va: u64) -> Option<Cow<'_, str>> {
        let raw = self.lookup_symbol_raw(va)?;
        if !raw.starts_with("_Z") {
            return Some(raw);
        }
        let mut scratch = DemangleScratch::default();
        Some(Cow::Owned(
            demangle_raw_with_scratch(&raw, &mut scratch).into_owned(),
        ))
    }
}

#[inline]
fn query_needs_demangle(needle: &[u8]) -> bool {
    needle.iter().any(|&b| {
        matches!(
            b,
            b':' | b'(' | b')' | b'<' | b'>' | b'*' | b'&' | b'~' | b',' | b' ' | b'[' | b']'
        )
    })
}

fn longest_ident_token(needle: &[u8]) -> &[u8] {
    let mut best: &[u8] = &[];
    let mut start: Option<usize> = None;
    for (i, &b) in needle.iter().enumerate() {
        if b.is_ascii_alphanumeric() || b == b'_' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s > best.len() {
                best = &needle[s..i];
            }
        }
    }
    if let Some(s) = start {
        if needle.len() - s > best.len() {
            best = &needle[s..];
        }
    }
    if best.len() >= 3 {
        best
    } else {
        &[]
    }
}

#[inline]
fn sub_va_contains_lower(va: u64, needle_lower: &[u8]) -> bool {
    let mut buf = [0u8; 22];
    buf[..4].copy_from_slice(b"sub_");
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
        buf[4 + k] = tmp[len - 1 - k];
    }
    contains_ascii_icase(&buf[..4 + len], needle_lower)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal 64-byte ELF64 header (AArch64, DYN, no sections/segments) —
    /// just enough for `ElfBinary::parse_fast` to succeed.
    fn minimal_elf64_bytes() -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(b"\x7FELF");
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[6] = 1; // version
        b[16..18].copy_from_slice(&3u16.to_le_bytes()); // DYN
        b[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        b[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        b
    }

    #[test]
    fn functions_arc_recovers_from_poisoned_lock() {
        // A thread that panics while holding the functions
        // write lock must not make every later query panic in
        // `functions_arc()` — it recovers via `into_inner()`.
        let path = std::env::current_dir().unwrap().join(format!(
            "target/test-poison-minimal-{}.so",
            std::process::id()
        ));
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = Arc::new(AnalysisSession::open(path.to_str().unwrap()).unwrap());
        let poisoner = Arc::clone(&session);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.functions.write().unwrap();
            panic!("intentional poison for test");
        })
        .join();
        let funcs = session.functions_arc();
        assert_eq!(funcs.len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_defers_enrichment() {
        // Open() must not run full discovery, so a fresh
        // session reports not-enriched until run_enrichment() is called.
        let path = std::env::current_dir().unwrap().join(format!(
            "target/test-defer-minimal-{}.so",
            std::process::id()
        ));
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = AnalysisSession::open(path.to_str().unwrap()).unwrap();
        assert!(!session.is_enriched());
        session.run_enrichment();
        assert!(session.is_enriched());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn export_all_fd_closes_fd_on_success() {
        // `export_all_fd` takes ownership of the raw fd via
        // `File::from_raw_fd`, so the descriptor must be closed when the
        // call returns — including on the success path. A minimal-ELF
        // session has no functions, so the export itself is instant.
        let dir = std::env::current_dir()
            .unwrap()
            .join(format!("target/test-export-fd-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("minimal.so");
        std::fs::write(&path, minimal_elf64_bytes()).unwrap();
        let session = AnalysisSession::open(path.to_str().unwrap()).unwrap();
        let out_path = dir.join("out.txt");
        let file = std::fs::File::create(&out_path).unwrap();
        use std::os::unix::io::IntoRawFd;
        let fd = file.into_raw_fd();
        let rc = session.export_all_fd(fd, 0, 0, 0, 0);
        assert_eq!(rc, 0);
        // The fd must be closed (either absent, or if immediately reused by a
        // parallel test thread, no longer pointing to `out_path`).
        if let Ok(target) = std::fs::read_link(format!("/proc/self/fd/{fd}")) {
            assert_ne!(
                target, out_path,
                "export_all_fd leaked fd {fd} pointing to {target:?} on the success path"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
