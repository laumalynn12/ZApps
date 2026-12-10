use super::*;

impl AnalysisSession {
    pub fn open(path: &str) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("Failed to open library: {e}"))?;
        let mut session = Self::open_file_range(file, 0, None)?;
        session.source_path = Some(path.to_string());
        Ok(session)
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

    pub(super) fn open_file_range(file: File, offset: u64, map_len: Option<u64>) -> Result<Self, String> {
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
            source_path: None,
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
            let mut info = DwarfInfo::parse_sections(&secs, self.elf.is_le);
            self.merge_split_dwarf(&mut info);
            info
        })
    }

    /// Load external split-DWARF `.dwo` siblings when the skeleton
    /// CUs name them (or the conventional sibling names exist).
    /// `.dwp` package files are not read. Any failure is silent:
    /// skeleton-only info remains.
    fn merge_split_dwarf(&self, info: &mut DwarfInfo) {
        let Some(src) = &self.source_path else {
            return;
        };
        let srcp = std::path::Path::new(src);
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        let mut push_unique = |p: std::path::PathBuf| {
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        };
        for cu in &info.cus {
            if cu.dwo_name.is_empty() {
                continue;
            }
            let p = std::path::Path::new(&cu.dwo_name);
            if p.is_absolute() {
                push_unique(p.to_path_buf());
            } else {
                if let Some(dir) = srcp.parent() {
                    push_unique(dir.join(p));
                }
                if !cu.comp_dir.is_empty() {
                    push_unique(std::path::Path::new(&cu.comp_dir).join(p));
                }
            }
        }
        push_unique(srcp.with_extension("dwo"));
        push_unique(std::path::PathBuf::from(format!("{src}.dwo")));
        for cand in candidates {
            if cand == srcp {
                continue;
            }
            let Ok(bytes) = std::fs::read(&cand) else {
                continue;
            };
            let Ok(dwo_elf) = ElfBinary::parse(&bytes) else {
                continue;
            };
            let dwo_info = DwarfInfo::parse(&bytes, &dwo_elf);
            if dwo_info.functions.is_empty() && dwo_info.line_row_count() == 0 {
                continue;
            }
            info.merge_split(dwo_info);
        }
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

}
