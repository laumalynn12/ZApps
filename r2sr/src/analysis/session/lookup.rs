use super::*;

impl AnalysisSession {
    #[inline]
    pub(super) fn lookup_string(&self, va: u64) -> Option<&StringEntry> {
        let idx = self.strings.binary_search_by_key(&va, |s| s.va).ok()?;
        self.strings.get(idx)
    }

    /// Symbol VA index, built lazily on first use.
    pub(super) fn symbol_va_index(&self) -> &[(u64, u32)] {
        self.symbol_va_index
            .get_or_init(|| build_symbol_va_index(&self.elf.symbols))
    }

    #[inline]
    pub(super) fn lookup_symbol_raw(&self, va: u64) -> Option<Cow<'_, str>> {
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
    pub(super) fn lookup_symbol_with_scratch<'a>(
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
    pub(super) fn lookup_symbol_cow(&self, va: u64) -> Option<Cow<'_, str>> {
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
