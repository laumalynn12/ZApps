use super::*;

impl AnalysisSession {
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
    pub(super) fn sym_matches(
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
}
