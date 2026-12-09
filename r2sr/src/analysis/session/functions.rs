use super::*;

impl AnalysisSession {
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
    pub(super) fn func_matches(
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
}
