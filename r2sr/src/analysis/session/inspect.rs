use super::*;

impl AnalysisSession {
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
                sanitize(&dec.display_mnemonic()),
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

    /// One pointer-sized word at a VA with its relocated value applied
    /// (the value the loader would write there, e.g. a RELATIVE reloc
    /// addend for a `.data.rel.ro` slot), plus a string/symbol
    /// annotation for the target when known.
    pub fn read_relocated_text(&self, va: u64) -> String {
        let Some(raw) = self.elf.read_ptr_at_va(&self.mmap, va) else {
            return format!("No word at {va:#x}: address is not mapped in any segment\n");
        };
        let relocated = self.elf.relocs(&self.mmap).relocated_value(va);
        let value = relocated.unwrap_or(raw);
        let mut out = format!(
            "{va:#x}: raw={raw:#x}{}",
            match relocated {
                Some(v) => format!(" relocated={v:#x}"),
                None => String::new(),
            }
        );
        if let Some(se) = self.lookup_string(value) {
            let preview = se.read_preview(&self.mmap, 96).replace('\n', " ");
            out.push_str(&format!(" \"{preview}\""));
        } else if let Some(sym) = self.lookup_symbol_cow(value) {
            out.push_str(&format!(" {sym}"));
        }
        out.push('\n');
        out
    }

    /// Raw bytes at a VA as a hex dump (16 bytes/line with ASCII side
    /// column). Length is clamped to 1..=4096 and to the mapped range.
    pub fn read_bytes_text(&self, va: u64, len: usize) -> String {
        let len = len.clamp(1, 4096);
        let Some(off) = self.elf.va_to_offset(va) else {
            return format!("No bytes at {va:#x}: address is not mapped in any segment\n");
        };
        let end = off.saturating_add(len).min(self.mmap.len());
        if end <= off {
            return format!("No bytes at {va:#x}: outside the mapped file range\n");
        }
        let bytes = &self.mmap[off..end];
        let mut out = String::new();
        for (i, chunk) in bytes.chunks(16).enumerate() {
            let addr = va.wrapping_add((i * 16) as u64);
            out.push_str(&format!("{addr:#010x}  "));
            for b in chunk {
                out.push_str(&format!("{b:02x} "));
            }
            for _ in chunk.len()..16 {
                out.push_str("   ");
            }
            out.push_str(" |");
            for &b in chunk {
                out.push(if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                });
            }
            out.push_str("|\n");
        }
        out
    }
}
