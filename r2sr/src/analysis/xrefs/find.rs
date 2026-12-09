use super::*;

pub fn find_xrefs_to(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
) -> (Vec<XrefRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let norm_target = if elf.arch == Arch::Arm {
        target_va & !1
    } else {
        target_va
    };

    // 1. Data relocation xrefs (.rel/.rela, Android packed.rela.dyn,.relr.dyn)
    let relocs = elf.relocs(data);
    for key in [target_va, norm_target] {
        if key == 0 {
            continue;
        }
        if !relocs.is_empty() {
            for slot_va in relocs.slots(key) {
                total += 1;
                if out.len() < MAX_XREF_HITS {
                    out.push(make_caller_record(
                        data, elf, funcs, slot_va, target_va, "RELOC", "DATA",
                    ));
                }
            }
        }
        if key == norm_target {
            break;
        }
    }

    // 1b. Raw data-table pointer fallback : when the target has
    // no relocation hits at all (e.g. RELR-style binaries where pointers
    // exist only as raw words in the file, not as relocation addends), scan
    // pointer-sized words in.data.rel.ro /.rodata /.data for the target
    // VA. In this libUE4 the relocation path already covers vtable pointers,
    // so this runs only as a fallback.
    let reloc_hits = if relocs.is_empty() {
        0
    } else {
        let mut n = relocs.slots(target_va).count();
        if norm_target != target_va {
            n += relocs.slots(norm_target).count();
        }
        n
    };
    if reloc_hits == 0 {
        let word_bytes = if elf.is_64 { 8usize } else { 4usize };
        for sec in elf.sections.iter().filter(|s| {
            (s.name == ".data.rel.ro"
                || s.name.starts_with(".data.rel.ro.")
                || s.name == ".rodata"
                || s.name.starts_with(".rodata.")
                || s.name == ".data")
                && s.sh_type == 1
                && s.size as usize >= word_bytes
        }) {
            let Some(start) = usize::try_from(sec.offset).ok() else {
                continue;
            };
            let len = usize::try_from(sec.size).unwrap_or(0);
            let end = start.saturating_add(len).min(data.len());
            if start >= end {
                continue;
            }
            let mut off = start;
            while off + word_bytes <= end {
                let val = if elf.is_64 {
                    read_u64(data, off, elf.is_le).unwrap_or(0)
                } else {
                    read_u32(data, off, elf.is_le).unwrap_or(0) as u64
                };
                if val == target_va || (elf.arch == Arch::Arm && (val & !1) == norm_target) {
                    let site_va = sec.addr.wrapping_add((off - start) as u64);
                    total += 1;
                    if out.len() < MAX_XREF_HITS {
                        out.push(make_caller_record(
                            data, elf, funcs, site_va, target_va, "TABLE", "DATA",
                        ));
                    }
                }
                off += word_bytes;
            }
        }
    }

    let Some((text_va, start_off, len)) = elf.text_range() else {
        return (out, total);
    };
    // GOT page ranges, so the A64 prefilter also decodes ADRP sequences that
    // point at `.got` / `.got.plt` (GOT-indirection).
    let got_ranges: Vec<(u64, u64)> = [".got", ".got.plt"]
        .iter()
        .filter_map(|n| elf.section_by_name(n))
        .filter(|s| s.size > 0)
        .map(|s| {
            (
                s.addr & !0xFFF,
                s.addr.saturating_add(s.size).div_ceil(0x1000) * 0x1000,
            )
        })
        .collect();
    let end_off = start_off.saturating_add(len).min(data.len());
    let target_page = target_va & !0xFFF;

    for (reg_va, s_off, e_off, is_thumb) in elf.code_regions(text_va, start_off, end_off) {
        if elf.arch == Arch::AArch64 {
            // Ultra-fast parallel A64 prefilter: 0 heap allocs across `.text` except inside active `target_page` ADRP windows.
            let reg_len = e_off.saturating_sub(s_off);
            let n_threads = if reg_len >= 512 * 1024 {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(1)
            } else {
                1
            };
            let total_words = reg_len / 4;
            if n_threads <= 1 || total_words < 1024 {
                let (mut chunk_hits, chunk_total) = scan_a64_xref_chunk(
                    data,
                    elf,
                    funcs,
                    target_va,
                    target_page,
                    &got_ranges,
                    reg_va,
                    s_off,
                    e_off,
                    s_off,
                    MAX_XREF_HITS.saturating_sub(out.len()),
                );
                total += chunk_total;
                out.append(&mut chunk_hits);
            } else {
                let words_per = total_words.div_ceil(n_threads);
                // Shared reference (Copy) so each spawned closure can use it.
                let got_ref: &[(u64, u64)] = &got_ranges;
                let chunk_results: Vec<(Vec<XrefRecord>, usize)> = std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(n_threads);
                    for tid in 0..n_threads {
                        let w_start = tid * words_per;
                        if w_start >= total_words {
                            break;
                        }
                        let w_end = ((tid + 1) * words_per).min(total_words);
                        let chunk_rec_off = s_off + w_start * 4;
                        let chunk_end_off = s_off + w_end * 4;
                        let warmup_insns = w_start.min(ADRP_WINDOW_INSNS);
                        let scan_start_off = chunk_rec_off - warmup_insns * 4;
                        let scan_reg_va = reg_va.wrapping_add((scan_start_off - s_off) as u64);
                        handles.push(scope.spawn(move || {
                            scan_a64_xref_chunk(
                                data,
                                elf,
                                funcs,
                                target_va,
                                target_page,
                                got_ref,
                                scan_reg_va,
                                scan_start_off,
                                chunk_end_off,
                                chunk_rec_off,
                                MAX_XREF_HITS,
                            )
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().unwrap_or_default())
                        .collect()
                });
                for (mut chunk_hits, chunk_total) in chunk_results {
                    total += chunk_total;
                    if out.len() < MAX_XREF_HITS {
                        let rem = MAX_XREF_HITS - out.len();
                        if chunk_hits.len() > rem {
                            chunk_hits.truncate(rem);
                        }
                        out.extend(chunk_hits);
                    }
                }
            }
            continue;
        }

        let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
        let mut arm_pic = ArmPicState::new();
        let mut insn_idx = 0usize;
        scan_instructions(
            elf.arch,
            elf.is_le,
            is_thumb,
            &data[s_off..e_off],
            reg_va,
            |dec| {
                let va = dec.va;

                if let Some(bt) = dec.branch_target {
                    let norm_bt = if elf.arch == Arch::Arm { bt & !1 } else { bt };
                    if norm_bt == norm_target {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(
                                data,
                                elf,
                                funcs,
                                va,
                                target_va,
                                if dec.is_call { "CALL" } else { "JUMP" },
                                "CODE",
                            ));
                        }
                    }
                }

                if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, insn_idx, dec) {
                    // GOT-indirection : `adrp; ldr` may resolve
                    // to a GOT slot whose relocated value is the real target.
                    if dva == target_va || got_redirect(elf, data, dva) == Some(target_va) {
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(
                                data, elf, funcs, va, target_va, tag, "DATA",
                            ));
                        }
                    }
                }

                if elf.arch == Arch::Arm {
                    for (dva, tag) in arm_pic
                        .step(data, elf, is_thumb, insn_idx, dec)
                        .into_iter()
                        .flatten()
                    {
                        let norm_dva = dva & !1;
                        if dva == target_va
                            || norm_dva == norm_target
                            || got_redirect(elf, data, dva) == Some(target_va)
                            || got_redirect(elf, data, norm_dva) == Some(norm_target)
                        {
                            total += 1;
                            if out.len() < MAX_XREF_HITS {
                                out.push(make_caller_record(
                                    data, elf, funcs, va, target_va, tag, "DATA",
                                ));
                            }
                        }
                    }
                    if let Some(lit) = dec.literal_va {
                        if lit == target_va || (lit & !1) == norm_target {
                            total += 1;
                            if out.len() < MAX_XREF_HITS {
                                out.push(make_caller_record(
                                    data, elf, funcs, va, target_va, "ADR", "DATA",
                                ));
                            }
                        }
                    }
                } else if let Some(lit) = dec.literal_va {
                    if lit == target_va {
                        let tag = if matches!(elf.arch, Arch::X86 | Arch::X86_64) {
                            "RIP-REL"
                        } else {
                            "ADR"
                        };
                        total += 1;
                        if out.len() < MAX_XREF_HITS {
                            out.push(make_caller_record(
                                data, elf, funcs, va, target_va, tag, "DATA",
                            ));
                        }
                    }
                }

                insn_idx += 1;
                true
            },
        );
    }

    (out, total)
}

pub fn inspect_function_flow(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    strings_by_va: &HashMap<u64, &StringEntry>,
    syms_by_va: &HashMap<u64, &str>,
    target_va: u64,
) -> FunctionFlow {
    inspect_function_flow_with(
        data,
        elf,
        funcs,
        |va| strings_by_va.get(&va).copied(),
        |va| syms_by_va.get(&va).map(|&s| Cow::Borrowed(s)),
        target_va,
    )
}

pub fn inspect_function_flow_with<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: FStr,
    get_sym: FSym,
    target_va: u64,
) -> FunctionFlow
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let mut scratch = DemangleScratch::default();
    let active = find_containing_function(funcs, target_va);
    let (func_name, start_va, size) = match active {
        Some(f) => (
            f.display_name(data, elf, &mut scratch),
            f.va,
            f.size.clamp(4, 0x4000),
        ),
        None => (format!("loc_{target_va:X}"), target_va, 0x200),
    };
    let end_va = start_va.saturating_add(size);

    let mut callees = Vec::new();
    let mut data_refs = Vec::new();
    let mut seen_callees: HashSet<u64> = HashSet::new();
    let mut seen_data: HashSet<u64> = HashSet::new();

    let Some(start_off) = elf.va_to_offset(start_va) else {
        return FunctionFlow {
            func_name,
            start_va,
            end_va,
            callees,
            data_refs,
        };
    };

    let max_bytes = usize::try_from(size)
        .unwrap_or(16 * 1024)
        .min(data.len().saturating_sub(start_off))
        .min(16 * 1024);
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut arm_pic = ArmPicState::new();
    let mut pos = 0usize;
    let mut idx = 0usize;

    while pos < max_bytes {
        let va = start_va.wrapping_add(pos as u64);
        let arm_mode = elf.arm_mode_at(va);
        if arm_mode == ArmMode::Data {
            let next_map = elf.next_arm_map_va(va).unwrap_or(end_va);
            let skip = next_map
                .saturating_sub(va)
                .min((max_bytes - pos) as u64)
                .max(1) as usize;
            pos += skip;
            continue;
        }
        let is_thumb = arm_mode == ArmMode::Thumb;
        let dec =
            decode_instruction_ex(elf.arch, va, &data[start_off + pos..], elf.is_le, is_thumb);

        if let Some(bt) = dec
            .branch_target
            .filter(|&bt| dec.is_call || bt < start_va || bt >= end_va)
        {
            if seen_callees.insert(bt) {
                let callee_name = get_sym(bt)
                    .map(|s| s.into_owned())
                    .or_else(|| elf.plt_by_va.get(&bt).cloned())
                    .or_else(|| {
                        find_containing_function(funcs, bt)
                            .map(|f| f.display_name(data, elf, &mut scratch))
                    })
                    .unwrap_or_else(|| format!("sub_{bt:X}"));
                callees.push(XrefRecord {
                    site_va: va,
                    target_va: bt,
                    label: callee_name,
                    op: dec.mnemonic.clone(),
                    kind: "CALL",
                });
            }
        } else if dec.is_call {
            if let Some(lit) = dec.literal_va {
                if let Some(imp) = elf.lookup_got_import(data, lit) {
                    if seen_callees.insert(lit) {
                        let dem = demangle_raw_with_scratch(&imp, &mut scratch);
                        callees.push(XrefRecord {
                            site_va: va,
                            target_va: lit,
                            label: format!("{dem}@got"),
                            op: dec.mnemonic.clone(),
                            kind: "CALL",
                        });
                    }
                }
            }
        }

        let mut candidate_data: Vec<(u64, &'static str)> = Vec::new();
        if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, idx, &dec) {
            candidate_data.push((dva, tag));
        } else if let Some(lit) = dec.literal_va {
            candidate_data.push((lit, "LIT"));
        }
        if elf.arch == Arch::Arm {
            for hit in arm_pic
                .step(data, elf, is_thumb, idx, &dec)
                .into_iter()
                .flatten()
            {
                candidate_data.push(hit);
            }
        }

        for (dva, op_tag) in candidate_data {
            if let Some(label) = describe_data_target_with(data, elf, &get_str, &get_sym, dva) {
                if seen_data.insert(dva) {
                    data_refs.push(XrefRecord {
                        site_va: va,
                        target_va: dva,
                        label,
                        op: op_tag.to_string(),
                        kind: "DATA",
                    });
                }
            }
        }

        pos += dec.len.max(1) as usize;
        idx += 1;
    }

    FunctionFlow {
        func_name,
        start_va,
        end_va,
        callees,
        data_refs,
    }
}

pub fn describe_data_target(
    data: &[u8],
    elf: &ElfBinary,
    strings_by_va: &HashMap<u64, &StringEntry>,
    syms_by_va: &HashMap<u64, &str>,
    va: u64,
) -> Option<String> {
    describe_data_target_with(
        data,
        elf,
        |v| strings_by_va.get(&v).copied(),
        |v| syms_by_va.get(&v).map(|&s| Cow::Borrowed(s)),
        va,
    )
}

pub fn describe_data_target_with<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    get_str: FStr,
    get_sym: FSym,
    va: u64,
) -> Option<String>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    if let Some(se) = get_str(va) {
        return Some(format!("\"{}\"", se.read_preview(data, 48)));
    }
    if let Some(sym) = get_sym(va) {
        return Some(sym.into_owned());
    }
    if let Some(plt) = elf.plt_by_va.get(&va) {
        return Some(plt.clone());
    }
    if let Some(got) = elf.lookup_got_import(data, va) {
        let mut scratch = DemangleScratch::default();
        let dem = demangle_raw_with_scratch(&got, &mut scratch);
        return Some(format!("{dem}@got"));
    }
    None
}
