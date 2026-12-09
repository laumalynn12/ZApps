use super::*;

impl ElfBinary {
    pub(super) fn collect_unwind_tables(&self, data: &[u8]) -> Vec<UnwindFunc> {
        let mut out = Vec::new();
        let text_end = self.text_end_va();
        if let Some(exidx) = self.section_by_name(".ARM.exidx") {
            if let Some(bytes) = slice_range(data, exidx.offset, exidx.size) {
                let mut items: Vec<u64> = exidx_entry_vas(bytes, exidx.addr, self.is_le)
                    .into_iter()
                    .map(|va| va & !1)
                    .collect();
                items.sort_unstable();
                items.dedup();
                for i in 0..items.len() {
                    let start = items[i];
                    let size = items
                        .get(i + 1)
                        .map(|next| next.saturating_sub(start))
                        .unwrap_or_else(|| {
                            text_end.map(|end| end.saturating_sub(start)).unwrap_or(0)
                        });
                    out.push(UnwindFunc { va: start, size });
                }
            }
        }

        if let Some(eh) = self.section_by_name(".eh_frame") {
            if let Some(bytes) = slice_range(data, eh.offset, eh.size) {
                self.parse_eh_frame(data, eh.addr, bytes, &mut out);
            }
        }
        // `.eh_frame_hdr` complements the main parse, not just a fallback
        // for a totally empty result: FDEs the main parse skipped (a
        // corrupt/truncated record aborts `parse_eh_frame` mid-section)
        // are filled in from the header table. Entries already present
        // keep the main parse's exact FDE size.
        let mut hdr_only = Vec::new();
        self.collect_eh_frame_hdr(data, &mut hdr_only);
        if !hdr_only.is_empty() {
            let known: HashSet<u64> = out.iter().map(|f| f.va).collect();
            out.extend(hdr_only.into_iter().filter(|f| !known.contains(&f.va)));
        }
        out
    }

    pub(super) fn collect_eh_frame_hdr(&self, data: &[u8], out: &mut Vec<UnwindFunc>) {
        let (hdr_va, hdr_bytes) =
            if let Some(seg) = self.segments.iter().find(|s| s.p_type == PT_GNU_EH_FRAME) {
                let off = self
                    .va_to_offset(seg.vaddr)
                    .or_else(|| usize::try_from(seg.offset).ok());
                let Some(off) = off else {
                    return;
                };
                let len = usize::try_from(seg.filesz.max(seg.memsz))
                    .unwrap_or(0)
                    .min(data.len().saturating_sub(off));
                if len < 8 {
                    return;
                }
                (seg.vaddr, &data[off..off + len])
            } else if let Some(sec) = self.section_by_name(".eh_frame_hdr") {
                let Some(bytes) = slice_range(data, sec.offset, sec.size) else {
                    return;
                };
                (sec.addr, bytes)
            } else {
                return;
            };

        if hdr_bytes.len() < 4 || hdr_bytes[0] != 1 {
            return;
        }
        let eh_ptr_enc = hdr_bytes[1];
        let fde_cnt_enc = hdr_bytes[2];
        let table_enc = hdr_bytes[3];
        if fde_cnt_enc == 0xFF || table_enc == 0xFF {
            return;
        }
        let mut pos = 4usize;
        if eh_ptr_enc != 0xFF {
            let Some((_, adv)) =
                read_eh_raw_enc(hdr_bytes, pos, eh_ptr_enc, self.is_64, self.is_le)
            else {
                return;
            };
            pos += adv;
        }
        let Some((fde_count_raw, adv)) =
            read_eh_raw_enc(hdr_bytes, pos, fde_cnt_enc, self.is_64, self.is_le)
        else {
            return;
        };
        pos += adv;
        if fde_count_raw <= 0 {
            return;
        }

        let elem_sz = eh_enc_size(table_enc, self.is_64);
        let is_leb_table = matches!(table_enc & 0x0F, 0x01 | 0x09);
        if elem_sz == 0 && !is_leb_table {
            return;
        }
        let text_base = self.eh_text_base(hdr_va);
        let deref = |va: u64| self.read_ptr_at_va(data, va);
        // Cap the pair count by what the remaining bytes can hold.
        let count = if is_leb_table {
            usize::try_from(fde_count_raw)
                .unwrap_or(usize::MAX)
                .min(hdr_bytes.len().saturating_sub(pos))
        } else {
            let pair_sz = elem_sz * 2;
            let max_pairs = hdr_bytes.len().saturating_sub(pos) / pair_sz;
            usize::try_from(fde_count_raw)
                .unwrap_or(max_pairs)
                .min(max_pairs)
        };
        let mut vas = Vec::with_capacity(count);
        if is_leb_table {
            // Variable-length table: walk it sequentially instead of by a
            // fixed stride. Only the first value of each pair (the FDE's
            // initial location) is kept; the second (the FDE pointer) is
            // decoded just to advance past it.
            let mut p = pos;
            for _ in 0..count {
                let Some((va, adv)) =
                    read_eh_raw_enc(hdr_bytes, p, table_enc, self.is_64, self.is_le)
                        .and_then(|(raw, adv)| {
                            apply_eh_application(
                                raw,
                                hdr_va + p as u64,
                                hdr_va,
                                text_base,
                                0,
                                table_enc,
                            )
                            .map(|v| (v, adv))
                        })
                        .and_then(|(mut v, adv)| {
                            if table_enc & 0x80 != 0 {
                                v = deref(v)?;
                            }
                            Some((v, adv))
                        })
                else {
                    break;
                };
                if va > 0 {
                    vas.push(if self.arch == Arch::Arm { va & !1 } else { va });
                }
                p += adv;
                let Some((_, adv2)) =
                    read_eh_raw_enc(hdr_bytes, p, table_enc, self.is_64, self.is_le)
                else {
                    break;
                };
                p += adv2;
                if p > hdr_bytes.len() {
                    break;
                }
            }
        } else {
            let pair_sz = elem_sz * 2;
            for i in 0..count {
                let eoff = pos + i * pair_sz;
                if let Some(va) = decode_eh_hdr_val(
                    hdr_bytes, eoff, hdr_va, table_enc, self.is_64, self.is_le, text_base, &deref,
                ) {
                    if va > 0 {
                        vas.push(if self.arch == Arch::Arm { va & !1 } else { va });
                    }
                }
            }
        }
        vas.sort_unstable();
        vas.dedup();
        let text_end = self.text_end_va();
        for i in 0..vas.len() {
            let start = vas[i];
            // No 64 KiB cap: real functions exceed it (max FDE range in
            // libUE4.so is 0x166c4). The last entry runs to the end of
            // .text instead of getting size 0.
            let size = vas
                .get(i + 1)
                .map(|n| n.saturating_sub(start))
                .unwrap_or_else(|| text_end.map(|end| end.saturating_sub(start)).unwrap_or(0));
            out.push(UnwindFunc { va: start, size });
        }
    }

    pub(super) fn parse_eh_frame(&self, data: &[u8], sec_va: u64, bytes: &[u8], out: &mut Vec<UnwindFunc>) {
        let mut cie_ptr_encs: HashMap<usize, u8> = HashMap::new();
        let text_base = self.eh_text_base(sec_va);
        let deref = |va: u64| self.read_ptr_at_va(data, va);
        let mut pos = 0usize;
        while pos + 4 <= bytes.len() {
            let len32 = read_u32(bytes, pos, self.is_le).unwrap_or(0);
            if len32 == 0 {
                break;
            }
            let (rec_len, hdr_len) = if len32 == 0xFFFF_FFFF {
                if pos + 12 > bytes.len() {
                    break;
                }
                (
                    read_u64(bytes, pos + 4, self.is_le).unwrap_or(0) as usize,
                    12usize,
                )
            } else {
                (len32 as usize, 4usize)
            };
            let body_start = pos + hdr_len;
            let rec_end = match body_start.checked_add(rec_len) {
                Some(e) if e <= bytes.len() && rec_len >= 4 => e,
                _ => break,
            };

            let cie_id = read_u32(bytes, body_start, self.is_le).unwrap_or(0);
            if cie_id == 0 {
                // CIE record: extract augmentation string and 'R' pointer encoding.
                let enc = parse_cie_fde_encoding(bytes, body_start + 4, rec_end).unwrap_or(0x00);
                cie_ptr_encs.insert(pos, enc);
            } else {
                // FDE record: cie_id is backward offset from body_start.
                let cie_pos = body_start.saturating_sub(cie_id as usize);
                let ptr_enc = cie_ptr_encs.get(&cie_pos).copied().unwrap_or(0x1B);
                let field_off = body_start + 4;
                if let Some((start_va, fde_size)) = decode_eh_ptr_pair(
                    bytes, field_off, sec_va, ptr_enc, self.is_64, self.is_le, text_base, 0, &deref,
                ) {
                    if start_va > 0 {
                        out.push(UnwindFunc {
                            va: start_va,
                            size: fde_size,
                        });
                    }
                }
            }
            pos = rec_end;
        }
    }
}
}
