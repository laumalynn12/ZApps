use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_a64_xref_chunk(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    target_va: u64,
    target_page: u64,
    got_ranges: &[(u64, u64)],
    scan_reg_va: u64,
    scan_start_off: usize,
    e_off: usize,
    record_from_off: usize,
    max_hits: usize,
) -> (Vec<XrefRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut adrp_pages: [Option<(u64, usize)>; 32] = [None; 32];
    let mut active_mask: u32 = 0;
    let mut off = scan_start_off;
    let mut idx = 0usize;
    let is_le = elf.is_le;

    while off + 4 <= e_off {
        let va = scan_reg_va.wrapping_add((off - scan_start_off) as u64);
        let b = &data[off..off + 4];
        let w = if is_le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };

        if active_mask != 0 {
            let mut m = active_mask;
            while m != 0 {
                let r = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some((_, aidx)) = adrp_pages[r] {
                    if idx.saturating_sub(aidx) > ADRP_WINDOW_INSNS {
                        adrp_pages[r] = None;
                        active_mask &= !(1u32 << r);
                    }
                }
            }
        }

        let need_full = active_mask != 0
            || ((w & 0x9F00_0000) == 0x9000_0000
                && fast_a64_adrp(va, w)
                    .map(|(_, p)| p == target_page || page_in_ranges(got_ranges, p))
                    .unwrap_or(false))
            || (off >= record_from_off
                && (fast_a64_branch_target(va, w)
                    .map(|(bt, _)| bt == target_va)
                    .unwrap_or(false)
                    || ((w & 0x9F00_0000) == 0x1000_0000
                        && fast_a64_adr(va, w) == Some(target_va))));

        if need_full {
            let dec = decode_instruction_ex(Arch::AArch64, va, &data[off..e_off], is_le, false);
            let record = off >= record_from_off;
            if record {
                if let Some(bt) = dec.branch_target {
                    if bt == target_va {
                        total += 1;
                        if out.len() < max_hits {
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
                if dec.literal_va == Some(target_va) {
                    total += 1;
                    if out.len() < max_hits {
                        out.push(make_caller_record(
                            data, elf, funcs, va, target_va, "ADR", "DATA",
                        ));
                    }
                }
            }
            if let Some((dva, tag)) = step_adrp_state(&mut adrp_pages, idx, &dec) {
                // GOT-indirection : the ADRP+LDR may resolve to
                // a GOT slot whose relocated value is the real target.
                if record && (dva == target_va || got_redirect(elf, data, dva) == Some(target_va)) {
                    total += 1;
                    if out.len() < max_hits {
                        out.push(make_caller_record(
                            data, elf, funcs, va, target_va, tag, "DATA",
                        ));
                    }
                }
            }
            active_mask = 0;
            for (r, slot) in adrp_pages.iter_mut().enumerate() {
                if let Some((p, _)) = *slot {
                    if p == target_page || page_in_ranges(got_ranges, p) {
                        active_mask |= 1u32 << r;
                    } else {
                        *slot = None;
                    }
                }
            }
        }

        off += 4;
        idx += 1;
    }

    (out, total)
}

pub(super) fn make_caller_record(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    site_va: u64,
    target_va: u64,
    op: &str,
    kind: &'static str,
) -> XrefRecord {
    let mut scratch = DemangleScratch::default();
    let label = match find_containing_function(funcs, site_va) {
        Some(f) => {
            let name = f.display_name(data, elf, &mut scratch);
            let delta = site_va.saturating_sub(f.va);
            if delta == 0 {
                name
            } else {
                format!("{name}+0x{delta:X}")
            }
        }
        None => format!("loc_{site_va:X}"),
    };
    XrefRecord {
        site_va,
        target_va,
        label,
        op: op.to_string(),
        kind,
    }
}
