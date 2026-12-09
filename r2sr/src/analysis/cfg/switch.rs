use super::*;

/// Tries one AArch64 jump-table candidate: reads `count` entries of
/// `elem_width` bytes at `table_va` for each base in `bases` (first match
/// wins) and validates every target (inside the function, 4-aligned).
/// 8-byte entries are absolute addresses; 4-byte entries are signed
/// offsets from the base, scaled by each shift in `shifts`; 1/2-byte
/// entries are offsets scaled by 4.
pub(super) fn try_a64_table(
    data: &[u8],
    elf: &ElfBinary,
    bases: &[u64],
    shifts: &[u32],
    elem_width: u8,
    count: usize,
    func_range: std::ops::Range<u64>,
) -> Option<Vec<u64>> {
    let (func_start, func_end) = (func_range.start, func_range.end);
    for &table_va in bases {
        let Some(toff) = elf.va_to_offset(table_va) else {
            continue;
        };
        match elem_width {
            8 => {
                let need = count.checked_mul(8)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
                let mut out = Vec::with_capacity(count);
                let mut ok = true;
                for i in 0..count {
                    let tgt = read_u64(slice, i * 8, elf.is_le).unwrap_or(0);
                    if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                        ok = false;
                        break;
                    }
                    out.push(tgt);
                }
                if ok {
                    return Some(out);
                }
            }
            4 => {
                let need = count.checked_mul(4)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
                for &shift in shifts {
                    let mut out = Vec::with_capacity(count);
                    let mut ok = true;
                    for i in 0..count {
                        let v = read_u32(slice, i * 4, elf.is_le).unwrap_or(0) as i32 as i64;
                        let tgt = (table_va as i64).wrapping_add(v.wrapping_shl(shift)) as u64;
                        if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                            ok = false;
                            break;
                        }
                        out.push(tgt);
                    }
                    if ok {
                        return Some(out);
                    }
                }
            }
            1 | 2 => {
                let stride = elem_width as usize;
                let need = count.checked_mul(stride)?;
                let slice = data.get(toff..toff.checked_add(need)?)?;
                let mut out = Vec::with_capacity(count);
                let mut ok = true;
                for i in 0..count {
                    let v = if stride == 2 {
                        read_u16(slice, i * 2, elf.is_le).unwrap_or(0) as i64
                    } else {
                        slice[i] as i64
                    };
                    let tgt = table_va.wrapping_add((v * 4) as u64);
                    if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                        ok = false;
                        break;
                    }
                    out.push(tgt);
                }
                if ok {
                    return Some(out);
                }
            }
            _ => {}
        }
    }
    None
}

/// Resolves a constant `br xN` target by simulating the straight-line run
/// of instructions ending at the `br` (never crossing a block start, so
/// only values set on this path are visible). Returns the tail kind, the
/// target VA, and the edge kind: an in-function target is an unconditional
/// jump, an out-of-function target is a tail call.
pub(super) fn resolve_br_tail_call(
    elf: &ElfBinary,
    insns_by_va: &BTreeMap<u64, DecodedInsn>,
    block_starts: &BTreeSet<u64>,
    br_va: u64,
    func_start: u64,
    func_end: u64,
) -> Option<(BlockTailKind, u64, CfgEdgeKind)> {
    let br = insns_by_va.get(&br_va)?;
    let target_reg = br.indirect_reg?;
    let mut run: Vec<DecodedInsn> = Vec::new();
    let mut cur_va = br_va;
    for _ in 0..64 {
        if block_starts.contains(&cur_va) {
            break;
        }
        let Some((&prev_va, prev)) = insns_by_va.range(..cur_va).next_back() else {
            break;
        };
        if prev_va.wrapping_add(prev.len.max(1) as u64) != cur_va {
            break;
        }
        if prev.is_call || prev.is_jump || prev.is_cond_branch || prev.is_ret {
            break;
        }
        run.push(prev.clone());
        cur_va = prev_va;
    }
    run.reverse();
    let mut addr: [Option<u64>; 32] = [None; 32];
    let mut konst: [Option<u64>; 32] = [None; 32];
    for insn in &run {
        track_a64_reg(&mut addr, &mut konst, insn, elf);
    }
    let target = addr[(target_reg & 31) as usize].or(konst[(target_reg & 31) as usize])?;
    if target >= func_start && target < func_end {
        Some((
            BlockTailKind::UncondJump,
            norm_target(elf, target),
            CfgEdgeKind::UncondJump,
        ))
    } else {
        Some((BlockTailKind::TailCall, target, CfgEdgeKind::TailCall))
    }
}

/// Resolves intra-function jump/switch tables (`AArch64`, `Thumb TBB/TBH`, `x86_64`).
/// Requires an explicit bounds check (`cmp reg, #N`, `cmp` reg-reg with a
/// known constant, or `subs`) AND every entry inside `[func_start, func_end)`.
/// The AArch64 scan covers the whole function prefix (no instruction-window
/// cap): table bases hoisted far above the `br` resolve, and the bound and
/// the table load are tied to the SAME index register (following `mov` /
/// `and`-mask copies), so an unrelated indexed load or `cmp` cannot hijack
/// either one. The resolver is run once when the `br` decodes and again as
/// a second pass after all blocks are decoded,
/// because a `cmp` in a predecessor block may decode after the `br`.
/// Immediate of `add rd, pc, #imm` (ARM mode), if `insn` has that shape.
pub(super) fn arm_add_pc_imm_value(insn: &DecodedInsn, rd: u8) -> Option<u64> {
    if insn.len != 4 {
        return None;
    }
    let w = u32::from_le_bytes(insn.raw[..4].try_into().ok()?);
    if (w >> 21) & 0x7F != 0b001_0100 || (w >> 16) & 0xF != 15 || (w >> 12) & 0xF != rd as u32 {
        return None;
    }
    let imm8 = (w & 0xFF) as u32;
    let rot = ((w >> 8) & 0xF) * 2;
    Some(imm8.rotate_right(rot) as u64)
}

pub(super) fn try_resolve_switch_table(
    data: &[u8],
    elf: &ElfBinary,
    insns_by_va: &BTreeMap<u64, DecodedInsn>,
    tail_va: u64,
    func_start: u64,
    func_end: u64,
) -> Option<Vec<u64>> {
    // The whole function prefix up to the `br` — no instruction-window cap,
    // so table bases hoisted far above the `br` (30 insns in Tick) are seen.
    let window: Vec<DecodedInsn> = insns_by_va
        .range(func_start..=tail_va)
        .map(|(_, d)| d.clone())
        .collect();
    let tail = window.last()?;

    match elf.arch {
        Arch::Arm if tail.is_table_branch => {
            let max_idx = window
                .iter()
                .rev()
                .find_map(|d| d.cmp_imm.map(|(_, v)| v))?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
            let is_half = tail.mnemonic == "tbh";
            let table_va = tail.va.wrapping_add(4);
            let table_off = elf.va_to_offset(table_va)?;
            let stride = if is_half { 2 } else { 1 };
            let need = count.checked_mul(stride)?;
            let slice = data.get(table_off..table_off.checked_add(need)?)?;
            let mut targets = Vec::with_capacity(count);
            for i in 0..count {
                let raw_off = if is_half {
                    read_u16(slice, i * 2, elf.is_le).ok()? as u64
                } else {
                    slice[i] as u64
                };
                let target = table_va.wrapping_add(raw_off * 2);
                if target < func_start || target >= func_end {
                    return None;
                }
                targets.push(target);
            }
            Some(targets)
        }
        Arch::Arm => {
            // `add rn, pc, #imm; ldr rt, [rn, ri, lsl #2]; add pc, rn, rt`:
            // table entries are signed byte offsets from the table base.
            // ponytail: ARM-mode encoding only; Thumb `add pc` tables use
            // `tbb` or a literal load, already handled above / via ldr pc.
            if elf.arm_mode_at(tail.va) != ArmMode::Arm {
                return None;
            }
            let tail_off = elf.va_to_offset(tail.va)?;
            let w = read_u32(data, tail_off, elf.is_le).ok()?;
            if (w >> 21) & 0x7F != 0b000_0100 || (w >> 12) & 0xF != 15 {
                return None;
            }
            let rn = ((w >> 16) & 0xF) as u8;
            let rm = (w & 0xF) as u8;
            let load = window.iter().rev().find(|d| {
                d.mem_op.is_some_and(|m| {
                    !m.is_write
                        && m.base == rn
                        && m.index.is_some()
                        && m.reg == rm
                        && m.width_bytes == 4
                })
            })?;
            // Register-offset load scaled by 4 (`lsl #2`); mem_op.shift is
            // unset for ARM, so read the scale from the raw encoding.
            let lw = u32::from_le_bytes(load.raw[..4].try_into().ok()?);
            if (lw >> 25) & 1 != 1 || (lw >> 7) & 0x1F != 2 || (lw >> 5) & 0b11 != 0 {
                return None;
            }
            let load_idx = load.mem_op?.index?;
            let max_idx = window.iter().rev().find_map(|d| match d.cmp_imm {
                Some((r, v)) if r == load_idx => Some(v),
                _ => None,
            })?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
            let base_insn = window
                .iter()
                .rev()
                .find(|d| d.va < load.va && arm_add_pc_imm_value(d, rn).is_some())?;
            let table_va = base_insn
                .va
                .wrapping_add(8)
                .wrapping_add(arm_add_pc_imm_value(base_insn, rn)?);
            let table_off = elf.va_to_offset(table_va)?;
            let mut targets = Vec::with_capacity(count);
            for i in 0..count {
                let entry = read_u32(data, table_off + i * 4, elf.is_le).ok()?
                    as i32 as i64;
                let target = (table_va as i64).wrapping_add(entry) as u64;
                if target < func_start || target >= func_end {
                    return None;
                }
                targets.push(target);
            }
            Some(targets)
        }
        Arch::AArch64 => {
            // Forward pass over the whole function prefix: per-register
            // resolved addresses/constants, reg-copy aliases, indexed
            // loads (with the table base live at the load), comparison
            // bounds, `adr` anchors, and register-offset `add`s.
            let mut addr: [Option<u64>; 32] = [None; 32];
            let mut konst: [Option<u64>; 32] = [None; 32];
            let mut copy_src: [Option<u8>; 32] = [None; 32];
            let mut loads: Vec<IndexedLoad> = Vec::new();
            let mut bounds: Vec<(u8, u64)> = Vec::new();
            let mut anchors: Vec<u64> = Vec::new();
            let mut add_exts: Vec<RegAdd> = Vec::new();
            for insn in &window {
                if let Some((r, v)) = insn.cmp_imm {
                    bounds.push((r, v));
                }
                if let Some((rn, rm)) = insn.cmp_reg {
                    if let Some(c) = konst[(rm & 31) as usize] {
                        bounds.push((rn, c));
                    }
                }
                if insn.mnemonic == "subs" {
                    if let Some((_rd, rn, imm)) = insn.sub_imm_pair {
                        bounds.push((rn, imm as u64));
                    }
                }
                if insn.mnemonic == "adds" {
                    // `adds xzr, rn, #imm` is the `cmn rn, #imm` alias: it
                    // compares rn against -imm.
                    if let Some((rd, rn, imm)) = insn.add_imm_pair {
                        if rd == 31 {
                            bounds.push((rn, (imm as u64).wrapping_neg()));
                        }
                    }
                }
                if insn.mnemonic == "adr" {
                    if let Some(lit) = insn.literal_va {
                        anchors.push(lit);
                    }
                }
                if let Some((rd, rn, rm, _ext, shift)) = insn.add_reg_extend {
                    add_exts.push(RegAdd {
                        rd,
                        base_addr: addr[(rn & 31) as usize],
                        chain: alias_chain(&copy_src, rm),
                        shift,
                    });
                }
                if let Some(m) = insn.mem_op {
                    if !m.is_write {
                        if let Some(idx) = m.index {
                            loads.push(IndexedLoad {
                                base: m.base,
                                base_addr: addr[(m.base & 31) as usize],
                                chain: alias_chain(&copy_src, idx),
                                width: m.width_bytes,
                            });
                        }
                    }
                }
                let copy_dst = insn
                    .mov_pair
                    .map(|(rd, _)| rd)
                    .or_else(|| and_copy_pair(insn).map(|(rd, _)| rd));
                if let Some((rd, rn)) = insn.mov_pair {
                    copy_src[(rd & 31) as usize] = Some(rn & 31);
                } else if let Some((rd, rn)) = and_copy_pair(insn) {
                    copy_src[(rd & 31) as usize] = Some(rn);
                }
                track_a64_reg(&mut addr, &mut konst, insn, elf);
                // A copy alias dies when its destination is rewritten by
                // anything other than the copy itself.
                let mut w = insn.a64_regs_written;
                while w != 0 {
                    let b = w.trailing_zeros() as usize;
                    if b < 32 && Some(b as u8) != copy_dst.map(|r| r & 31) {
                        copy_src[b] = None;
                    }
                    w &= w - 1;
                }
            }

            // The `br` target register: the table load's destination (after
            // the `add base` step) or the no-load `add` destination.
            let br_reg = tail.indirect_reg;
            // Shifts: a no-load `add` pins its own shift; otherwise both
            // i32-offset conventions (raw and word-scaled) are tried.
            let mut shifts: Vec<u32> = Vec::new();
            if let Some(add) = add_exts.iter().rev().find(|a| Some(a.rd) == br_reg) {
                shifts.push(add.shift);
            }
            for s in [0u32, 2] {
                if !shifts.contains(&s) {
                    shifts.push(s);
                }
            }
            anchors.push(tail.va);

            // Bound lookup: the nearest comparison (in VA order) on the
            // load's own index register or one of its copies.
            let bound_for = |chain: &[u8]| -> Option<u64> {
                bounds
                    .iter()
                    .rev()
                    .find(|(r, _)| chain.contains(r))
                    .map(|(_, v)| *v)
            };

            // 1. Indexed-load tables (nearest the `br` first).
            for load in loads.iter().rev() {
                let Some(max_idx) = bound_for(&load.chain) else {
                    continue;
                };
                if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                    continue;
                }
                let count = (max_idx as usize) + 1;
                // The base live at the load first, then the base live at
                // the `br` (same register, set in a block that decodes
                // later in VA order), then `adr` anchors and the `br` VA.
                let mut bases: Vec<u64> = Vec::new();
                if let Some(b) = load.base_addr {
                    bases.push(b);
                }
                if let Some(b) = addr[(load.base & 31) as usize] {
                    if !bases.contains(&b) {
                        bases.push(b);
                    }
                }
                for a in &anchors {
                    if !bases.contains(a) {
                        bases.push(*a);
                    }
                }
                if let Some(targets) = try_a64_table(
                    data,
                    elf,
                    &bases,
                    &shifts,
                    load.width,
                    count,
                    func_start..func_end,
                ) {
                    return Some(targets);
                }
            }

            // 2. No-load branch tables: `adr xBase; add xTgt, xBase, wOff,
            // <ext> #n; br xTgt` — the targets are the table entries
            // themselves (one branch instruction per case), spaced by the
            // shift the `add` carries.
            for add in add_exts.iter().rev() {
                if Some(add.rd) != br_reg {
                    continue;
                }
                let Some(base) = add.base_addr else {
                    continue;
                };
                if add.shift > 4 {
                    continue;
                }
                let Some(max_idx) = bound_for(&add.chain) else {
                    continue;
                };
                if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                    continue;
                }
                let count = (max_idx as usize) + 1;
                let Some(stride) = 1u64.checked_shl(add.shift) else {
                    continue;
                };
                let mut out = Vec::with_capacity(count);
                let mut ok = true;
                for i in 0..count {
                    let tgt = base.wrapping_add((i as u64).wrapping_mul(stride));
                    if tgt < func_start || tgt >= func_end || (tgt & 3) != 0 {
                        ok = false;
                        break;
                    }
                    out.push(tgt);
                }
                if ok {
                    return Some(out);
                }
            }
            None
        }
        Arch::X86_64 => {
            let max_idx = window
                .iter()
                .rev()
                .find_map(|d| d.cmp_imm.map(|(_, v)| v))?;
            if max_idx == 0 || max_idx > MAX_SWITCH_CASES {
                return None;
            }
            let count = (max_idx as usize) + 1;
            let table_va = window
                .iter()
                .rev()
                .find(|d| d.mnemonic == "lea" && d.literal_va.is_some())
                .and_then(|d| d.literal_va)?;
            let toff = elf.va_to_offset(table_va)?;
            let need = count.checked_mul(4)?;
            let slice = data.get(toff..toff.checked_add(need)?)?;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let disp = read_u32(slice, i * 4, true).ok()? as i32 as i64;
                let tgt = (table_va as i64).wrapping_add(disp) as u64;
                if tgt < func_start || tgt >= func_end {
                    return None;
                }
                out.push(tgt);
            }
            Some(out)
        }
        _ => None,
    }
}
