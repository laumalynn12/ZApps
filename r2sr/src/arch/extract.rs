use super::*;

pub(super) fn arm_alias_regs(s: &str) -> String {
    const ALIASES: [(&str, &str); 3] = [("fp", "r11"), ("ip", "r12"), ("sl", "r10")];
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let hit = ALIASES.iter().find(|(alias, _)| {
            b[i..].starts_with(alias.as_bytes())
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
                && (i + 2 >= b.len()
                    || !(b[i + 2].is_ascii_alphanumeric() || b[i + 2] == b'_'))
        });
        match hit {
            Some((_, repl)) => {
                out.push_str(repl);
                i += 2;
            }
            None => {
                out.push(b[i] as char);
                i += 1;
            }
        }
    }
    out
}

pub(super) fn extract_decoded(
    cs: &Capstone,
    arch: Arch,
    insn: &capstone::Insn<'_>,
    thumb: bool,
    is_le: bool,
) -> DecodedInsn {
    let va = insn.address();
    let raw_slice = insn.bytes();
    let len = raw_slice.len().min(16) as u8;
    let mut raw = [0u8; 16];
    raw[..len as usize].copy_from_slice(&raw_slice[..len as usize]);

    let mnemonic = insn.mnemonic().unwrap_or(".unknown").to_string();
    let operands_raw = insn.op_str().unwrap_or("").to_string();
    // Capstone spells r10/r11/r12 as `sl`/`fp`/`ip`; LLVM uses the numbered
    // names. Display only: `parse_arm_reg` maps both spellings equally.
    let operands = if matches!(arch, Arch::Arm) {
        arm_alias_regs(&operands_raw)
    } else {
        operands_raw
    };

    let mut out = DecodedInsn {
        va,
        len,
        raw,
        mnemonic,
        operands,
        branch_target: None,
        is_call: false,
        is_jump: false,
        is_cond_branch: false,
        is_ret: false,
        is_indirect_branch: false,
        indirect_reg: None,
        is_table_branch: false,
        toggles_thumb: false,
        a64_regs_written: 0,
        a64_regs_read: 0,
        adrp_reg: None,
        add_imm_pair: None,
        sub_imm_pair: None,
        mem_base_imm: None,
        mem_op: None,
        mov_pair: None,
        mov_imm: None,
        cmp_imm: None,
        cmp_reg: None,
        add_reg_extend: None,
        fp_mov_imm: None,
        fp_mov_pair: None,
        fp_mov_gpr: None,
        literal_va: None,
        arm_regs_written: 0,
        arm_ldr_pc: None,
        arm_add_pc: None,
        arm_movw: None,
        arm_movt: None,
        cond: None,
        decode_failed: false,
        x86_regs_written: 0,
        x86_regs_read: 0,
        addr_mask: [0xFF; 16],
    };

    let Ok(detail) = cs.insn_detail(insn) else {
        // Detail failure: the mnemonic/operands are still usable, but no
        // consumer may trust the derived flags — mark it.
        out.decode_failed = true;
        return out;
    };
    let groups = detail.groups();
    out.is_call = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_CALL as u8);
    out.is_ret = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_RET as u8 || g.0 == InsnGroupType::CS_GRP_IRET as u8);
    let is_jump = groups
        .iter()
        .any(|g| g.0 == InsnGroupType::CS_GRP_JUMP as u8);
    out.is_jump = is_jump;
    let id = insn.id().0;
    let is_branch = out.is_call || is_jump;

    match detail.arch_detail() {
        ArchDetail::Arm64Detail(d) => {
            let mut written_mask: u32 = 0;
            let mut read_mask: u32 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = a64_gpr_index(reg) {
                    if idx < 32 {
                        written_mask |= 1u32 << idx;
                    }
                }
            }
            for &reg in detail.regs_read() {
                if let Some(idx) = a64_gpr_index(reg) {
                    if idx < 32 {
                        read_mask |= 1u32 << idx;
                    }
                }
            }
            if is_jump && !out.is_call && !out.is_ret {
                let cc_cond = !matches!(
                    d.cc(),
                    Arm64CC::ARM64_CC_INVALID | Arm64CC::ARM64_CC_AL | Arm64CC::ARM64_CC_NV
                );
                let cbz_cond = id == Arm64Insn::ARM64_INS_CBZ as u32
                    || id == Arm64Insn::ARM64_INS_CBNZ as u32
                    || id == Arm64Insn::ARM64_INS_TBZ as u32
                    || id == Arm64Insn::ARM64_INS_TBNZ as u32;
                out.is_cond_branch = cc_cond || cbz_cond;
            }
            // Per-instruction condition for every insn, not just branches
            // (csel/cset/… carry one too); AL/INVALID/NV map to None.
            out.cond = arm_cc_code(d.cc() as u32);
            let ops: Vec<capstone::arch::arm64::Arm64Operand> = d.operands().collect();
            // Replicates `cs_regs_access()` (`AArch64_reg_access`): the static
            // `regs_read`/`regs_write` tables list `{ 0 }, { 0 }` for every
            // LDR/STR variant, so base/index registers and the writeback
            // destination only show up when taken from the Mem operand here.
            let writeback = d.writeback();
            for op in &ops {
                match op.op_type {
                    Arm64OperandType::Mem(m) => {
                        if let Some(idx) = a64_gpr_index(m.base()) {
                            read_mask |= 1u32 << idx;
                            if writeback {
                                written_mask |= 1u32 << idx;
                            }
                        }
                        if m.index().0 != 0 {
                            if let Some(idx) = a64_gpr_index(m.index()) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    Arm64OperandType::Reg(r) => {
                        if op.access.map(|a| a.is_writable()).unwrap_or(false) {
                            if let Some(idx) = a64_gpr_index(r) {
                                written_mask |= 1u32 << idx;
                            }
                        }
                        if op.access.map(|a| a.is_readable()).unwrap_or(false) {
                            if let Some(idx) = a64_gpr_index(r) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if out.is_call {
                // AAPCS64 caller-saved scratch/arg/link registers X0..X18 and X30.
                written_mask |= 0x4007_FFFF;
            }
            out.a64_regs_written = written_mask;
            out.a64_regs_read = read_mask;
            if is_branch {
                out.branch_target = ops.iter().rev().find_map(|op| match op.op_type {
                    Arm64OperandType::Imm(v) => Some(v as u64),
                    _ => None,
                });
                if out.branch_target.is_none() && !out.is_ret {
                    out.is_indirect_branch = true;
                    out.indirect_reg = ops.first().and_then(|op| match op.op_type {
                        Arm64OperandType::Reg(r) => a64_gpr_index(r),
                        _ => None,
                    });
                }
            }
            if id == Arm64Insn::ARM64_INS_ADRP as u32 && ops.len() >= 2 {
                if let (Arm64OperandType::Reg(rd), Arm64OperandType::Imm(page)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rd_i) = a64_gpr_index(*rd) {
                        out.adrp_reg = Some((rd_i, *page as u64));
                    }
                }
            } else if (id == Arm64Insn::ARM64_INS_ADD as u32
                || id == Arm64Insn::ARM64_INS_ADDS as u32)
                && ops.len() >= 3
            {
                if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Imm(imm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    if let (Some(rd_i), Some(rn_i)) = (a64_gpr_index(*rd), a64_gpr_index(*rn)) {
                        let shifted = match ops[2].shift {
                            Arm64Shift::Lsl(s) => imm.wrapping_shl(s),
                            _ => *imm,
                        };
                        out.add_imm_pair = Some((rd_i, rn_i, shifted));
                    }
                } else if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Reg(rm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    // `add rd, rn, rm, <extend> #shift`: the register-offset
                    // form used by no-load branch tables (and by the
                    // `add xT, xT, xBase` step after a table load).
                    if let (Some(rd_i), Some(rn_i), Some(rm_i)) =
                        (a64_gpr_index(*rd), a64_gpr_index(*rn), a64_gpr_index(*rm))
                    {
                        out.add_reg_extend = Some((
                            rd_i,
                            rn_i,
                            rm_i,
                            a64_extend_code(ops[2].ext),
                            a64_shift_amount(ops[2].shift),
                        ));
                    }
                }
            } else if (id == Arm64Insn::ARM64_INS_SUB as u32
                || id == Arm64Insn::ARM64_INS_SUBS as u32)
                && ops.len() >= 3
            {
                if let (
                    Arm64OperandType::Reg(rd),
                    Arm64OperandType::Reg(rn),
                    Arm64OperandType::Imm(imm),
                ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                {
                    if let (Some(rd_i), Some(rn_i)) = (a64_gpr_index(*rd), a64_gpr_index(*rn)) {
                        let shifted = match ops[2].shift {
                            Arm64Shift::Lsl(s) => imm.wrapping_shl(s),
                            _ => *imm,
                        };
                        out.sub_imm_pair = Some((rd_i, rn_i, shifted));
                    }
                }
            } else if id == Arm64Insn::ARM64_INS_ADR as u32 && ops.len() >= 2 {
                if let Arm64OperandType::Imm(target) = ops[1].op_type {
                    out.literal_va = Some(target as u64);
                }
                if let Arm64OperandType::Reg(rd) = ops[0].op_type {
                    if let (Some(rd_i), Some(va_lit)) = (a64_gpr_index(rd), out.literal_va) {
                        out.mov_imm = Some((rd_i, va_lit));
                    }
                }
            } else if matches!(out.mnemonic.as_str(), "mov" | "movz") && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (Arm64OperandType::Reg(rd), Arm64OperandType::Reg(rn)) => {
                        if let (Some(d_i), Some(s_i)) =
                            (a64_fp_reg_index(*rd), a64_fp_reg_index(*rn))
                        {
                            // FP/SIMD copy (`mov v1.16b, v8.16b`).
                            out.fp_mov_pair = Some((d_i, s_i));
                        } else if let (Some(rd_i), Some(rn_i)) =
                            (a64_gpr_index(*rd), a64_gpr_index(*rn))
                        {
                            out.mov_pair = Some((rd_i, rn_i));
                        } else if let Some(rd_i) = a64_gpr_index(*rd) {
                            // `mov rd, wzr/xzr` (the zero idiom): the source
                            // reads as 0, not as a copy of SP (31).
                            let r = rn.0 as u32;
                            if r == Arm64Reg::ARM64_REG_WZR || r == Arm64Reg::ARM64_REG_XZR {
                                out.mov_imm = Some((rd_i, 0));
                            }
                        }
                    }
                    (Arm64OperandType::Reg(rd), Arm64OperandType::Imm(v)) => {
                        if let Some(rd_i) = a64_gpr_index(*rd) {
                            let shifted = match ops[1].shift {
                                Arm64Shift::Lsl(s) => (*v as u64).wrapping_shl(s),
                                _ => *v as u64,
                            };
                            out.mov_imm = Some((rd_i, shifted));
                        }
                    }
                    _ => {}
                }
            } else if matches!(out.mnemonic.as_str(), "cmp" | "cmn") && ops.len() >= 2 {
                if let (Arm64OperandType::Reg(rn), Arm64OperandType::Imm(v)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rn_i) = a64_gpr_index(*rn) {
                        // `cmn rn, #imm` is `adds xzr, rn, #imm`: it compares
                        // rn against -imm, so record the negated immediate.
                        let val = if out.mnemonic == "cmn" {
                            (*v as u64).wrapping_neg()
                        } else {
                            *v as u64
                        };
                        out.cmp_imm = Some((rn_i, val));
                    }
                } else if let (Arm64OperandType::Reg(rn), Arm64OperandType::Reg(rm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    // `cmp rn, rm`: the bound is the value of rm when known.
                    if let (Some(rn_i), Some(rm_i)) = (a64_gpr_index(*rn), a64_gpr_index(*rm)) {
                        out.cmp_reg = Some((rn_i, rm_i));
                    }
                }
            } else if out.mnemonic == "fmov" && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (Arm64OperandType::Reg(dst), Arm64OperandType::Fp(v)) => {
                        if let (Some(d_i), Some(w)) = (a64_fp_reg_index(*dst), a64_reg_width(*dst))
                        {
                            out.fp_mov_imm = Some((d_i, w, *v));
                        }
                    }
                    (Arm64OperandType::Reg(dst), Arm64OperandType::Reg(src)) => {
                        if let Some(d_i) = a64_fp_reg_index(*dst) {
                            if let Some(s_i) = a64_fp_reg_index(*src) {
                                out.fp_mov_pair = Some((d_i, s_i));
                            } else {
                                // GPR source (`fmov sN, wM` / `fmov sN, wzr`):
                                // WZR/XZR read as zero and are reported as
                                // GPR 31 by the dataflow layer.
                                let g = a64_gpr_index(*src).or_else(|| {
                                    let r = src.0 as u32;
                                    if r == Arm64Reg::ARM64_REG_WZR || r == Arm64Reg::ARM64_REG_XZR
                                    {
                                        Some(31)
                                    } else {
                                        None
                                    }
                                });
                                if let (Some(g_i), Some(w)) = (g, a64_reg_width(*dst)) {
                                    out.fp_mov_gpr = Some((d_i, g_i, w));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            } else if (out.mnemonic == "mov" || out.mnemonic == "orr") && ops.len() >= 2 {
                // Vector register copy (`mov v1.16b, v8.16b`): copies
                // the abstract FP value for the dataflow layer.
                if let (Arm64OperandType::Reg(dst), Arm64OperandType::Reg(src)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let (Some(d_i), Some(s_i)) =
                        (a64_fp_reg_index(*dst), a64_fp_reg_index(*src))
                    {
                        out.fp_mov_pair = Some((d_i, s_i));
                    }
                }
            }

            for op in &ops {
                if let Arm64OperandType::Mem(m) = op.op_type {
                    if m.index().0 == 0 {
                        if let Some(base) = a64_gpr_index(m.base()) {
                            out.mem_base_imm = Some((base, m.disp() as i64));
                        }
                    }
                    if let Some(base) = a64_gpr_index(m.base()) {
                        let first_reg = ops.first().and_then(|o| match o.op_type {
                            Arm64OperandType::Reg(r) => Some(r),
                            _ => None,
                        });
                        let reg_i = first_reg.and_then(a64_gpr_index).unwrap_or(31);
                        let fp_i = first_reg.and_then(a64_fp_reg_index);
                        let is_fp = fp_i.is_some();
                        // Second register of ldp/stp/ldpsw (GPR index when the
                        // pair is GPR, FP index when the pair is FP/SIMD).
                        let reg2 = if matches!(out.mnemonic.as_str(), "ldp" | "stp" | "ldpsw") {
                            ops.get(1).and_then(|o| match o.op_type {
                                Arm64OperandType::Reg(r) => {
                                    a64_gpr_index(r).or_else(|| a64_fp_reg_index(r))
                                }
                                _ => None,
                            })
                        } else {
                            None
                        };
                        let is_write = out.mnemonic.starts_with("st");
                        let width_bytes = a64_mem_width(&out.mnemonic, ops.first());
                        // Capstone 5.0 exposes only a single writeback bit;
                        // pre-index (`]!`) vs post-index (`], #imm`) is
                        // distinguished via '!' in the operand string.
                        let pre_index = writeback && out.operands.contains('!');
                        // Post-index: Capstone reports the Mem displacement
                        // as 0; the writeback amount is the trailing
                        // immediate operand (`[base], #imm`).
                        let mut disp = m.disp() as i64;
                        if writeback && !pre_index {
                            if let Some(Arm64OperandType::Imm(v)) = ops.last().map(|o| &o.op_type) {
                                disp = *v;
                            }
                        }
                        let extend = a64_extend_code(op.ext);
                        let shift = a64_shift_amount(op.shift);
                        let idx_i = if m.index().0 != 0 {
                            a64_gpr_index(m.index())
                        } else {
                            None
                        };
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            reg2,
                            base,
                            index: idx_i,
                            disp,
                            is_write,
                            width_bytes,
                            writeback,
                            pre_index,
                            extend,
                            shift,
                            fp_reg: fp_i,
                            is_fp,
                        });
                    }
                    break;
                }
            }
            if out.literal_va.is_none() && out.mnemonic.starts_with("ldr") && ops.len() == 2 {
                if let (Arm64OperandType::Reg(_), Arm64OperandType::Imm(lit)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    out.literal_va = Some(*lit as u64);
                }
            }
        }
        ArchDetail::ArmDetail(d) => {
            let mut written_mask: u16 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = arm_gpr_index(reg) {
                    if idx < 16 {
                        written_mask |= 1u16 << idx;
                    }
                }
            }
            if is_jump && !out.is_call && !out.is_ret {
                let cc_cond = !matches!(d.cc(), ArmCC::ARM_CC_INVALID | ArmCC::ARM_CC_AL);
                let cbz_cond =
                    id == ArmInsn::ARM_INS_CBZ as u32 || id == ArmInsn::ARM_INS_CBNZ as u32;
                out.is_cond_branch = cc_cond || cbz_cond;
            }
            // Per-instruction condition (A32 cond bits; for Thumb IT
            // blocks the condition comes from the `scan_instructions`
            // state machine, not from `d.cc()`).
            out.cond = arm_cc_code(d.cc() as u32);
            out.is_table_branch = matches!(out.mnemonic.as_str(), "tbb" | "tbh");
            let ops: Vec<capstone::arch::arm::ArmOperand> = d.operands().collect();
            for op in &ops {
                if op.access.map(|a| a.is_writable()).unwrap_or(false) {
                    if let ArmOperandType::Reg(r) = op.op_type {
                        if let Some(idx) = arm_gpr_index(r) {
                            if idx < 16 {
                                written_mask |= 1u16 << idx;
                            }
                        }
                    }
                }
            }
            if out.is_call {
                written_mask |= 0x500F; // r0..r3, r12 (ip), r14 (lr)
            }
            out.arm_regs_written = written_mask;
            if is_branch {
                out.branch_target = ops.iter().rev().find_map(|op| match op.op_type {
                    ArmOperandType::Imm(v) => Some(v as u32 as u64),
                    _ => None,
                });
                if id == ArmInsn::ARM_INS_BLX as u32 && out.branch_target.is_some() {
                    out.toggles_thumb = true;
                }
                if out.branch_target.is_none() && !out.is_ret {
                    out.is_indirect_branch = true;
                    out.indirect_reg = ops.first().and_then(|op| match op.op_type {
                        ArmOperandType::Reg(r) => arm_gpr_index(r),
                        _ => None,
                    });
                }
            }
            // Any other write to PC can change the ARM/Thumb mode: `bx Rm`,
            // `blx Rm`, `pop`/`ldm` with PC in the list, `ldr pc, …`,
            // `mov pc, …`, `add pc, …`. Direct immediate branches (`b`/`bl`,
            // `cbz`/`cbnz`, `tbb`/`tbh`) stay in the same mode and are
            // excluded — note `b`/`bl` still list PC in `regs_write`, so a
            // blanket "writes PC" rule would be wrong. (BLX-immediate is
            // covered by this rule too; the branch block above sets it
            // explicitly as well.)
            let writes_pc = (written_mask & (1u16 << 15)) != 0;
            let same_mode_branch = id == ArmInsn::ARM_INS_B as u32
                || id == ArmInsn::ARM_INS_BL as u32
                || id == ArmInsn::ARM_INS_CBZ as u32
                || id == ArmInsn::ARM_INS_CBNZ as u32
                || id == ArmInsn::ARM_INS_TBB as u32
                || id == ArmInsn::ARM_INS_TBH as u32;
            if writes_pc && !same_mode_branch {
                out.toggles_thumb = true;
            }
            // Epilogue returns capstone does not put in the RET group:
            // `bx lr`, `mov pc, lr`, `ldr pc, [sp/fp...]` (not
            // pc-relative jump tables). `pop {..., pc}` is deliberately
            // not classified here: treating it as a return currently
            // exposes a prop folding bug on the reachable epilogue
            // block (garbage constants), worse than the truncated
            // pseudo-code it replaces.
            if !out.is_ret && !out.is_call && writes_pc {
                let reg_idx = |i: usize| {
                    ops.get(i).and_then(|op| match op.op_type {
                        ArmOperandType::Reg(r) => arm_gpr_index(r),
                        _ => None,
                    })
                };
                out.is_ret = match id {
                    x if x == ArmInsn::ARM_INS_BX as u32 => reg_idx(0) == Some(14),
                    x if x == ArmInsn::ARM_INS_MOV as u32 => {
                        reg_idx(0) == Some(15) && reg_idx(1) == Some(14)
                    }
                    x if x == ArmInsn::ARM_INS_LDR as u32 => {
                        reg_idx(0) == Some(15)
                            && !ops.iter().any(|op| match op.op_type {
                                ArmOperandType::Mem(m) => arm_gpr_index(m.base()) == Some(15),
                                _ => false,
                            })
                    }
                    _ => false,
                };
            }
            if id == ArmInsn::ARM_INS_ADR as u32 && ops.len() >= 2 {
                if let ArmOperandType::Imm(off) = ops[1].op_type {
                    let pc_base = if thumb { (va + 4) & !3 } else { va + 8 };
                    out.literal_va = Some((pc_base as i64).wrapping_add(off as i64) as u64);
                }
            } else if id == ArmInsn::ARM_INS_MOVW as u32 && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rd), ArmOperandType::Imm(imm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(idx) = arm_gpr_index(*rd) {
                        out.arm_movw = Some((idx, (*imm as u32) as u16));
                    }
                }
            } else if id == ArmInsn::ARM_INS_MOVT as u32 && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rd), ArmOperandType::Imm(imm)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(idx) = arm_gpr_index(*rd) {
                        out.arm_movt = Some((idx, (*imm as u32) as u16));
                    }
                }
            } else if out.mnemonic == "mov" && ops.len() >= 2 {
                match (&ops[0].op_type, &ops[1].op_type) {
                    (ArmOperandType::Reg(rd), ArmOperandType::Reg(rn)) => {
                        if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*rn)) {
                            out.mov_pair = Some((d_i, s_i));
                        }
                    }
                    (ArmOperandType::Reg(rd), ArmOperandType::Imm(v)) => {
                        if let Some(d_i) = arm_gpr_index(*rd) {
                            out.mov_imm = Some((d_i, *v as u32 as u64));
                        }
                    }
                    _ => {}
                }
            } else if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let (ArmOperandType::Reg(rn), ArmOperandType::Imm(v)) =
                    (&ops[0].op_type, &ops[1].op_type)
                {
                    if let Some(rn_i) = arm_gpr_index(*rn) {
                        out.cmp_imm = Some((rn_i, *v as u32 as u64));
                    }
                }
            } else if id == ArmInsn::ARM_INS_ADD as u32 {
                let pc = ArmReg::ARM_REG_PC as u16;
                if ops.len() == 2 {
                    if let (ArmOperandType::Reg(rd), ArmOperandType::Reg(rn)) =
                        (&ops[0].op_type, &ops[1].op_type)
                    {
                        if rn.0 == pc {
                            if let Some(idx) = arm_gpr_index(*rd) {
                                out.arm_add_pc = Some((idx, idx));
                            }
                        }
                    }
                } else if ops.len() >= 3 {
                    if let (
                        ArmOperandType::Reg(rd),
                        ArmOperandType::Reg(r1),
                        ArmOperandType::Reg(r2),
                    ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                    {
                        if r1.0 == pc {
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r2))
                            {
                                out.arm_add_pc = Some((d_i, s_i));
                            }
                        } else if r2.0 == pc {
                            if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*r1))
                            {
                                out.arm_add_pc = Some((d_i, s_i));
                            }
                        }
                    } else if let (
                        ArmOperandType::Reg(rd),
                        ArmOperandType::Reg(rn),
                        ArmOperandType::Imm(v),
                    ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
                    {
                        if let (Some(d_i), Some(s_i)) = (arm_gpr_index(*rd), arm_gpr_index(*rn)) {
                            if rn.0 == pc {
                                // `add rd, pc, #imm` is a PC-relative PIC
                                // computation (e.g. the switch-table base
                                // `add r1, pc, #8` in libUE4_32bit.so), not
                                // a plain add-immediate: route it to
                                // `arm_add_pc` like the `add rd, pc` /
                                // `add rd, pc, rn` forms. The (rd, rd)
                                // shape follows the two-operand `add rd, pc`
                                // precedent above; the immediate itself is
                                // not representable in `arm_add_pc`'s
                                // (rd, rs) tuple, so a consumer that needs
                                // pc+imm exactly must read the raw bytes.
                                out.arm_add_pc = Some((d_i, d_i));
                            } else {
                                out.add_imm_pair = Some((d_i, s_i, *v as i64));
                            }
                        }
                    }
                }
            }
            for op in &ops {
                if let ArmOperandType::Mem(m) = op.op_type {
                    if m.base().0 == ArmReg::ARM_REG_PC as u16
                        && m.index().0 == 0
                        && out.literal_va.is_none()
                    {
                        let pc_base = if thumb { (va + 4) & !3 } else { va + 8 };
                        let pool_va = (pc_base as i64).wrapping_add(m.disp() as i64) as u64;
                        out.literal_va = Some(pool_va);
                        if id == ArmInsn::ARM_INS_LDR as u32 {
                            if let Some(ArmOperandType::Reg(rd)) = ops.first().map(|o| &o.op_type) {
                                if let Some(idx) = arm_gpr_index(*rd) {
                                    out.arm_ldr_pc = Some((idx, pool_va));
                                }
                            }
                        }
                    }
                    if let Some(base) = arm_gpr_index(m.base()) {
                        let reg_i = ops
                            .first()
                            .and_then(|o| match o.op_type {
                                ArmOperandType::Reg(r) => arm_gpr_index(r),
                                _ => None,
                            })
                            .unwrap_or(13);
                        let idx_i = if m.index().0 != 0 {
                            arm_gpr_index(m.index())
                        } else {
                            None
                        };
                        let is_write = out.mnemonic.starts_with("st");
                        // `ldrd`/`strd` transfer a register pair.
                        let reg2 = if out.mnemonic.starts_with("ldrd")
                            || out.mnemonic.starts_with("strd")
                        {
                            ops.get(1).and_then(|o| match o.op_type {
                                ArmOperandType::Reg(r) => arm_gpr_index(r),
                                _ => None,
                            })
                        } else {
                            None
                        };
                        // Capstone reports the Mem displacement as 0 for
                        // post-index (`[base], #imm`); the writeback
                        // amount is the trailing immediate operand, as on
                        // A64. Pre-index (`]!`) keeps the Mem displacement.
                        let writeback = d.writeback();
                        let pre_index = writeback && out.operands.contains('!');
                        let mut disp = m.disp() as i64;
                        if writeback && !pre_index {
                            if let Some(ArmOperandType::Imm(v)) = ops.last().map(|o| &o.op_type) {
                                disp = *v as i64;
                            }
                        }
                        out.mem_op = Some(MemOpSummary {
                            reg: reg_i,
                            reg2,
                            base,
                            index: idx_i,
                            disp,
                            is_write,
                            width_bytes: arm_mem_width(&out.mnemonic),
                            writeback,
                            pre_index,
                            extend: 0,
                            shift: 0,
                            fp_reg: None,
                            is_fp: false,
                        });
                    }
                    break;
                }
            }
            // `ldm`/`stm` have no Mem operand in Capstone's ARM detail, so
            // the loop above never fires for them. Build the summary from
            // the register list instead: base from the first operand, the
            // accessed registers from the written (load) / read (store)
            // masks minus the base, 4 bytes per register. `push`/`pop` are
            // skipped — they address below/above SP, not `[base]`, so a
            // `[base]` summary would mis-model the stack.
            if out.mem_op.is_none()
                && (out.mnemonic.starts_with("ldm") || out.mnemonic.starts_with("stm"))
            {
                let is_write = out.mnemonic.starts_with("stm");
                let list_mask: u16 = if is_write {
                    let mut m: u16 = 0;
                    for &reg in detail.regs_read() {
                        if let Some(idx) = arm_gpr_index(reg) {
                            if idx < 16 {
                                m |= 1u16 << idx;
                            }
                        }
                    }
                    m
                } else {
                    written_mask
                };
                let base_i = ops.first().and_then(|o| match o.op_type {
                    ArmOperandType::Reg(r) => arm_gpr_index(r),
                    _ => None,
                });
                if let Some(base) = base_i {
                    // The base itself is in the mask when writeback
                    // (`ldm r0!, …`) updates it; a list that genuinely
                    // contains the base register loses it here (accepted
                    // edge case — the first listed register is what
                    // consumers model).
                    let list = list_mask & !(1u16 << base);
                    let mut regs = (0..16).filter(|b| (list >> b) & 1 == 1);
                    if let Some(first) = regs.next() {
                        out.mem_op = Some(MemOpSummary {
                            reg: first as u8,
                            reg2: regs.next().map(|b| b as u8),
                            base,
                            index: None,
                            disp: 0,
                            is_write,
                            width_bytes: 4,
                            writeback: d.writeback(),
                            pre_index: d.writeback() && out.operands.contains('!'),
                            extend: 0,
                            shift: 0,
                            fp_reg: None,
                            is_fp: false,
                        });
                    }
                }
            }
        }
        ArchDetail::X86Detail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != X86Insn::X86_INS_JMP as u32;
            }
            let ops: Vec<capstone::arch::x86::X86Operand> = d.operands().collect();
            // Register masks from the detail tables, plus the Mem-operand
            // base/index registers (patched in the same way as the A64
            // masks, whose static tables omit them for loads/stores).
            let mut written_mask: u32 = 0;
            let mut read_mask: u32 = 0;
            for &reg in detail.regs_write() {
                if let Some(idx) = x86_gpr_index(reg) {
                    written_mask |= 1u32 << idx;
                }
            }
            for &reg in detail.regs_read() {
                if let Some(idx) = x86_gpr_index(reg) {
                    read_mask |= 1u32 << idx;
                }
            }
            if out.is_call {
                // System V caller-saved clobber (the A64 side does the
                // same with 0x4007_FFFF): x86-64 rax, rcx, rdx, rsi, rdi,
                // r8-r11; x86-32 eax, ecx, edx.
                written_mask |= if arch == Arch::X86_64 { 0x0FC7 } else { 0x07 };
            }
            for op in &ops {
                match op.op_type {
                    X86OperandType::Imm(v) if is_branch && out.branch_target.is_none() => {
                        out.branch_target = Some(if arch == Arch::X86 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                    X86OperandType::Mem(m) => {
                        if m.base().0 == X86Reg::X86_REG_RIP as u16
                            && m.index().0 == 0
                            && out.literal_va.is_none()
                        {
                            out.literal_va =
                                Some(va.wrapping_add(len as u64).wrapping_add_signed(m.disp()));
                        }
                        if let Some(idx) = x86_gpr_index(m.base()) {
                            read_mask |= 1u32 << idx;
                        }
                        if m.index().0 != 0 {
                            if let Some(idx) = x86_gpr_index(m.index()) {
                                read_mask |= 1u32 << idx;
                            }
                        }
                    }
                    _ => {}
                }
            }
            out.x86_regs_written = written_mask;
            out.x86_regs_read = read_mask;
            if is_branch && out.branch_target.is_none() && !out.is_ret {
                out.is_indirect_branch = true;
                // From the operand detail, not the operand string: the
                // first Mem operand's base register, else a plain register
                // operand (`call qword ptr [rax]` used to yield None).
                out.indirect_reg = ops.iter().find_map(|op| match op.op_type {
                    X86OperandType::Mem(m) => x86_gpr_index(m.base()),
                    X86OperandType::Reg(r) => x86_gpr_index(r),
                    _ => None,
                });
            }
            if out.mnemonic == "cmp" && ops.len() >= 2 {
                if let X86OperandType::Imm(v) = ops[1].op_type {
                    // `cmp dword ptr [rbp-0x10], 5`: the compared location
                    // is rooted at the Mem base register.
                    let rn_i = match ops[0].op_type {
                        X86OperandType::Reg(r) => x86_gpr_index(r),
                        X86OperandType::Mem(m) => x86_gpr_index(m.base()),
                        _ => None,
                    };
                    if let Some(rn_i) = rn_i {
                        out.cmp_imm = Some((rn_i, v as u64));
                    }
                }
            } else if matches!(out.mnemonic.as_str(), "mov" | "lea") && ops.len() >= 2 {
                if let X86OperandType::Reg(rd) = ops[0].op_type {
                    if let Some(rd_i) = x86_gpr_index(rd) {
                        match ops[1].op_type {
                            X86OperandType::Imm(v) => out.mov_imm = Some((rd_i, v as u64)),
                            X86OperandType::Mem(_)
                                if out.mnemonic == "lea" && out.literal_va.is_some() =>
                            {
                                out.mov_imm = out.literal_va.map(|va_v| (rd_i, va_v));
                            }
                            _ => {}
                        }
                    }
                }
            }
            // Memory operand : base/index/scale/disp plus the
            // operand size as the access width. `shift` carries log2(scale)
            // so the effective index contribution stays `index << shift`,
            // as in `MemOpSummary`'s A64 contract. A missing/non-GPR base
            // (RIP-relative, absolute) is reported as 31, the same
            // "not a GPR" sentinel the A64 side uses for `reg`.
            for op in &ops {
                if let X86OperandType::Mem(m) = op.op_type {
                    let base_i = x86_gpr_index(m.base()).unwrap_or(31);
                    let idx_i = if m.index().0 != 0 {
                        x86_gpr_index(m.index())
                    } else {
                        None
                    };
                    let scale = m.scale();
                    let shift = if scale > 1 {
                        (scale as u32).trailing_zeros()
                    } else {
                        0
                    };
                    let is_write = op.access.map(|a| a.is_writable()).unwrap_or(false);
                    // First accessed register: load destination / store
                    // source — the Reg operand on the other side of the Mem.
                    let reg_i = ops
                        .iter()
                        .find_map(|o| match o.op_type {
                            X86OperandType::Reg(r) => x86_gpr_index(r),
                            _ => None,
                        })
                        .unwrap_or(31);
                    out.mem_op = Some(MemOpSummary {
                        reg: reg_i,
                        reg2: None,
                        base: base_i,
                        index: idx_i,
                        disp: m.disp(),
                        is_write,
                        width_bytes: op.size,
                        writeback: false,
                        pre_index: false,
                        extend: 0,
                        shift,
                        fp_reg: None,
                        is_fp: false,
                    });
                    break;
                }
            }
        }
        ArchDetail::MipsDetail(d) => {
            // `jr $ra` is the return instruction (capstone does not put
            // it in the RET group for MIPS).
            if id == MipsInsn::MIPS_INS_JR as u32 && out.operands.trim() == "$ra" {
                out.is_ret = true;
            }
            if !out.is_call {
                out.is_call = id == MipsInsn::MIPS_INS_JAL as u32
                    || id == MipsInsn::MIPS_INS_JALR as u32
                    || id == MipsInsn::MIPS_INS_JALX as u32
                    || id == MipsInsn::MIPS_INS_BAL as u32
                    || id == MipsInsn::MIPS_INS_BGEZAL as u32
                    || id == MipsInsn::MIPS_INS_BLTZAL as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != MipsInsn::MIPS_INS_B as u32
                    && id != MipsInsn::MIPS_INS_J as u32
                    && id != MipsInsn::MIPS_INS_JR as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let MipsOperand::Imm(v) = op {
                        out.branch_target = Some(if arch == Arch::Mips32 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                }
            }
        }
        ArchDetail::PpcDetail(d) => {
            if !out.is_call {
                out.is_call = id == PpcInsn::PPC_INS_BL as u32
                    || id == PpcInsn::PPC_INS_BCL as u32
                    || id == PpcInsn::PPC_INS_BCTRL as u32
                    || id == PpcInsn::PPC_INS_BLRL as u32;
            }
            if !out.is_ret {
                out.is_ret = id == PpcInsn::PPC_INS_BLR as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch =
                    d.bc() != PpcBc::PPC_BC_INVALID || id == PpcInsn::PPC_INS_BC as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let PpcOperand::Imm(v) = op {
                        out.branch_target = Some(if arch == Arch::Ppc32 {
                            v as u32 as u64
                        } else {
                            v as u64
                        });
                    }
                }
            }
        }
        ArchDetail::RiscVDetail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != RiscVInsn::RISCV_INS_JAL as u32
                    && id != RiscVInsn::RISCV_INS_JALR as u32
                    && id != RiscVInsn::RISCV_INS_C_J as u32
                    && id != RiscVInsn::RISCV_INS_C_JR as u32
                    && id != RiscVInsn::RISCV_INS_C_JAL as u32
                    && id != RiscVInsn::RISCV_INS_C_JALR as u32;
            }
            let is_direct_riscv = id == RiscVInsn::RISCV_INS_JAL as u32
                || id == RiscVInsn::RISCV_INS_C_J as u32
                || id == RiscVInsn::RISCV_INS_C_JAL as u32
                || out.is_cond_branch;
            if is_direct_riscv && (is_branch || out.is_call) {
                for op in d.operands() {
                    if let RiscVOperand::Imm(v) = op {
                        out.branch_target = Some(va.wrapping_add_signed(v));
                    }
                }
            }
            let ops: Vec<RiscVOperand> = d.operands().collect();
            if !out.is_ret {
                // `ret` is `jalr x0, 0(ra)`, but Capstone does not put it
                // in the RET group — and without this it would be
                // misclassified as an indirect call (same id/group as
                // `jalr ra, …`). The detail operands carry only rs1, so
                // rd/imm are read from the raw encoding; `c.jr ra` is the
                // compressed form (single rs1 operand).
                if id == RiscVInsn::RISCV_INS_JALR as u32 && len == 4 {
                    let w = if is_le {
                        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
                    } else {
                        u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                    };
                    let rd = (w >> 7) & 0x1F;
                    let rs1 = (w >> 15) & 0x1F;
                    let imm = (((w >> 20) & 0xFFF) as i32) << 20 >> 20;
                    if rd == 0 && rs1 == 1 && imm == 0 {
                        out.is_ret = true;
                        out.is_call = false;
                    }
                } else if id == RiscVInsn::RISCV_INS_C_JR as u32 {
                    if let Some(RiscVOperand::Reg(r)) = ops.first() {
                        if riscv_gpr_index(*r) == Some(1) {
                            out.is_ret = true;
                            out.is_call = false;
                        }
                    }
                }
            }
            // Indirect jumps/calls (`jalr`): the target register comes from
            // the Mem base or the register operand. Note Capstone reports
            // `jalr` with a single operand — the source register (rd is
            // implied) — so there is nothing to skip here.
            // the Mem base or the second register operand.
            if (is_branch || out.is_call) && out.branch_target.is_none() && !out.is_ret {
                out.is_indirect_branch = true;
                out.indirect_reg = ops.iter().find_map(|op| match op {
                    RiscVOperand::Reg(r) => riscv_gpr_index(*r),
                    RiscVOperand::Mem(m) => riscv_gpr_index(m.base()),
                    _ => None,
                });
            }
            // Loads/stores : `lw/sw` and friends, including the
            // compressed `c.lw/c.sw/c.ld/c.sd(+sp)` forms. Width comes from
            // the mnemonic; FP loads/stores (`flw/fld/fsw/fsd`) are not
            // covered — no FP register mapping exists for RISC-V yet.
            if let Some(width) = riscv_mem_width(&out.mnemonic) {
                let is_write = matches!(
                    out.mnemonic.as_str(),
                    "sb" | "sh" | "sw" | "sd" | "c.sw" | "c.sd" | "c.swsp" | "c.sdsp"
                );
                // Two operand shapes: plain `[Reg, Mem]` for normal
                // loads/stores, and `[Reg, Imm, Reg]` for the compressed
                // forms (Capstone splits `c.lw rd, disp(rs1)` instead of
                // using a Mem operand).
                let mem = ops.iter().find_map(|op| match op {
                    RiscVOperand::Mem(m) => Some((m.base(), m.disp())),
                    _ => None,
                });
                let split = match ops.as_slice() {
                    [RiscVOperand::Reg(_), RiscVOperand::Imm(disp), RiscVOperand::Reg(base)] => {
                        Some((*base, *disp))
                    }
                    _ => None,
                };
                let reg_i = ops.first().and_then(|op| match op {
                    RiscVOperand::Reg(r) => riscv_gpr_index(*r),
                    _ => None,
                });
                let addr = mem
                    .or(split)
                    .and_then(|(base, disp)| riscv_gpr_index(base).map(|b| (b, disp)));
                if let (Some((base_i, disp)), Some(reg_i)) = (addr, reg_i) {
                    out.mem_op = Some(MemOpSummary {
                        reg: reg_i,
                        reg2: None,
                        base: base_i,
                        index: None,
                        disp,
                        is_write,
                        width_bytes: width,
                        writeback: false,
                        pre_index: false,
                        extend: 0,
                        shift: 0,
                        fp_reg: None,
                        is_fp: false,
                    });
                }
            }
            // `mv rd, rs` (an `addi` alias Capstone prints as `mv`) and
            // `li rd, imm` (`addi rd, zero, imm`).
            if out.mnemonic == "mv" && ops.len() >= 2 {
                if let (RiscVOperand::Reg(rd), RiscVOperand::Reg(rs)) = (&ops[0], &ops[1]) {
                    if let (Some(d_i), Some(s_i)) = (riscv_gpr_index(*rd), riscv_gpr_index(*rs)) {
                        out.mov_pair = Some((d_i, s_i));
                    }
                }
            } else if out.mnemonic == "addi" && ops.len() >= 3 {
                if let (RiscVOperand::Reg(rd), RiscVOperand::Reg(rs), RiscVOperand::Imm(v)) =
                    (&ops[0], &ops[1], &ops[2])
                {
                    if rs.0 as u32 == RiscVReg::RISCV_REG_ZERO {
                        if let Some(d_i) = riscv_gpr_index(*rd) {
                            out.mov_imm = Some((d_i, *v as u64));
                        }
                    }
                }
            }
        }
        ArchDetail::SparcDetail(d) => {
            if !out.is_call {
                out.is_call = id == SparcInsn::SPARC_INS_CALL as u32
                    || id == SparcInsn::SPARC_INS_JMPL as u32;
            }
            if !out.is_ret {
                out.is_ret =
                    id == SparcInsn::SPARC_INS_RET as u32 || id == SparcInsn::SPARC_INS_RETL as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = !matches!(
                    d.cc(),
                    SparcCC::SPARC_CC_INVALID | SparcCC::SPARC_CC_ICC_A | SparcCC::SPARC_CC_FCC_A
                );
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let SparcOperand::Imm(v) = op {
                        out.branch_target = Some(v as u64);
                    }
                }
            }
        }
        ArchDetail::SysZDetail(d) => {
            if !out.is_call {
                out.is_call = id == SysZInsn::SYSZ_INS_BRAS as u32
                    || id == SysZInsn::SYSZ_INS_BRASL as u32
                    || id == SysZInsn::SYSZ_INS_BASR as u32
                    || id == SysZInsn::SYSZ_INS_BALR as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != SysZInsn::SYSZ_INS_J as u32
                    && id != SysZInsn::SYSZ_INS_JG as u32
                    && id != SysZInsn::SYSZ_INS_B as u32
                    && id != SysZInsn::SYSZ_INS_BR as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    if let SysZOperand::Imm(v) = op {
                        out.branch_target = Some(v as u64);
                    }
                }
            }
        }
        ArchDetail::ShDetail(d) => {
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id == ShInsn::SH_INS_BF as u32
                    || id == ShInsn::SH_INS_BF_S as u32
                    || id == ShInsn::SH_INS_BT as u32
                    || id == ShInsn::SH_INS_BT_S as u32;
            }
            if is_branch {
                for op in d.operands() {
                    if let ShOperand::Imm(v) = op {
                        out.branch_target = Some(v);
                    }
                }
            }
        }
        ArchDetail::M68kDetail(d) => {
            if !out.is_call {
                out.is_call =
                    id == M68kInsn::M68K_INS_BSR as u32 || id == M68kInsn::M68K_INS_JSR as u32;
            }
            if !out.is_ret {
                out.is_ret = id == M68kInsn::M68K_INS_RTS as u32;
            }
            if is_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch =
                    id != M68kInsn::M68K_INS_BRA as u32 && id != M68kInsn::M68K_INS_JMP as u32;
            }
            if is_branch || out.is_call {
                for op in d.operands() {
                    match op {
                        M68kOperand::Displacement(disp) => {
                            out.branch_target =
                                Some(va.wrapping_add(2).wrapping_add_signed(disp.disp as i64));
                        }
                        M68kOperand::Mem(m) => {
                            if let Some(addr) = m.imm() {
                                out.branch_target = Some(addr as u64);
                            }
                        }
                        M68kOperand::Imm(v) => {
                            out.branch_target = Some(v as u64);
                        }
                        _ => {}
                    }
                }
            }
        }
        ArchDetail::BpfDetail(d) => {
            let bpf_jump = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_JUMP as u8);
            out.is_call = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_CALL as u8);
            out.is_ret = groups
                .iter()
                .any(|g| g.0 == BpfInsnGroup::BPF_GRP_RETURN as u8);
            if bpf_jump && !out.is_call && !out.is_ret {
                out.is_cond_branch = id != BpfInsn::BPF_INS_JMP as u32;
            }
            if bpf_jump || out.is_call {
                for op in d.operands() {
                    match op {
                        BpfOperand::Off(off) => {
                            out.branch_target = Some(
                                va.wrapping_add(len as u64)
                                    .wrapping_add_signed((off as i16 as i64) * 8),
                            );
                        }
                        BpfOperand::Imm(v) => {
                            out.branch_target = Some(v);
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }

    apply_addr_mask(&mut out, arch, thumb, is_le);
    out
}
