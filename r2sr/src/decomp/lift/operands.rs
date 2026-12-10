use super::*;

/// Parses `[base, #off]` or `[base, idx, lsl/sxtw/uxtw #shift]` directly from Capstone operands.
pub(super) fn parse_a64_mem_brackets(operands: &str) -> Option<ParsedMem> {
    let lb = operands.find('[')?;
    let rb = operands[lb + 1..].find(']')?;
    let inside = &operands[lb + 1..lb + 1 + rb];
    let parts = split_operands(inside);
    let (base_reg, _) = parse_a64_reg_bits(parts.first()?)?;

    let mut disp = 0i64;
    let mut index = None;
    let mut scale = 1u64;
    let mut extend = None;

    if let Some(op1) = parts.get(1) {
        if let Some(imm) = parse_imm_u64(op1) {
            disp = imm as i64;
        } else if let Some((idx_r, idx_bits)) = parse_a64_reg_bits(op1) {
            if idx_r != REG_ZERO {
                index = Some((idx_r, idx_bits));
            }
            if let Some(ext_tok) = parts.get(2) {
                let lower = ext_tok.trim().to_ascii_lowercase();
                let mut shift_val = 0u64;
                if let Some(rest) = lower.strip_prefix("lsl") {
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("sxtw") {
                    extend = Some(UnaryOp::Sxt32);
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("uxtw") {
                    extend = Some(UnaryOp::Zxt32);
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                } else if let Some(rest) = lower.strip_prefix("sxtx") {
                    shift_val = parse_imm_u64(rest).unwrap_or(0);
                }
                scale = 1u64 << shift_val.min(4);
            }
        }
    }

    Some(ParsedMem {
        base_reg,
        index,
        disp,
        scale,
        extend,
    })
}

pub(super) fn build_mem_addr_expr(pm: ParsedMem) -> Expr {
    let mut expr = Expr::Reg {
        reg: pm.base_reg,
        bits: 64,
    };
    if let Some((idx_r, idx_bits)) = pm.index {
        let mut idx_expr = Expr::Reg {
            reg: idx_r,
            bits: idx_bits,
        };
        if let Some(ext) = pm.extend {
            idx_expr = Expr::Unary(ext, Box::new(idx_expr));
        }
        if pm.scale > 1 {
            idx_expr = Expr::Binary(
                BinOp::Mul,
                Box::new(idx_expr),
                Box::new(Expr::Imm(pm.scale)),
            );
        }
        expr = Expr::Binary(BinOp::Add, Box::new(expr), Box::new(idx_expr));
    }
    if pm.disp > 0 {
        expr = Expr::Binary(
            BinOp::Add,
            Box::new(expr),
            Box::new(Expr::Imm(pm.disp as u64)),
        );
    } else if pm.disp < 0 {
        expr = Expr::Binary(
            BinOp::Sub,
            Box::new(expr),
            Box::new(Expr::Imm((-pm.disp) as u64)),
        );
    }
    expr
}

pub(super) fn operand_to_expr(tok: &str) -> Option<Expr> {
    if let Some((r, bits)) = parse_a64_reg_bits(tok) {
        return Some(if r == REG_ZERO {
            Expr::Imm(0)
        } else {
            Expr::Reg { reg: r, bits }
        });
    }
    if let Some(imm) = parse_imm_u64(tok) {
        return Some(Expr::Imm(imm));
    }
    None
}

/// Whole-register SIMD operand as an FP-versioned read.
pub(super) fn simd_operand_expr(fp_versions: &[Option<u32>; 32], tok: &str) -> Option<Expr> {
    parse_a64_simd_reg(tok).map(|r| fp_read_expr(fp_versions, r, 128))
}

/// `movi v8.2s, #1` immediate pattern: the 8-bit immediate replicated
/// across every lane of the arrangement, as a hex literal.
pub(super) fn movi_pattern_hex(dst_tok: &str, imm: u64) -> String {
    let pat = imm & 0xFF;
    let (esize, lanes): (u32, u32) = if dst_tok.contains(".16b") {
        (8, 16)
    } else if dst_tok.contains(".8b") {
        (8, 8)
    } else if dst_tok.contains(".8h") {
        (16, 8)
    } else if dst_tok.contains(".4h") {
        (16, 4)
    } else if dst_tok.contains(".4s") {
        (32, 4)
    } else if dst_tok.contains(".2s") {
        (32, 2)
    } else if dst_tok.contains(".2d") {
        (64, 2)
    } else if dst_tok.contains(".1d") {
        (64, 1)
    } else {
        (32, 4)
    };
    let elem_mask: u64 = if esize >= 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let elem = pat & elem_mask;
    let (mut lo, mut hi) = (0u64, 0u64);
    for i in 0..lanes {
        let bit = i * esize;
        if bit < 64 {
            lo |= elem << bit;
        } else {
            hi |= elem << (bit - 64);
        }
    }
    if hi == 0 {
        format!("0x{lo:x}")
    } else {
        format!("0x{hi:x}{lo:016x}")
    }
}

/// SIMD register number for `v0` / `v0.16b` / `v8.8h` spellings.
pub(super) fn parse_a64_simd_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().to_ascii_lowercase();
    let rest = t.strip_prefix('v')?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: u8 = digits.parse().ok()?;
    (n <= 31).then_some(n)
}

/// Current value of FP register `reg` in this block: the lift-minted
/// `Var` when (re)defined here, else the raw register name.
pub(super) fn fp_read_expr(fp_versions: &[Option<u32>; 32], reg: u8, bits: u8) -> Expr {
    match fp_versions[reg as usize] {
        Some(id) => Expr::Var { id, bits },
        None => Expr::Raw(fp_reg_name(reg, bits)),
    }
}

/// Defines FP register `reg` at `va` and returns its `LVal`.
pub(super) fn fp_write_lval(va: u64, fp_versions: &mut [Option<u32>; 32], reg: u8, ty: ValType) -> LVal {
    let id = fp_var_id(va, reg);
    fp_versions[reg as usize] = Some(id);
    LVal::Var { id, ty }
}

/// An FP operand: an FP register, an FP immediate (`#1.0`, printed as a
/// float literal), or — for bit-transfer `fmov`/`fcvt` forms — a GPR /
/// integer immediate via the existing operand conversion.
pub(super) fn fp_operand_expr(fp_versions: &[Option<u32>; 32], tok: &str) -> Option<Expr> {
    if let Some((r, b)) = parse_a64_fp_reg(tok) {
        return Some(fp_read_expr(fp_versions, r, b));
    }
    let t = tok.trim();
    if let Some(rest) = t.strip_prefix('#') {
        if let Ok(v) = rest.trim().parse::<f64>() {
            return Some(Expr::FImm(v));
        }
    }
    operand_to_expr(tok)
}

pub(super) fn is_exclusive_store(mn: &str) -> bool {
    matches!(
        mn,
        "stxr" | "stlxr" | "stxp" | "stlxp" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh"
    )
}

/// True when the instruction writes its own memory base register, so a
/// writeback update must be emitted before the access. Stores
/// never write their value register; exclusive stores write the status
/// register (operand 0); loads write operand 0 (and operand 1 for
/// pairs). FP destinations can never be the GPR base.
pub(super) fn mem_base_overwritten(mn: &str, ops: &[&str], mem: &MemOpSummary) -> bool {
    if mem.is_fp || (mem.is_write && !is_exclusive_store(mn)) {
        return false;
    }
    let is_pair = matches!(mn, "ldp" | "ldpsw" | "ldxp" | "ldaxp");
    let mut dests = [ops.first(), None];
    if is_pair {
        dests[1] = ops.get(1);
    }
    dests.into_iter().flatten().any(|t| {
        parse_a64_reg_bits(t)
            .map(|(r, _)| r == mem.base)
            .unwrap_or(false)
    })
}

/// After a load/store with writeback, the base register moves by
/// `mem.disp` — for post-index the effective address was `[base]` and
/// `disp` is the writeback amount; for pre-index the effective address
/// already included it, so the new base is the same `base + disp`.
/// SP is deliberately left fixed: this codebase models SP as a constant
/// frame base (`is_frame_noise`, `add`/`sub` with `rd == SP` dropped),
/// so SP-relative spills stay mutually consistent; modelling SP
/// writeback would shift every later `[sp, #off]` in the function.
/// Non-SP bases are modelled exactly. (E.g. `BuyAmmoPistol`'s
/// `stp x22,x21,[sp,#-48]!` / `ldp x22,x21,[sp],#48` keep addressing
/// the same slots under the fixed-SP model.)
pub(super) fn push_writeback(stmts: &mut Vec<Stmt>, va: u64, mem: &MemOpSummary) {
    if !mem.writeback || mem.base == REG_SP || mem.disp == 0 {
        return;
    }
    let (op, mag) = if mem.disp < 0 {
        (BinOp::Sub, mem.disp.unsigned_abs())
    } else {
        (BinOp::Add, mem.disp as u64)
    };
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg {
            reg: mem.base,
            bits: 64,
        },
        src: Expr::Binary(
            op,
            Box::new(Expr::Reg {
                reg: mem.base,
                bits: 64,
            }),
            Box::new(Expr::Imm(mag)),
        ),
        ty: ValType::U64,
    });
}

pub(super) fn apply_optional_shift(expr: Expr, shift_tok: &str, bits: u8) -> Expr {
    let lower = shift_tok.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("lsl").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                return Expr::Binary(BinOp::Shl, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("lsr").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                let op = if bits == 32 {
                    BinOp::UShr32
                } else {
                    BinOp::UShr64
                };
                return Expr::Binary(op, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("asr").map(str::trim) {
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                let op = if bits == 32 {
                    BinOp::AShr32
                } else {
                    BinOp::AShr64
                };
                return Expr::Binary(op, Box::new(expr), Box::new(Expr::Imm(n)));
            }
        }
    } else if let Some(rest) = lower.strip_prefix("sxtw").map(str::trim) {
        let mut out = Expr::Unary(UnaryOp::Sxt32, Box::new(expr));
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                out = Expr::Binary(BinOp::Shl, Box::new(out), Box::new(Expr::Imm(n)));
            }
        }
        return out;
    } else if let Some(rest) = lower.strip_prefix("uxtw").map(str::trim) {
        let mut out = Expr::Unary(UnaryOp::Zxt32, Box::new(expr));
        if let Some(n) = parse_imm_u64(rest) {
            if n > 0 {
                out = Expr::Binary(BinOp::Shl, Box::new(out), Box::new(Expr::Imm(n)));
            }
        }
        return out;
    }
    expr
}

pub(super) fn parse_lsl_shift(tok: &str) -> Option<u64> {
    let lower = tok.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("lsl")?.trim();
    parse_imm_u64(rest)
}

pub(super) fn clear_adrp_mask(pages: &mut [Option<u64>; 33], mut mask: u32) {
    while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        if bit < 32 {
            pages[bit] = None;
        }
        mask &= mask - 1;
    }
}

/// Clears the known-constant entries for every GPR in `mask`
/// (bit `r` = `xR`); the register's value is unknown from here on.
pub(super) fn clear_imm_mask(imm: &mut [Option<u64>; 32], mut mask: u32) {
    while mask != 0 {
        let bit = mask.trailing_zeros() as usize;
        if bit < 32 {
            imm[bit] = None;
        }
        mask &= mask - 1;
    }
}

pub(super) fn is_frame_noise(insn: &DecodedInsn) -> bool {
    let mn = insn.mnemonic.as_str();
    if let Some((rd, rn, _)) = insn.add_imm_pair {
        if (rd == REG_FP || rd == REG_SP) && rn == REG_SP {
            return true;
        }
    }
    if let Some((rd, rn, _)) = insn.sub_imm_pair {
        if rd == REG_SP && rn == REG_SP {
            return true;
        }
    }
    if matches!(mn, "stp" | "ldp") {
        if let Some(mem) = insn.mem_op {
            if mem.base == REG_SP {
                let lower = insn.operands.to_ascii_lowercase();
                if lower.contains("x29, x30") || lower.contains("fp, lr") {
                    return true;
                }
            }
        }
    }
    // Callee-saved spill stores at entry (`str x21, [sp, #0x38]`,
    // `stp d9, d8, [sp, #0x28]`): frame setup, not program logic.
    // Skipping them keeps pseudo-code free of uninitialized spill
    // values; a later reload still reads the same stack slot.
    if matches!(mn, "stp" | "str") {
        if let Some(mem) = insn.mem_op {
            if mem.is_write && (mem.base == REG_SP || mem.base == REG_FP) {
                let reg_ops: Vec<&str> = split_operands(&insn.operands)
                    .into_iter()
                    .take_while(|t| !t.contains('['))
                    .collect();
                if !reg_ops.is_empty() {
                    let all_callee = if parse_a64_fp_reg(reg_ops[0]).is_some() {
                        reg_ops
                            .iter()
                            .all(|t| matches!(parse_a64_fp_reg(t), Some((r, _)) if (8..=15).contains(&r)))
                    } else {
                        reg_ops
                            .iter()
                            .all(|t| matches!(parse_a64_reg_bits(t), Some((r, _)) if (19..=28).contains(&r)))
                    };
                    if all_callee {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// FP-slot label (`s0`/`d0`/`v0`) to (register, bits); GP labels are
/// handled by `parse_arg_slot_label`.
pub(super) fn parse_fp_slot_label(label: &str) -> Option<(u8, u8)> {
    let t = label.trim().to_ascii_lowercase();
    let (prefix, bits) = match t.chars().next()? {
        's' => ('s', 32u8),
        'd' => ('d', 64u8),
        'v' => ('v', 128u8),
        _ => return None,
    };
    let rest = t.strip_prefix(prefix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = rest.parse().ok()?;
    (n <= 31).then_some((n, bits))
}

pub(super) fn parse_arg_slot_label(label: &str) -> Option<usize> {
    match label.trim().to_ascii_lowercase().as_str() {
        "x0" | "w0" | "r0" | "rdi" => Some(0),
        "x1" | "w1" | "r1" | "rsi" => Some(1),
        "x2" | "w2" | "r2" | "rdx" => Some(2),
        "x3" | "w3" | "r3" | "rcx" => Some(3),
        "x4" | "w4" | "r8" => Some(4),
        "x5" | "w5" | "r9" => Some(5),
        _ => None,
    }
}

pub(super) fn parse_df_arg(idx: u8, s: &str) -> Expr {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        return Expr::StrLit(t[1..t.len() - 1].to_string());
    }
    if let Some(imm) = parse_imm_u64(t) {
        return Expr::Imm(imm);
    }
    if let Some(rest) = t.strip_prefix("arg") {
        if let Ok(n) = rest.parse::<u8>() {
            return Expr::Arg { index: n, bits: 64 };
        }
    }
    // Dataflow pseudo-address descriptors (`(arg0+0x4BC)`, `[arg0]`,
    // `vt(arg0+0x4C0)[0x0]`, `[sp-128]`, `page(0x..)`, `got[0x..]`) are
    // not expressions; emit the register placeholder so versioning
    // substitutes the value actually computed into the register.
    if t.starts_with("(arg")
        || t.starts_with("[arg")
        || t.starts_with("vt(arg")
        || t.starts_with("[sp")
        || t.starts_with("page(")
        || t.starts_with("got[")
    {
        return Expr::Reg { reg: idx, bits: 64 };
    }
    if !t.is_empty()
        && (t.starts_with('&')
            || t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$'))
    {
        return Expr::Raw(t.to_string());
    }
    if !t.is_empty() && t != "?" {
        return Expr::Raw(t.to_string());
    }
    Expr::Reg { reg: idx, bits: 64 }
}

/// Decoder-numbered ARM register (r0..r12, sp=13, lr=14, pc=15) mapped
/// to the IR numbering shared with AArch64 (fp=29, lr=30, sp=31).
pub(super) fn arm_ir_reg(dec: u8) -> u8 {
    match dec {
        11 => REG_FP,
        13 => REG_SP,
        14 => REG_LR,
        n => n,
    }
}

/// `arm_regs_written` (decoder numbering) translated to IR bits.
pub(super) fn arm_written_mask(insn: &DecodedInsn) -> u32 {
    let mut out = 0u32;
    for i in 0..16u8 {
        if insn.arm_regs_written & (1u16 << i) != 0 {
            out |= 1u32 << arm_ir_reg(i);
        }
    }
    out
}

/// Parse an x86 register name to (IR register, bits). Decoder
/// numbering is identity except rsp, which maps to REG_SP.
pub(super) fn parse_x86_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    Some(match t.as_str() {
        "rax" => (0, 64),
        "eax" => (0, 32),
        "ax" => (0, 16),
        "al" | "ah" => (0, 8),
        "rcx" => (1, 64),
        "ecx" => (1, 32),
        "cx" => (1, 16),
        "cl" | "ch" => (1, 8),
        "rdx" => (2, 64),
        "edx" => (2, 32),
        "dx" => (2, 16),
        "dl" | "dh" => (2, 8),
        "rbx" => (3, 64),
        "ebx" => (3, 32),
        "bx" => (3, 16),
        "bl" | "bh" => (3, 8),
        "rsp" => (REG_SP, 64),
        "esp" => (REG_SP, 32),
        "sp" => (REG_SP, 16),
        "spl" => (REG_SP, 8),
        "rbp" => (5, 64),
        "ebp" => (5, 32),
        "bp" => (5, 16),
        "bpl" => (5, 8),
        "rsi" => (6, 64),
        "esi" => (6, 32),
        "si" => (6, 16),
        "sil" => (6, 8),
        "rdi" => (7, 64),
        "edi" => (7, 32),
        "di" => (7, 16),
        "dil" => (7, 8),
        _ => {
            let rest = t.strip_prefix('r')?;
            let (num, bits) = if let Some(n) = rest.strip_suffix('d') {
                (n, 32)
            } else if let Some(n) = rest.strip_suffix('w') {
                (n, 16)
            } else if let Some(n) = rest.strip_suffix('b') {
                (n, 8)
            } else {
                (rest, 64)
            };
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u8 = num.parse().ok()?;
            if !(8..=15).contains(&n) {
                return None;
            }
            (n, bits)
        }
    })
}

/// Parse an x86 FP/SIMD register name (`xmm0`, `ymm3`, `mm1`) to
/// (register, bits).
pub(super) fn parse_x86_fp_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let (num, bits) = if let Some(n) = t.strip_prefix("xmm") {
        (n, 128)
    } else if let Some(n) = t.strip_prefix("ymm") {
        // YMM treated as an F128 var (upper half not modelled).
        (n, 128)
    } else if let Some(n) = t.strip_prefix("mm") {
        (n, 64)
    } else {
        return None;
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = num.parse().ok()?;
    (n <= 31).then_some((n, bits))
}

/// x86 FP operand: FP register read, or the precomputed memory load.
pub(super) fn x86_fp_operand_expr(
    fp_versions: &[Option<u32>; 32],
    tok: &str,
    mem_load: &Option<Expr>,
) -> Option<Expr> {
    if let Some((r, bits)) = parse_x86_fp_reg(tok) {
        return Some(fp_read_expr(fp_versions, r, bits));
    }
    if tok.contains('[') {
        return mem_load.clone();
    }
    None
}

/// x86 operand (register or immediate) to IR expr.
pub(super) fn x86_operand_expr(tok: &str, regs_read: &mut u32) -> Option<Expr> {
    if let Some((r, bits)) = parse_x86_reg(tok) {
        *regs_read |= 1u32 << r;
        return Some(Expr::Reg { reg: r, bits });
    }
    let t = tok.trim().trim_start_matches('#');
    if let Some(neg) = t.strip_prefix('-') {
        if let Some(v) = parse_imm_u64(neg) {
            return Some(Expr::SImm(-(v as i64)));
        }
    }
    parse_imm_u64(t).map(Expr::Imm)
}

/// Translate a decoder x86 register mask (rsp = bit 4) to IR bits
/// (rsp = REG_SP = bit 31).
pub(super) fn x86_ir_mask(m: u32) -> u32 {
    let mut out = m & !(1u32 << 4);
    if m & (1u32 << 4) != 0 {
        out |= 1u32 << REG_SP;
    }
    out
}

pub(super) fn push_assign_bits(stmts: &mut Vec<Stmt>, va: u64, reg: u8, bits: u8, src: Expr, ty: ValType) {
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg { reg, bits },
        src,
        ty,
    });
}

/// x86 condition suffix (`e`, `ne`, `l`, `ae`, ...) to CondCode.
pub(super) fn x86_cond_code(suffix: &str) -> Option<CondCode> {
    Some(match suffix {
        "e" => CondCode::Eq,
        "ne" => CondCode::Ne,
        "l" => CondCode::Lt,
        "ge" => CondCode::Ge,
        "le" => CondCode::Le,
        "g" => CondCode::Gt,
        "a" => CondCode::Hi,
        "ae" => CondCode::Hs,
        "b" => CondCode::Lo,
        "be" => CondCode::Ls,
        "o" => CondCode::Vs,
        "no" => CondCode::Vc,
        "s" => CondCode::Mi,
        "ns" => CondCode::Pl,
        _ => return None,
    })
}

/// ARM VFP register (`s0`..`s31`, `d0`..`d31`, `q0`..`q15`) to
/// (register, bits). `dN` shares the versioning slot of `sN` (its low
/// half in hardware); `qN` maps to slot `2N` with 128 bits.
pub(super) fn parse_arm_fp_reg(tok: &str) -> Option<(u8, u8)> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let (num, bits, scale) = if let Some(n) = t.strip_prefix('s') {
        (n, 32, 1u32)
    } else if let Some(n) = t.strip_prefix('d') {
        (n, 64, 1)
    } else if let Some(n) = t.strip_prefix('q') {
        (n, 128, 2)
    } else {
        return None;
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = num.parse().ok()?;
    let reg = n.checked_mul(scale)?;
    (reg <= 31).then_some((reg as u8, bits))
}

/// MIPS GPR name (`$v0`, `$a1`, `$sp`, ...) to IR register number.
/// `$sp`/`$fp`/`$ra`/`$zero` map to the shared IR constants; the rest
/// use their ABI numbers (so `$s8` and `$fp` would collide, hence the
/// alias table below the numeric ranges).
pub(super) fn parse_mips_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().trim_end_matches(',').trim_start_matches('$');
    let r = match t {
        "zero" => return Some(REG_ZERO),
        "at" => 1,
        "v0" => 2,
        "v1" => 3,
        "a0" => 4,
        "a1" => 5,
        "a2" => 6,
        "a3" => 7,
        "t0" => 8,
        "t1" => 9,
        "t2" => 10,
        "t3" => 11,
        "t4" => 12,
        "t5" => 13,
        "t6" => 14,
        "t7" => 15,
        "s0" => 16,
        "s1" => 17,
        "s2" => 18,
        "s3" => 19,
        "s4" => 20,
        "s5" => 21,
        "s6" => 22,
        "s7" => 23,
        "t8" => 24,
        "t9" => 25,
        "k0" => 26,
        "k1" => 27,
        "gp" => 28,
        "sp" => return Some(REG_SP),
        "fp" | "s8" => return Some(REG_FP),
        "ra" => return Some(REG_LR),
        _ => return None,
    };
    Some(r)
}

/// MIPS FP register (`$f0`..`$f31`) to its FP versioning slot.
pub(super) fn parse_mips_fp_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().trim_end_matches(',').trim_start_matches('$');
    let n = t.strip_prefix('f')?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u8 = n.parse().ok()?;
    (v <= 31).then_some(v)
}

/// MIPS immediate (`12`, `0xc`, `-8`, `-0x10`) to a signed value.
pub(super) fn parse_mips_imm(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_end_matches(',');
    if let Some(neg) = t.strip_prefix('-') {
        return parse_imm_u64(neg).map(|v| -(v as i64));
    }
    parse_imm_u64(t).map(|v| v as i64)
}

/// MIPS memory operand (`0x10($sp)`, `-4($fp)`, `($gp)`) to ParsedMem.
pub(super) fn parse_mips_mem(tok: &str) -> Option<ParsedMem> {
    let open = tok.find('(')?;
    let close = tok.find(')')?;
    if close <= open {
        return None;
    }
    let base = parse_mips_reg(&tok[open + 1..close])?;
    let disp_s = tok[..open].trim();
    let disp = if disp_s.is_empty() {
        0
    } else {
        parse_mips_imm(disp_s)?
    };
    Some(ParsedMem {
        base_reg: base,
        index: None,
        disp,
        scale: 1,
        extend: None,
    })
}

/// MIPS register-or-immediate operand to IR expr.
pub(super) fn mips_operand_expr(
    tok: &str,
    regs_read: &mut u32,
    is64: bool,
) -> Option<Expr> {
    if let Some(r) = parse_mips_reg(tok) {
        if (r as u32) < 32 {
            *regs_read |= 1u32 << r;
        }
        return Some(Expr::Reg {
            reg: r,
            bits: if is64 { 64 } else { 32 },
        });
    }
    parse_mips_imm(tok).map(|v| {
        if v < 0 {
            Expr::SImm(v)
        } else {
            Expr::Imm(v as u64)
        }
    })
}

/// Parse an ARM register name to its IR number (`pc` stays 15).
pub(super) fn parse_arm_reg(tok: &str) -> Option<u8> {
    let t = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    match t.as_str() {
        "sl" => Some(10),
        "fp" => Some(REG_FP),
        "ip" => Some(12),
        "sp" => Some(REG_SP),
        "lr" => Some(REG_LR),
        "pc" => Some(15),
        _ => {
            let rest = t.strip_prefix('r')?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u8 = rest.parse().ok()?;
            if n <= 15 {
                Some(arm_ir_reg(n))
            } else {
                None
            }
        }
    }
}

/// ARM operand to IR expr. `pc` reads fold to `va + 4` (Thumb bias;
/// Android ARM32 is Thumb-2 in practice, A32 mode is off by 4).
pub(super) fn arm_operand_expr(tok: &str, insn: &DecodedInsn, regs_read: &mut u32) -> Option<Expr> {
    if let Some(r) = parse_arm_reg(tok) {
        if r == 15 {
            return Some(Expr::Imm(insn.va.wrapping_add(4)));
        }
        *regs_read |= 1u32 << r;
        return Some(Expr::Reg { reg: r, bits: 32 });
    }
    parse_imm_u64(tok).map(Expr::Imm)
}

/// Apply an ARM operand-2 shift (`lsl #2`, `lsl r3`, `ror #8`, ...).
/// `rrx` and rotate-by-register have no IR form: `None` (asm fallback).
pub(super) fn arm_shifted_expr(
    expr: Expr,
    shift_toks: &[&str],
    insn: &DecodedInsn,
    regs_read: &mut u32,
) -> Option<Expr> {
    let mut out = expr;
    for tok in shift_toks {
        let lower = tok.trim().to_ascii_lowercase();
        if lower.starts_with('#') {
            // Bare rotation operand of a Thumb modified immediate
            // (`add ip, pc, #0, #12`). Only 0 is rotation-invariant
            // under every interpretation; anything else stays asm.
            if matches!(out, Expr::Imm(0)) && parse_imm_u64(&lower).is_some() {
                continue;
            }
            return None;
        }
        let (kind, rest) = match lower.split_once(char::is_whitespace) {
            Some((k, r)) => (k, r.trim()),
            None => (lower.as_str(), ""),
        };
        if kind == "rrx" {
            return None;
        }
        let amt = if let Some(r) = parse_arm_reg(rest) {
            if r == 15 {
                return None;
            }
            *regs_read |= 1u32 << r;
            Expr::Reg { reg: r, bits: 32 }
        } else if let Some(n) = parse_imm_u64(rest) {
            Expr::Imm(n)
        } else {
            return None;
        };
        let op = match kind {
            "lsl" => BinOp::Shl,
            "lsr" => BinOp::UShr32,
            "asr" => BinOp::AShr32,
            _ => return None, // ror: no IR op
        };
        out = Expr::Binary(op, Box::new(out), Box::new(amt));
        let _ = insn;
    }
    Some(out)
}

/// `lsl #n` scale inside a bracket token (`[r0, r1, lsl #2]` -> 4).
pub(super) fn arm_bracket_scale(bracket: &str) -> u64 {
    let lower = bracket.to_ascii_lowercase();
    if let Some(pos) = lower.find("lsl") {
        let rest = &lower[pos + 3..];
        if let Some(n) = parse_imm_u64(rest.trim()) {
            if n < 31 {
                return 1u64 << n;
            }
        }
    }
    1
}

/// Register list of `push {...}` / `pop {...}` (the commas inside the
/// braces were split into separate operand tokens by `split_operands`).
pub(super) fn parse_arm_reglist(ops: &[&str]) -> Option<Vec<u8>> {
    let joined = ops.join(",");
    let inner = joined.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut out = Vec::new();
    for tok in inner.split(',') {
        // `r4-r6` ranges do not appear in Capstone's push/pop text.
        out.push(parse_arm_reg(tok.trim())?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub(super) fn push_assign32(stmts: &mut Vec<Stmt>, va: u64, reg: u8, src: Expr, ty: ValType) {
    stmts.push(Stmt::Assign {
        va,
        dst: LVal::Reg { reg, bits: 32 },
        src,
        ty,
    });
}

pub(super) const ARM_MNEMONIC_BASES: &[&str] = &[
    "ldrsb", "ldrsh", "movw", "movt", "ldrb", "strb", "ldrh", "strh", "ldrd", "strd", "ldrex",
    "strex", "sxtb", "sxth", "uxtb", "uxth", "rev16", "revsh", "rbit", "smull", "umull", "smlal",
    "umlal", "umaal", "mla", "mls", "udiv", "sdiv", "clz", "mrs", "msr", "cmp", "cmn", "tst",
    "teq", "mov", "mvn", "add", "adc", "sub", "sbc", "rsb", "and", "orr", "eor", "bic", "mul",
    "lsl", "lsr", "asr", "ror", "ldr", "str", "push", "pop", "svc", "nop", "bkpt", "rev",
];

/// Split an ARM mnemonic into (base, sets_flags): strips `.w`/`.n`,
/// a condition suffix, and a trailing flag-setting `s`, in any order
/// Capstone emits (`add`, `adds`, `addeq`, `addseq`, ...).
pub(super) fn split_arm_mnemonic(full: &str) -> (String, bool) {
    let m = full
        .strip_suffix(".w")
        .or_else(|| full.strip_suffix(".n"))
        .unwrap_or(full);
    const CONDS: &[&str] = &[
        "eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    for base in ARM_MNEMONIC_BASES {
        if m == *base {
            return (base.to_string(), false);
        }
        if m.strip_suffix('s') == Some(*base) {
            return (base.to_string(), true);
        }
        for c in CONDS {
            if m == format!("{base}{c}") {
                return (base.to_string(), false);
            }
            if m == format!("{base}{c}s") {
                return (base.to_string(), true);
            }
        }
    }
    (m.to_string(), false)
}

pub fn split_operands(operands: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, b) in operands.bytes().enumerate() {
        match b {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth = (depth - 1).max(0),
            b',' if depth == 0 => {
                let part = operands[start..i].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = operands[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}
