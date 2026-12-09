use super::*;

#[inline]
pub(super) fn norm_target(elf: &ElfBinary, va: u64) -> u64 {
    if elf.arch == Arch::Arm {
        va & !1
    } else {
        va
    }
}

pub(super) fn is_call_noreturn(
    pub(super) data: &[u8],
    pub(super) elf: &ElfBinary,
    pub(super) funcs: &[FunctionEntry],
    pub(super) dec: &DecodedInsn,
) -> bool {
    let mut candidate_name: Option<String> = None;
    if let Some(bt) = dec.branch_target {
        if let Some(plt) = elf.plt_by_va.get(&bt) {
            candidate_name = Some(plt.clone());
        } else if let Some(f) = find_containing_function(funcs, bt).filter(|f| f.va == bt) {
            let mut scratch = DemangleScratch::default();
            candidate_name = Some(f.display_name(data, elf, &mut scratch));
        }
    } else if let Some(lit) = dec.literal_va {
        if let Some(got) = elf.lookup_got_import(data, lit) {
            candidate_name = Some(got.into_owned());
        }
    }
    let Some(raw) = candidate_name else {
        return false;
    };
    let clean = raw
        .strip_suffix("@plt")
        .or_else(|| raw.strip_suffix("@got"))
        .unwrap_or(&raw);
    // Demangled C++ names carry namespaces and argument lists
    // (`FDebug::AssertFailed(char const*,...)`), so exact matching never
    // fires for them; strip the argument list first, then match the
    // remaining qualified name exactly or by stable substring.
    let base = clean.split('(').next().unwrap_or(clean);
    matches!(
        base,
        "abort"
            | "__assert"
            | "__assert2"
            | "__assert_fail"
            | "__cxa_throw"
            | "__cxa_rethrow"
            | "_Unwind_Resume"
            | "__stack_chk_fail"
            | "exit"
            | "_exit"
            | "_Exit"
            | "__android_log_assert"
            | "FDebug::AssertFailed"
            | "_ZSt9terminatev"
    ) || base.contains("AssertFailed")
        || base.starts_with("FDebug::AssertFailed")
        || base.contains("__android_log_assert")
        || base.contains("__cxa_throw")
        || base.contains("__cxa_rethrow")
        || base.contains("__builtin_trap")
        || base.contains("_Unwind_Resume")
        || base.contains("__stack_chk_fail")
        || base.starts_with("std::__throw_")
        || base.ends_with("::terminate")
        || base == "terminate"
}

/// Straight-line AArch64 register tracker shared by the switch resolver
/// and the `br` tail-call resolver: folds ADRP+ADD / ADR / `mov` imm /
/// `mov` reg into per-register resolved addresses (`addr`) and constants
/// (`konst`). Any other write clears both slots for that register, so a
/// value only survives while the register is provably untouched.
pub(super) fn track_a64_reg(
    pub(super) addr: &mut [Option<u64>; 32],
    pub(super) konst: &mut [Option<u64>; 32],
    pub(super) insn: &DecodedInsn,
    pub(super) elf: &ElfBinary,
) {
    let mut written = insn.a64_regs_written;
    if let Some((rd, page)) = insn.adrp_reg {
        addr[(rd & 31) as usize] = Some(page);
        konst[(rd & 31) as usize] = None;
        written &= !(1u32 << rd);
    } else if let Some((rd, rn, imm)) = insn.add_imm_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni].map(|p| (p as i64).wrapping_add(imm) as u64);
        konst[rdi] = konst[rni].map(|c| (c as i64).wrapping_add(imm) as u64);
        written &= !(1u32 << rd);
    } else if let Some((rd, rn, imm)) = insn.sub_imm_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni].map(|p| (p as i64).wrapping_sub(imm) as u64);
        konst[rdi] = konst[rni].map(|c| (c as i64).wrapping_sub(imm) as u64);
        written &= !(1u32 << rd);
    } else if let Some((rd, rn)) = insn.mov_pair {
        let (rdi, rni) = ((rd & 31) as usize, (rn & 31) as usize);
        addr[rdi] = addr[rni];
        konst[rdi] = konst[rni];
        written &= !(1u32 << rd);
    } else if let Some((rd, v)) = insn.mov_imm {
        let rdi = (rd & 31) as usize;
        addr[rdi] = if elf.va_to_offset(v).is_some() {
            Some(v)
        } else {
            None
        };
        konst[rdi] = Some(v);
        written &= !(1u32 << rd);
    }
    while written != 0 {
        let b = written.trailing_zeros() as usize;
        if b < 32 {
            addr[b] = None;
            konst[b] = None;
        }
        written &= written - 1;
    }
}

/// Parses an AArch64 GPR token (`x0`..`x30`, `w0`..`w30`) from an operand
/// string; `None` for the zero register, `sp`, and unparsable tokens.
pub(super) fn parse_a64_gpr_token(tok: &str) -> Option<u8> {
    let t = tok.trim();
    let num = t.strip_prefix('x').or_else(|| t.strip_prefix('w'))?;
    if num.is_empty() {
        return None;
    }
    let n: u8 = num.parse().ok()?;
    if n > 30 {
        None
    } else {
        Some(n)
    }
}

/// `and xD, xS, #0xffffffff` (and the 64-bit `#0xffffffffffffffff` form)
/// is a plain 32-bit copy of xS into xD — the pattern the Tick switch uses
/// (`and x8, x21, #0xffffffff`). Returns (dst, src) for such a copy.
pub(super) fn and_copy_pair(insn: &DecodedInsn) -> Option<(u8, u8)> {
    if insn.mnemonic != "and" {
        return None;
    }
    let mut parts = insn.operands.split(',');
    let rd = parse_a64_gpr_token(parts.next()?)?;
    let rn = parse_a64_gpr_token(parts.next()?)?;
    let mask = parts.next()?.trim().strip_prefix('#')?;
    let mask_val = mask
        .strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())?;
    if mask_val == 0xffff_ffff || mask_val == 0xffff_ffff_ffff_ffff {
        Some((rd, rn))
    } else {
        None
    }
}

/// Follows `mov` / `and`-mask copies from `start`, returning the chain of
/// registers that may hold the same switch index (innermost first).
/// Bounded so a copy cycle can never loop forever.
pub(super) fn alias_chain(copy_src: &[Option<u8>; 32], start: u8) -> Vec<u8> {
    let mut chain = vec![start & 31];
    let mut cur = start & 31;
    for _ in 0..4 {
        match copy_src[cur as usize] {
            Some(src) if !chain.contains(&src) => {
                chain.push(src);
                cur = src;
            }
            _ => break,
        }
    }
    chain
}

/// An indexed table load seen by the switch scan, with the table base live
/// at the load and the alias chain of its index register snapshotted there.
pub(super) struct IndexedLoad {
    pub(super) base: u8,
    pub(super) base_addr: Option<u64>,
    pub(super) chain: Vec<u8>,
    pub(super) width: u8,
}

/// A register-offset `add` (`add rd, rn, rm, <ext> #shift`) seen by the
/// switch scan, with the base address live at the `add` and the alias
/// chain of its index register snapshotted there.
pub(super) struct RegAdd {
    pub(super) rd: u8,
    pub(super) base_addr: Option<u64>,
    pub(super) chain: Vec<u8>,
    pub(super) shift: u32,
}

