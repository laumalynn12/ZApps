use super::*;

/// Base of the lift-minted SSA `Var` ids for FP/SIMD registers.
/// `prop` mints its own ids from 1 upward, so this high range can never
/// collide; `compact_var_ids` later remaps every id to a dense range
/// while preserving the `ty` recorded on the defining statement.
pub const FP_VAR_BASE: u32 = 0x1000_0000;

/// One fresh SSA id per (instruction, register) pair: `va` is unique per
/// instruction in a function and `reg` distinguishes the two halves of
/// an `ldp`/`stp` pair. Within one `decompile()` call no two FP
/// definitions share an id, which is what `prop`'s single-def inlining
/// and DSE rely on.
pub fn fp_var_id(va: u64, reg: u8) -> u32 {
    FP_VAR_BASE.wrapping_add((va as u32).wrapping_mul(33).wrapping_add(reg as u32))
}

pub fn is_fp_var_id(id: u32) -> bool {
    (FP_VAR_BASE..STACK_VAR_BASE).contains(&id)
}

/// Physical FP register (`0..=31`) a lift-minted FP `Var` id stands
/// for, or `None` for any other id. Inverse of `fp_var_id`: the id is
/// `BASE + va*33 + reg` with `reg < 33`, so `reg == (id - BASE) % 33`.
pub fn fp_var_reg(id: u32) -> Option<u8> {
    if !is_fp_var_id(id) {
        return None;
    }
    let reg = (id - FP_VAR_BASE) % 33;
    if reg <= 31 {
        Some(reg as u8)
    } else {
        None
    }
}

/// Base of the stable stack-slot `Var` ids (`stack_0x<off>`). A stack
/// slot is a function-wide named local, not an SSA version: every
/// spill/reload of `[sp, #off]` in the function shares one id, so the
/// slot survives `prop` unchanged (no renaming, no inlining, no DSE)
/// and prints as one local. Disjoint from `FP_VAR_BASE`.
pub const STACK_VAR_BASE: u32 = 0x2000_0000;

/// Stable id for the stack slot at `[sp, #off]` (`0 <= off <= 0xffff`),
/// or `None` for out-of-range / negative offsets (those keep the old
/// `sp + off` memory form).
pub fn stack_var_id(off: i64) -> Option<u32> {
    if (0..=0xffff).contains(&off) {
        Some(STACK_VAR_BASE.wrapping_add(off as u32))
    } else {
        None
    }
}

pub fn is_stack_var_id(id: u32) -> bool {
    (STACK_VAR_BASE..0x3000_0000).contains(&id)
}

/// Offset of a stack-slot `Var` id, or `None` for any other id.
pub fn stack_var_off(id: u32) -> Option<i64> {
    if is_stack_var_id(id) {
        Some((id - STACK_VAR_BASE) as i64)
    } else {
        None
    }
}

/// Canonical name for a `Var` id: `stack_0x<off>` for a stack slot,
/// `v<id>` otherwise (used by the printer for both declarations and
/// uses so a slot has exactly one spelling everywhere).
pub fn var_name(id: u32) -> String {
    match stack_var_off(id) {
        Some(off) => format!("stack_0x{off:x}"),
        None => format!("v{id}"),
    }
}

/// Parses a bare FP/SIMD register name (`s0`/`d12`/`q3`/`h0`/`b31`)
/// as `(reg, bits)`; anything else (float literals, `cond_…`, …) is `None`.
pub fn parse_fp_reg_name(s: &str) -> Option<(u8, u8)> {
    let t = s.trim();
    let b = t.as_bytes();
    if b.len() < 2 || b.len() > 3 {
        return None;
    }
    let bits = match b[0] {
        b's' => 32u8,
        b'd' => 64u8,
        b'q' => 128u8,
        b'h' => 16u8,
        b'b' => 8u8,
        _ => return None,
    };
    if !b[1..].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u8 = t[1..].parse().ok()?;
    if n <= 31 {
        Some((n, bits))
    } else {
        None
    }
}

pub fn mark_ptr_base_arg(expr: &Expr, usage: &mut [ArgUsage; 8]) {
    match expr {
        Expr::Arg { index, .. } if (*index as usize) < 8 => {
            usage[*index as usize].used_as_ptr = true;
            usage[*index as usize].read_64 = true;
        }
        Expr::Binary(BinOp::Add | BinOp::Sub, a, b) => {
            if matches!(a.as_ref(), Expr::Arg { .. }) {
                mark_ptr_base_arg(a, usage);
            } else if matches!(b.as_ref(), Expr::Arg { .. }) {
                mark_ptr_base_arg(b, usage);
            } else {
                mark_ptr_base_arg(a, usage);
            }
        }
        _ => {}
    }
}

