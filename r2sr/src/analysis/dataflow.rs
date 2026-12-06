//! Cross-block abstract dataflow engine over lazy CFGs (`FunctionCfg`).
//! Recovers indirect call targets (GOT / vtable / function pointers), ABI call arguments,
//! and incoming-pointer struct field accesses without mutating `open()` speed.

use crate::analysis::cfg::{BlockTailKind, FunctionCfg};
use crate::analysis::functions::{find_containing_function, FunctionEntry};
use crate::analysis::strings::StringEntry;
use crate::analysis::xrefs::describe_data_target_with;
use crate::arch::DecodedInsn;
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::{demangle_raw_with_scratch, read_u32, read_u64, Arch, ElfBinary};
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Exact,
    Resolved,
    Heuristic,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Exact => "EXACT",
            Confidence::Resolved => "RESOLVED",
            Confidence::Heuristic => "HEURISTIC",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsVal {
    Unknown,
    Const(u64),
    Page(u64),
    Addr(u64),
    GotLoad(u64),
    StackOff(i64),
    ArgReg(u8),
    FieldPtr { base_arg: u8, off: i64 },
    VtableLoad { base_arg: u8, vptr_off: i64, slot_off: i64 },
}

impl AbsVal {
    fn join(self, other: AbsVal) -> AbsVal {
        if self == other {
            self
        } else {
            AbsVal::Unknown
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbsState {
    regs: [AbsVal; 32],
    stack: [(i64, AbsVal); 16],
    stack_used: usize,
    arm_lo16: [Option<u16>; 16],
}

impl AbsState {
    fn entry(arch: Arch) -> Self {
        let mut s = Self {
            regs: [AbsVal::Unknown; 32],
            stack: [(0, AbsVal::Unknown); 16],
            stack_used: 0,
            arm_lo16: [None; 16],
        };
        match arch {
            Arch::AArch64 => {
                for r in 0..8 {
                    s.regs[r] = AbsVal::ArgReg(r as u8);
                }
                s.regs[31] = AbsVal::StackOff(0);
            }
            Arch::Arm => {
                for r in 0..4 {
                    s.regs[r] = AbsVal::ArgReg(r as u8);
                }
                s.regs[13] = AbsVal::StackOff(0);
            }
            Arch::X86_64 => {
                // SysV ABI: RDI(7), RSI(6), RDX(2), RCX(1), R8(8), R9(9)
                for (arg_idx, &reg_idx) in [7u8, 6, 2, 1, 8, 9].iter().enumerate() {
                    s.regs[reg_idx as usize] = AbsVal::ArgReg(arg_idx as u8);
                }
                s.regs[4] = AbsVal::StackOff(0);
            }
            _ => {}
        }
        s
    }

    fn join_from(&mut self, other: &AbsState) -> bool {
        let mut changed = false;
        for i in 0..32 {
            let joined = self.regs[i].join(other.regs[i]);
            if joined != self.regs[i] {
                self.regs[i] = joined;
                changed = true;
            }
        }
        for i in 0..self.stack_used {
            let (off, val) = self.stack[i];
            let other_val = other.stack_load(off);
            let joined = val.join(other_val);
            if joined != val {
                self.stack[i].1 = joined;
                changed = true;
            }
        }
        for i in 0..16 {
            if self.arm_lo16[i] != other.arm_lo16[i] && self.arm_lo16[i].is_some() {
                self.arm_lo16[i] = None;
                changed = true;
            }
        }
        changed
    }

    fn stack_store(&mut self, off: i64, val: AbsVal) {
        for i in 0..self.stack_used {
            if self.stack[i].0 == off {
                self.stack[i].1 = val;
                return;
            }
        }
        if self.stack_used < self.stack.len() {
            self.stack[self.stack_used] = (off, val);
            self.stack_used += 1;
        } else {
            self.stack.copy_within(1.., 0);
            self.stack[self.stack.len() - 1] = (off, val);
        }
    }

    fn stack_load(&self, off: i64) -> AbsVal {
        for i in 0..self.stack_used {
            if self.stack[i].0 == off {
                return self.stack[i].1;
            }
        }
        AbsVal::Unknown
    }
}

#[derive(Debug, Clone)]
pub struct CallSiteAnalysis {
    pub site_va: u64,
    pub block_id: usize,
    pub mnemonic: String,
    pub target_va: Option<u64>,
    pub target_label: String,
    pub is_indirect: bool,
    pub confidence: Confidence,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructAccess {
    pub site_va: u64,
    pub base_arg: u8,
    pub offset: i64,
    pub width_bytes: u8,
    pub is_write: bool,
}

#[derive(Debug, Clone)]
pub struct FunctionDataflow {
    pub func_name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub block_count: usize,
    pub edge_count: usize,
    pub switch_tables: usize,
    pub call_sites: Vec<CallSiteAnalysis>,
    pub struct_accesses: Vec<StructAccess>,
    pub return_val: Option<String>,
}

pub fn analyze_function_dataflow<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    cfg: &FunctionCfg,
    get_str: FStr,
    get_sym: FSym,
) -> FunctionDataflow
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let n_blocks = cfg.blocks.len();
    let mut in_states: Vec<Option<AbsState>> = vec![None; n_blocks];
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut visits = vec![0usize; n_blocks];

    if n_blocks > 0 {
        in_states[0] = Some(AbsState::entry(elf.arch));
        queue.push_back(0);
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n_blocks];
    for e in &cfg.edges {
        if let Some(tb) = e.to_block {
            if !succs[e.from_block].contains(&tb) {
                succs[e.from_block].push(tb);
            }
        }
    }

    let mut call_map: BTreeMap<u64, CallSiteAnalysis> = BTreeMap::new();
    let mut access_map: BTreeMap<u64, StructAccess> = BTreeMap::new();
    let mut ret_vals: Vec<AbsVal> = Vec::new();
    let max_visits_per_block = 6usize;

    while let Some(bid) = queue.pop_front() {
        if visits[bid] >= max_visits_per_block {
            continue;
        }
        visits[bid] += 1;
        let Some(mut state) = in_states[bid].clone() else {
            continue;
        };

        let blk = &cfg.blocks[bid];
        for insn in &blk.insns {
            let calls_here = step_instruction(
                data,
                elf,
                funcs,
                blk.id,
                insn,
                &mut state,
                &get_str,
                &get_sym,
                &mut access_map,
            );
            if let Some(cs) = calls_here {
                call_map.insert(cs.site_va, cs);
            }
            if insn.is_ret {
                let r_idx = match elf.arch {
                    Arch::AArch64 | Arch::Arm | Arch::X86_64 | Arch::X86 => 0,
                    _ => 0,
                };
                if state.regs[r_idx] != AbsVal::Unknown {
                    ret_vals.push(state.regs[r_idx]);
                }
            }
        }

        for &sb in &succs[bid] {
            match &mut in_states[sb] {
                None => {
                    in_states[sb] = Some(state.clone());
                    queue.push_back(sb);
                }
                Some(existing) => {
                    if existing.join_from(&state) {
                        queue.push_back(sb);
                    }
                }
            }
        }
    }

    let return_val = if ret_vals.is_empty() {
        None
    } else {
        let mut first = ret_vals[0];
        for &rv in &ret_vals[1..] {
            first = first.join(rv);
        }
        if first == AbsVal::Unknown {
            None
        } else {
            Some(format_abs_val(data, elf, funcs, &get_str, &get_sym, first))
        }
    };

    FunctionDataflow {
        func_name: cfg.func_name.clone(),
        start_va: cfg.start_va,
        end_va: cfg.end_va,
        block_count: cfg.blocks.len(),
        edge_count: cfg.edges.len(),
        switch_tables: cfg.switch_tables,
        call_sites: call_map.into_values().collect(),
        struct_accesses: access_map.into_values().collect(),
        return_val,
    }
}

#[allow(clippy::too_many_arguments)]
fn step_instruction<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    block_id: usize,
    insn: &DecodedInsn,
    state: &mut AbsState,
    get_str: &FStr,
    get_sym: &FSym,
    access_map: &mut BTreeMap<u64, StructAccess>,
) -> Option<CallSiteAnalysis>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let is_tail_call = insn.is_jump
        && !insn.is_call
        && !insn.is_ret
        && !insn.is_cond_branch
        && (insn
            .branch_target
            .map(|bt| {
                let norm = if elf.arch == Arch::Arm { bt & !1 } else { bt };
                find_containing_function(funcs, insn.va)
                    .map(|f| norm < f.va || norm >= f.va.saturating_add(f.size.max(4)))
                    .unwrap_or(true)
            })
            .unwrap_or(false));

    if insn.is_call || is_tail_call {
        let cs = build_call_site(data, elf, funcs, block_id, insn, state, get_str, get_sym);
        if insn.is_call {
            match elf.arch {
                Arch::AArch64 => {
                    for r in 0..=18 {
                        state.regs[r] = AbsVal::Unknown;
                    }
                    state.regs[30] = AbsVal::Unknown;
                }
                Arch::Arm => {
                    for r in [0usize, 1, 2, 3, 12, 14] {
                        state.regs[r] = AbsVal::Unknown;
                    }
                }
                Arch::X86_64 => {
                    for r in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
                        state.regs[r] = AbsVal::Unknown;
                    }
                }
                _ => {}
            }
        }
        return Some(cs);
    }

    if let Some((rd, page)) = insn.adrp_reg {
        state.regs[(rd & 31) as usize] = AbsVal::Page(page);
        return None;
    }

    if let Some((rd, rn, imm)) = insn.add_imm_pair {
        let src = state.regs[(rn & 31) as usize];
        state.regs[(rd & 31) as usize] = match src {
            AbsVal::Page(p) => AbsVal::Addr((p as i64).wrapping_add(imm) as u64),
            AbsVal::Addr(a) => AbsVal::Addr((a as i64).wrapping_add(imm) as u64),
            AbsVal::Const(c) => AbsVal::Const((c as i64).wrapping_add(imm) as u64),
            AbsVal::StackOff(s) => AbsVal::StackOff(s.wrapping_add(imm)),
            AbsVal::ArgReg(a) => AbsVal::FieldPtr { base_arg: a, off: imm },
            AbsVal::FieldPtr { base_arg, off } => AbsVal::FieldPtr {
                base_arg,
                off: off.wrapping_add(imm),
            },
            _ => AbsVal::Unknown,
        };
        return None;
    }

    if let Some((rd, rn, imm)) = insn.sub_imm_pair {
        let src = state.regs[(rn & 31) as usize];
        state.regs[(rd & 31) as usize] = match src {
            AbsVal::Const(c) => AbsVal::Const((c as i64).wrapping_sub(imm) as u64),
            AbsVal::StackOff(s) => AbsVal::StackOff(s.wrapping_sub(imm)),
            _ => AbsVal::Unknown,
        };
        return None;
    }

    if let Some((rd, rn)) = insn.mov_pair {
        state.regs[(rd & 31) as usize] = state.regs[(rn & 31) as usize];
        return None;
    }

    if let Some((rd, val)) = insn.mov_imm {
        state.regs[(rd & 31) as usize] = if elf.va_to_offset(val).is_some() {
            AbsVal::Addr(val)
        } else {
            AbsVal::Const(val)
        };
        return None;
    }

    if elf.arch == Arch::Arm {
        if let Some((rd, pool_va)) = insn.arm_ldr_pc {
            let v = elf
                .va_to_offset(pool_va)
                .and_then(|o| read_u32(data, o, elf.is_le).ok())
                .map(|u| u as u64);
            state.regs[(rd & 15) as usize] = match v {
                Some(x) => AbsVal::Const(x),
                None => AbsVal::Unknown,
            };
            return None;
        }
        if let Some((rd, lo)) = insn.arm_movw {
            state.arm_lo16[(rd & 15) as usize] = Some(lo);
            state.regs[(rd & 15) as usize] = AbsVal::Const(lo as u64);
            return None;
        }
        if let Some((rd, hi)) = insn.arm_movt {
            if let Some(lo) = state.arm_lo16[(rd & 15) as usize] {
                let full = (((hi as u32) << 16) | (lo as u32)) as u64;
                state.regs[(rd & 15) as usize] = AbsVal::Const(full);
            } else {
                state.regs[(rd & 15) as usize] = AbsVal::Unknown;
            }
            return None;
        }
        if let Some((rd, rs)) = insn.arm_add_pc {
            if let AbsVal::Const(c) = state.regs[(rs & 15) as usize] {
                let pc_base = if insn.len == 2 {
                    insn.va.wrapping_add(4)
                } else {
                    insn.va.wrapping_add(8)
                };
                let pic = (pc_base as i64).wrapping_add(c as i32 as i64) as u64 & 0xFFFF_FFFF;
                state.regs[(rd & 15) as usize] = AbsVal::Addr(pic);
            } else {
                state.regs[(rd & 15) as usize] = AbsVal::Unknown;
            }
            return None;
        }
    }

    if let Some(m) = insn.mem_op {
        let base_val = state.regs[(m.base & 31) as usize];
        if m.is_write {
            match base_val {
                AbsVal::StackOff(s) => {
                    let stored = state.regs[(m.reg & 31) as usize];
                    state.stack_store(s.wrapping_add(m.disp), stored);
                }
                AbsVal::ArgReg(a) => {
                    access_map.insert(
                        insn.va,
                        StructAccess {
                            site_va: insn.va,
                            base_arg: a,
                            offset: m.disp,
                            width_bytes: m.width_bytes,
                            is_write: true,
                        },
                    );
                }
                AbsVal::FieldPtr { base_arg, off } => {
                    access_map.insert(
                        insn.va,
                        StructAccess {
                            site_va: insn.va,
                            base_arg,
                            offset: off.wrapping_add(m.disp),
                            width_bytes: m.width_bytes,
                            is_write: true,
                        },
                    );
                }
                _ => {}
            }
            return None;
        } else {
            let loaded = match base_val {
                AbsVal::StackOff(s) => state.stack_load(s.wrapping_add(m.disp)),
                AbsVal::Page(p) => {
                    let slot = (p as i64).wrapping_add(m.disp) as u64;
                    resolve_slot_load(data, elf, slot)
                }
                AbsVal::Addr(a) => {
                    let slot = (a as i64).wrapping_add(m.disp) as u64;
                    resolve_slot_load(data, elf, slot)
                }
                AbsVal::ArgReg(a) => {
                    access_map.insert(
                        insn.va,
                        StructAccess {
                            site_va: insn.va,
                            base_arg: a,
                            offset: m.disp,
                            width_bytes: m.width_bytes,
                            is_write: false,
                        },
                    );
                    AbsVal::FieldPtr {
                        base_arg: a,
                        off: m.disp,
                    }
                }
                AbsVal::FieldPtr { base_arg, off } => AbsVal::VtableLoad {
                    base_arg,
                    vptr_off: off,
                    slot_off: m.disp,
                },
                _ => AbsVal::Unknown,
            };
            if (m.reg as usize) < 31 {
                state.regs[m.reg as usize] = loaded;
            }
            return None;
        }
    }

    // Clobber any unhandled written GPRs so stale values never survive overwrites.
    if elf.arch == Arch::AArch64 {
        let mut w = insn.a64_regs_written;
        while w != 0 {
            let b = w.trailing_zeros() as usize;
            if b < 31 {
                state.regs[b] = AbsVal::Unknown;
            }
            w &= w - 1;
        }
    } else if elf.arch == Arch::Arm {
        let mut w = insn.arm_regs_written;
        while w != 0 {
            let b = w.trailing_zeros() as usize;
            if b < 15 {
                state.regs[b] = AbsVal::Unknown;
            }
            w &= w - 1;
        }
    }

    None
}

fn resolve_slot_load(data: &[u8], elf: &ElfBinary, slot_va: u64) -> AbsVal {
    if elf.lookup_got_import(data, slot_va).is_some() {
        return AbsVal::GotLoad(slot_va);
    }
    if let Some(off) = elf.va_to_offset(slot_va) {
        let ptr = if elf.is_64 {
            read_u64(data, off, elf.is_le).unwrap_or(0)
        } else {
            read_u32(data, off, elf.is_le).unwrap_or(0) as u64
        };
        if ptr != 0 && elf.va_to_offset(ptr).is_some() {
            return AbsVal::Addr(ptr);
        }
    }
    AbsVal::Unknown
}

#[allow(clippy::too_many_arguments)]
fn build_call_site<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    block_id: usize,
    insn: &DecodedInsn,
    state: &AbsState,
    get_str: &FStr,
    get_sym: &FSym,
) -> CallSiteAnalysis
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    let mut scratch = DemangleScratch::default();
    let (target_va, target_label, is_indirect, confidence) = if let Some(bt) = insn.branch_target {
        let norm = if elf.arch == Arch::Arm { bt & !1 } else { bt };
        let lbl = get_sym(norm)
            .map(|s| s.into_owned())
            .or_else(|| elf.plt_by_va.get(&bt).cloned())
            .or_else(|| elf.plt_by_va.get(&norm).cloned())
            .or_else(|| {
                find_containing_function(funcs, norm)
                    .filter(|f| f.va == norm)
                    .map(|f| f.display_name(data, elf, &mut scratch))
            })
            .unwrap_or_else(|| format!("sub_{norm:X}"));
        (Some(bt), lbl, false, Confidence::Exact)
    } else if let Some(lit) = insn.literal_va {
        if let Some(imp) = elf.lookup_got_import(data, lit) {
            let dem = demangle_raw_with_scratch(&imp, &mut scratch);
            (Some(lit), format!("{dem}@got"), true, Confidence::Resolved)
        } else {
            (Some(lit), format!("[0x{lit:X}]"), true, Confidence::Heuristic)
        }
    } else if let Some(reg_idx) = insn.indirect_reg {
        let v = state.regs[(reg_idx & 31) as usize];
        match v {
            AbsVal::GotLoad(slot) => {
                if let Some(imp) = elf.lookup_got_import(data, slot) {
                    let dem = demangle_raw_with_scratch(&imp, &mut scratch);
                    (Some(slot), format!("{dem}@got"), true, Confidence::Resolved)
                } else {
                    (Some(slot), format!("got[0x{slot:X}]"), true, Confidence::Heuristic)
                }
            }
            AbsVal::Addr(va) => {
                let lbl = resolve_va_name(data, elf, funcs, get_str, get_sym, va)
                    .unwrap_or_else(|| format!("0x{va:X}"));
                (Some(va), lbl, true, Confidence::Resolved)
            }
            AbsVal::VtableLoad {
                base_arg,
                vptr_off,
                slot_off,
            } => {
                let lbl = if vptr_off == 0 {
                    format!("vcall arg{base_arg}->vtable[+0x{slot_off:X}]")
                } else {
                    format!("vcall (arg{base_arg}+0x{vptr_off:X})->vtable[+0x{slot_off:X}]")
                };
                (None, lbl, true, Confidence::Heuristic)
            }
            AbsVal::FieldPtr { base_arg, off } => (
                None,
                format!("fptr(arg{base_arg}+0x{off:X})"),
                true,
                Confidence::Heuristic,
            ),
            AbsVal::ArgReg(a) => (None, format!("arg{a}()"), true, Confidence::Heuristic),
            _ => (
                None,
                format!("indirect({})", insn.operands),
                true,
                Confidence::Heuristic,
            ),
        }
    } else {
        (
            None,
            format!("indirect({})", insn.operands),
            true,
            Confidence::Heuristic,
        )
    };

    let arg_regs: &[u8] = match elf.arch {
        Arch::AArch64 | Arch::Arm => &[0, 1, 2, 3],
        Arch::X86_64 => &[7, 6, 2, 1],
        _ => &[],
    };
    let mut args = Vec::new();
    for (slot_i, &r) in arg_regs.iter().enumerate() {
        let val = state.regs[r as usize];
        if val != AbsVal::Unknown {
            let txt = format_abs_val(data, elf, funcs, get_str, get_sym, val);
            let rname = arg_reg_label(elf.arch, slot_i, r);
            args.push(format!("{rname}={txt}"));
        }
    }

    CallSiteAnalysis {
        site_va: insn.va,
        block_id,
        mnemonic: insn.mnemonic.clone(),
        target_va,
        target_label,
        is_indirect,
        confidence,
        args,
    }
}

fn arg_reg_label(arch: Arch, arg_pos: usize, reg_idx: u8) -> &'static str {
    match arch {
        Arch::AArch64 => match reg_idx {
            0 => "x0",
            1 => "x1",
            2 => "x2",
            3 => "x3",
            _ => "xn",
        },
        Arch::Arm => match reg_idx {
            0 => "r0",
            1 => "r1",
            2 => "r2",
            3 => "r3",
            _ => "rn",
        },
        Arch::X86_64 => match arg_pos {
            0 => "rdi",
            1 => "rsi",
            2 => "rdx",
            3 => "rcx",
            _ => "reg",
        },
        _ => "arg",
    }
}

fn resolve_va_name<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: &FStr,
    get_sym: &FSym,
    va: u64,
) -> Option<String>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    if let Some(desc) = describe_data_target_with(data, elf, get_str, get_sym, va) {
        return Some(desc);
    }
    let norm = if elf.arch == Arch::Arm { va & !1 } else { va };
    find_containing_function(funcs, norm)
        .filter(|f| f.va == norm)
        .map(|f| {
            let mut scratch = DemangleScratch::default();
            f.display_name(data, elf, &mut scratch)
        })
}

fn format_abs_val<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    get_str: &FStr,
    get_sym: &FSym,
    val: AbsVal,
) -> String
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    match val {
        AbsVal::Unknown => "?".to_string(),
        AbsVal::Const(c) => {
            if let Some(lbl) = resolve_va_name(data, elf, funcs, get_str, get_sym, c) {
                lbl
            } else if c <= 1024 {
                format!("{c}")
            } else {
                format!("0x{c:X}")
            }
        }
        AbsVal::Page(p) => format!("page(0x{p:X})"),
        AbsVal::Addr(va) => resolve_va_name(data, elf, funcs, get_str, get_sym, va)
            .unwrap_or_else(|| format!("0x{va:X}")),
        AbsVal::GotLoad(slot) => elf
            .lookup_got_import(data, slot)
            .map(|s| format!("{s}@got"))
            .unwrap_or_else(|| format!("got[0x{slot:X}]")),
        AbsVal::StackOff(s) => format!("[sp{s:+}]"),
        AbsVal::ArgReg(a) => format!("arg{a}"),
        AbsVal::FieldPtr { base_arg, off } => {
            if off == 0 {
                format!("[arg{base_arg}]")
            } else {
                format!("(arg{base_arg}+0x{off:X})")
            }
        }
        AbsVal::VtableLoad {
            base_arg,
            vptr_off,
            slot_off,
        } => format!("vt(arg{base_arg}+{vptr_off:#X})[{slot_off:#X}]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::cfg::build_function_cfg;
    use crate::analysis::functions::FunctionSource;
    use crate::analysis::strings::scan_strings;
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn resolves_indirect_vtable_call_got_and_args() {
        // ELF64 AArch64 layout:
        // .text @ 0x1000..0x1040 (off 0..64):
        //   0x1000: ldr x8, [x0]            -> F9400008 (vptr of arg0)
        //   0x1004: ldr x9, [x8, #0x48]     -> F9402509 (vtable slot +0x48)
        //   0x1008: adrp x1, +0x2000 (->3000) -> 90000001 | (2<<29) => 0xD0000001? wait imm=+2 -> immlo=2(bits30:29=10)=>0xD0000001?
        // Actually use ADRP imm=+2: immlo = 2 (0b10 -> bits 30:29 = 10 => 0x8000_0000 | 0x4000_0000 = 0xD000_0000)!
        //   0x100C: add x1, x1, #0x10       -> 91004021 (x1 = 0x3010 = "hello_vcall")
        //   0x1010: mov w2, #7              -> 528000E2
        //   0x1014: blr x9                  -> D63F0120 (vtable[+0x48], x0=arg0, x1="hello_vcall", x2=7)
        //   0x1018: ret                     -> D65F03C0
        // .rodata @ 0x3000 (off 0x100, size 64):
        //   0x3010 (off 0x110): b"hello_vcall\0"
        let mut bytes = vec![0u8; 512];
        let code: [u32; 7] = [
            0xF940_0008,
            0xF940_2509,
            0xD000_0001, // adrp x1, +2 pages (0x1008 -> 0x3000)
            0x9100_4021, // add x1, x1, #0x10 -> 0x3010
            0x5280_00E2, // mov w2, #7
            0xD63F_0120, // blr x9
            0xD65F_03C0, // ret
        ];
        for (i, w) in code.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes[0x110..0x11C].copy_from_slice(b"hello_vcall\0");

        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![
                SectionInfo {
                    name: ".text".to_string(),
                    sh_type: 1,
                    flags: 6,
                    addr: 0x1000,
                    offset: 0,
                    size: 28,
                    entsize: 0,
                    link: 0,
                },
                SectionInfo {
                    name: ".rodata".to_string(),
                    sh_type: 1,
                    flags: 2,
                    addr: 0x3000,
                    offset: 0x100,
                    size: 64,
                    entsize: 1,
                    link: 0,
                },
            ],
            symbols: vec![],
            plt_by_va: HashMap::new(),
            unwind_funcs: vec![],
            init_funcs: vec![],
            arm_map: vec![],
            file_len: bytes.len(),
            relocs_by_target: RelocTable::default(),
            owned_sym_names: vec![],
            lazy: Default::default(),
        };
        let funcs = vec![FunctionEntry {
            va: 0x1000,
            size: 28,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let strings = scan_strings(&bytes, &elf);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(
            &bytes,
            &elf,
            &funcs,
            &cfg,
            |va| strings.binary_search_by_key(&va, |s| s.va).ok().map(|i| &strings[i]),
            |_| None,
        );

        assert_eq!(df.call_sites.len(), 1);
        let cs = &df.call_sites[0];
        assert!(cs.is_indirect);
        assert!(cs.target_label.contains("vtable[+0x48]"), "got {}", cs.target_label);
        assert!(cs.args.iter().any(|a| a == "x0=arg0"), "args: {:?}", cs.args);
        assert!(cs.args.iter().any(|a| a == "x1=\"hello_vcall\""), "args: {:?}", cs.args);
        assert!(cs.args.iter().any(|a| a == "x2=7"), "args: {:?}", cs.args);
        assert_eq!(df.struct_accesses.len(), 1);
        assert_eq!(df.struct_accesses[0].base_arg, 0);
        assert_eq!(df.struct_accesses[0].offset, 0);
    }
}
