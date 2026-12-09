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
    /// 32-bit float, stored as the `f32` bit pattern (`fmov sN, #imm`,
    /// FP spill/reload). Bit patterns (not `f32`) so `AbsVal` stays `Eq`.
    FloatConst32(u32),
    /// 64-bit float, stored as the `f64` bit pattern (`fmov dN, #imm`).
    FloatConst64(u64),
    FieldPtr {
        base_arg: u8,
        off: i64,
    },
    VtableLoad {
        base_arg: u8,
        vptr_off: i64,
        slot_off: i64,
    },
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

/// Abstract spill-stack capacity: the old 16-slot model
/// silently evicted the oldest spill in any function with more than 16
/// live `[sp, #off]` slots. 64 slots covers every function measured on the
/// libUE4.so fixture; an eviction past this bound still sets `stack_evicted`
/// and is reported via `FunctionDataflow::truncated`, never silently dropped.
const ABS_STACK_SLOTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbsState {
    regs: [AbsVal; 32],
    /// FP/SIMD scalar registers s0..s31 / d0..d31 (index = v-register
    /// number). Only float constants are modelled; anything else is
    /// `Unknown`.
    fp_regs: [AbsVal; 32],
    /// Bit i set when `regs[i]` was written since function entry or since
    /// the last call (a "prepared" argument); clear at entry and on call
    /// clobber. A register holding a passthrough `ArgReg` value has its
    /// bit clear, so callers can tell prepared arguments apart from
    /// values merely carried in from the caller.
    prepared_gpr: u32,
    /// Same as `prepared_gpr`, for `fp_regs`.
    prepared_fp: u32,
    /// Bit i set when `regs[i]` was written since function entry or
    /// since the last call, regardless of whether the value is
    /// statically known. Unlike `prepared_gpr`, a write of `Unknown`
    /// (e.g. a load through an unknown base) still sets the bit, so
    /// call-site recording can emit a placeholder slot for arguments
    /// whose exact value the analysis could not determine.
    written_gpr: u32,
    /// FP analogue of `written_gpr`.
    written_fp: u32,
    stack: [(i64, AbsVal); ABS_STACK_SLOTS],
    stack_used: usize,
    /// Set when a `stack_store` had to evict the oldest slot (more than
    /// [`ABS_STACK_SLOTS`] live spill slots): the abstract stack is
    /// incomplete past that point, and the analysis is reported as
    /// `truncated`.
    stack_evicted: bool,
    arm_lo16: [Option<u16>; 16],
}

impl AbsState {
    fn entry(arch: Arch) -> Self {
        let mut s = Self {
            regs: [AbsVal::Unknown; 32],
            fp_regs: [AbsVal::Unknown; 32],
            prepared_gpr: 0,
            prepared_fp: 0,
            written_gpr: 0,
            written_fp: 0,
            stack: [(0, AbsVal::Unknown); ABS_STACK_SLOTS],
            stack_used: 0,
            stack_evicted: false,
            arm_lo16: [None; 16],
        };
        match arch {
            Arch::AArch64 => {
                for (r, slot) in s.regs.iter_mut().enumerate().take(8) {
                    *slot = AbsVal::ArgReg(r as u8);
                }
                s.regs[31] = AbsVal::StackOff(0);
            }
            Arch::Arm => {
                for (r, slot) in s.regs.iter_mut().enumerate().take(4) {
                    *slot = AbsVal::ArgReg(r as u8);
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

    /// Writes a GPR value and maintains its prepared bit: a known value
    /// counts as prepared, `Unknown` clears the bit (the register was
    /// overwritten with an unmodelled value).
    fn set_reg(&mut self, idx: usize, val: AbsVal) {
        if idx >= 32 {
            return;
        }
        self.regs[idx] = val;
        self.written_gpr |= 1u32 << idx;
        if val == AbsVal::Unknown {
            self.prepared_gpr &= !(1u32 << idx);
        } else {
            self.prepared_gpr |= 1u32 << idx;
        }
    }

    /// Overwrites a GPR with `Unknown` and clears its prepared bit.
    fn clear_reg(&mut self, idx: usize) {
        if idx >= 32 {
            return;
        }
        self.regs[idx] = AbsVal::Unknown;
        self.prepared_gpr &= !(1u32 << idx);
        self.written_gpr &= !(1u32 << idx);
    }

    /// Writes an FP register value, maintaining its prepared bit.
    fn set_fp(&mut self, idx: usize, val: AbsVal) {
        if idx >= 32 {
            return;
        }
        self.fp_regs[idx] = val;
        self.written_fp |= 1u32 << idx;
        if val == AbsVal::Unknown {
            self.prepared_fp &= !(1u32 << idx);
        } else {
            self.prepared_fp |= 1u32 << idx;
        }
    }

    /// Overwrites an FP register with `Unknown` and clears its prepared bit.
    fn clear_fp(&mut self, idx: usize) {
        if idx >= 32 {
            return;
        }
        self.fp_regs[idx] = AbsVal::Unknown;
        self.prepared_fp &= !(1u32 << idx);
        self.written_fp &= !(1u32 << idx);
    }

    fn is_prepared(&self, idx: usize) -> bool {
        idx < 32 && (self.prepared_gpr >> idx) & 1 == 1
    }

    fn is_fp_prepared(&self, idx: usize) -> bool {
        idx < 32 && (self.prepared_fp >> idx) & 1 == 1
    }

    fn join_from(&mut self, other: &AbsState) -> bool {
        let mut changed = false;
        for i in 0..32 {
            let joined = self.regs[i].join(other.regs[i]);
            if joined != self.regs[i] {
                self.regs[i] = joined;
                changed = true;
            }
            let joined_fp = self.fp_regs[i].join(other.fp_regs[i]);
            if joined_fp != self.fp_regs[i] {
                self.fp_regs[i] = joined_fp;
                changed = true;
            }
        }
        // "Prepared" only survives a join when the register was prepared
        // on every incoming path.
        let prepared = self.prepared_gpr & other.prepared_gpr;
        if prepared != self.prepared_gpr {
            self.prepared_gpr = prepared;
            changed = true;
        }
        let prepared_fp = self.prepared_fp & other.prepared_fp;
        if prepared_fp != self.prepared_fp {
            self.prepared_fp = prepared_fp;
            changed = true;
        }
        let written = self.written_gpr & other.written_gpr;
        if written != self.written_gpr {
            self.written_gpr = written;
            changed = true;
        }
        let written_fp = self.written_fp & other.written_fp;
        if written_fp != self.written_fp {
            self.written_fp = written_fp;
            changed = true;
        }
        if other.stack_evicted && !self.stack_evicted {
            self.stack_evicted = true;
            changed = true;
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
            self.stack_evicted = true;
        }
    }

    fn stack_load(&self, off: i64) -> AbsVal {
        for &(o, v) in self.stack.iter().take(self.stack_used) {
            if o == off {
                return v;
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
    /// Parallel to `args`: `true` when the argument register was written
    /// since function entry or since the last call ("prepared" by this
    /// function), `false` when the value is merely passed through from
    /// the caller (`argN` with no intervening write).
    pub args_prepared: Vec<bool>,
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
    /// Set when the analysis is known-incomplete: a block hit the
    /// per-block visit cap (`max_visits_per_block`) before its state
    /// converged, or the 64-slot abstract stack evicted a spill slot.
    /// Call sites and struct accesses below may then be missing or
    /// widened to `Unknown`. The session layer surfaces this flag in TSV
    /// so partial results are never mistaken for complete ones.
    pub truncated: bool,
    /// Most abstract spill-stack slots simultaneously live in any block
    /// state of this function (proves the [`ABS_STACK_SLOTS`] bound
    /// against real code).
    pub max_stack_slots: usize,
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
    let mut max_stack_slots = 0usize;
    let max_visits_per_block = 6usize;
    let mut hit_visit_cap = false;
    let mut evicted_any = false;
    // The vtable of the containing class, for resolving `this` virtual
    // calls (`blr`/`br` through the object's own vptr). `None` when the
    // function has no class (free function / `sub_XXX`).
    let this_vtable = vtable_va_for_this(data, elf, &cfg.func_name);
    let arg_vtables = arg_vtables_for_function(data, elf, &cfg.func_name, this_vtable);

    while let Some(bid) = queue.pop_front() {
        if visits[bid] >= max_visits_per_block {
            hit_visit_cap = true;
            continue;
        }
        visits[bid] += 1;
        let Some(mut state) = in_states[bid].clone() else {
            continue;
        };

        let blk = &cfg.blocks[bid];
        for (idx, insn) in blk.insns.iter().enumerate() {
            // The switch `br` is the last instruction of a `SwitchJump`
            // block: it jumps to a case block, it is not a tail call.
            let is_switch_br = blk.tail == BlockTailKind::SwitchJump && idx + 1 == blk.insns.len();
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
                this_vtable,
                &arg_vtables,
                is_switch_br,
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
        if state.stack_evicted {
            evicted_any = true;
        }
        // `stack_used` only grows inside a block, so the block-end state
        // holds that path's high-water mark; taking the max over all
        // visited block-end states is the function's high-water mark.
        if state.stack_used > max_stack_slots {
            max_stack_slots = state.stack_used;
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
        truncated: hit_visit_cap || evicted_any,
        max_stack_slots,
        call_sites: call_map.into_values().collect(),
        struct_accesses: access_map.into_values().collect(),
        return_val,
    }
}

/// The vtable address (`_ZTV...`) of the class a (member) function belongs
/// to, derived from its demangled name (`AMan::AddMoney(int)` -> `AMan`).
/// Used to resolve virtual calls through the object's own vptr: the static
/// type of `this` is the containing class, so its vptr is that class's
/// `_ZTV` (a derived-class object may override the slot, which is why such
/// resolutions are reported as `Resolved`, never `Exact`).
fn vtable_va_for_this(data: &[u8], elf: &ElfBinary, func_name: &str) -> Option<u64> {
    let class = func_name.split("::").next()?;
    if class.is_empty() || class.starts_with("sub_") {
        return None;
    }
    // Cached once-per-binary map over the `_ZTV*` symbols (see
    // `ElfBinary::vtable_va_for_class`); the old linear scan + demangle
    // fallback cost ~28 ms per call for vtable-less classes.
    elf.vtable_va_for_class(data, class)
}

#[allow(clippy::too_many_arguments)]
/// Vtable VA per argument register, for resolving virtual calls on
/// non-`this` parameters (`a2->TakeDamage(...)`) whose class is known
/// from the demangled signature (`ActorEnteredVolume(AActor*)`).
/// Slot 0 is the `this` vtable already computed by the caller; for
/// free functions parameters map directly onto argument registers.
fn arg_vtables_for_function(
    data: &[u8],
    elf: &ElfBinary,
    func_name: &str,
    this_vtable: Option<u64>,
) -> Vec<Option<u64>> {
    let mut out = vec![None; 8];
    out[0] = this_vtable;
    let Some(open) = func_name.find('(') else {
        return out;
    };
    let Some(close) = func_name.rfind(')') else {
        return out;
    };
    if close <= open {
        return out;
    }
    let params_str = &func_name[open + 1..close];
    if params_str.trim().is_empty() || params_str.trim() == "void" {
        return out;
    }
    // Split on top-level commas (angle/paren aware for templates).
    let mut params: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in params_str.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth -= 1,
            ',' if depth == 0 => {
                params.push(params_str[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(params_str[start..].trim().to_string());
    let is_method = func_name[..open].contains("::");
    for (i, p) in params.iter().enumerate() {
        let arg = if is_method { i + 1 } else { i };
        if arg == 0 || arg >= out.len() {
            continue;
        }
        let ty = p
            .trim()
            .trim_start_matches("const ")
            .trim_end_matches(['*', '&'])
            .trim()
            .trim_start_matches("const ")
            .trim_end_matches(['*', '&'])
            .trim();
        // Try the full type text, then strip namespace prefixes.
        let mut cand = ty;
        loop {
            if let Some(z) = elf.vtable_va_for_class(data, cand) {
                out[arg] = Some(z);
                break;
            }
            match cand.rfind("::") {
                Some(pos) => cand = &cand[pos + 2..],
                None => break,
            }
        }
    }
    out
}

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
    this_vtable: Option<u64>,
    arg_vtables: &[Option<u64>],
    is_switch_br: bool,
) -> Option<CallSiteAnalysis>
where
    FStr: Fn(u64) -> Option<&'a StringEntry>,
    FSym: Fn(u64) -> Option<Cow<'a, str>>,
{
    // A direct tail call (`b`/`bl`-less jump outside the function) or an
    // indirect tail call (`br xN` / `b xN`: no branch target, but a target
    // register — ~99% of `br` in this binary). A switch `br` (last insn
    // of a `SwitchJump` block) jumps to a case block, not a callee.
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
            .unwrap_or(false)
            || (insn.branch_target.is_none() && insn.indirect_reg.is_some() && !is_switch_br));

    if insn.is_call || is_tail_call {
        let cs = build_call_site(
            data,
            elf,
            funcs,
            block_id,
            insn,
            state,
            get_str,
            get_sym,
            this_vtable,
            arg_vtables,
        );
        if insn.is_call {
            match elf.arch {
                Arch::AArch64 => {
                    for r in 0..=18 {
                        state.clear_reg(r);
                    }
                    state.clear_reg(30);
                    // AAPCS64 caller-saved FP: s0..s7 / d0..d7 (v0..v7).
                    for r in 0..8 {
                        state.clear_fp(r);
                    }
                }
                Arch::Arm => {
                    for r in [0usize, 1, 2, 3, 12, 14] {
                        state.clear_reg(r);
                    }
                    // VFP caller-saved FP: s0..s15.
                    for r in 0..16 {
                        state.clear_fp(r);
                    }
                }
                Arch::X86_64 => {
                    for r in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
                        state.clear_reg(r);
                    }
                }
                _ => {}
            }
        }
        return Some(cs);
    }

    if let Some((rd, page)) = insn.adrp_reg {
        state.set_reg((rd & 31) as usize, AbsVal::Page(page));
        return None;
    }

    if let Some((rd, rn, imm)) = insn.add_imm_pair {
        let src = state.regs[(rn & 31) as usize];
        state.set_reg(
            (rd & 31) as usize,
            match src {
                AbsVal::Page(p) => AbsVal::Addr((p as i64).wrapping_add(imm) as u64),
                AbsVal::Addr(a) => AbsVal::Addr((a as i64).wrapping_add(imm) as u64),
                AbsVal::Const(c) => AbsVal::Const((c as i64).wrapping_add(imm) as u64),
                AbsVal::StackOff(s) => AbsVal::StackOff(s.wrapping_add(imm)),
                AbsVal::ArgReg(a) => AbsVal::FieldPtr {
                    base_arg: a,
                    off: imm,
                },
                AbsVal::FieldPtr { base_arg, off } => AbsVal::FieldPtr {
                    base_arg,
                    off: off.wrapping_add(imm),
                },
                _ => AbsVal::Unknown,
            },
        );
        return None;
    }

    if let Some((rd, rn, imm)) = insn.sub_imm_pair {
        let src = state.regs[(rn & 31) as usize];
        state.set_reg(
            (rd & 31) as usize,
            match src {
                AbsVal::Const(c) => AbsVal::Const((c as i64).wrapping_sub(imm) as u64),
                AbsVal::StackOff(s) => AbsVal::StackOff(s.wrapping_sub(imm)),
                _ => AbsVal::Unknown,
            },
        );
        return None;
    }

    if let Some((rd, rn)) = insn.mov_pair {
        let v = state.regs[(rn & 31) as usize];
        state.set_reg((rd & 31) as usize, v);
        return None;
    }

    if let Some((rd, val)) = insn.mov_imm {
        state.set_reg(
            (rd & 31) as usize,
            // VA 0 is "mappable" (the first PT_LOAD covers the ELF header
            // page) but is never a real data pointer: `mov rd, #0` /
            // `mov rd, wzr` must stay Const(0), not Addr(0).
            if val != 0 && elf.va_to_offset(val).is_some() {
                AbsVal::Addr(val)
            } else {
                AbsVal::Const(val)
            },
        );
        return None;
    }

    if let Some((rd, width, val)) = insn.fp_mov_imm {
        let v = if width == 4 {
            AbsVal::FloatConst32((val as f32).to_bits())
        } else {
            AbsVal::FloatConst64(val.to_bits())
        };
        state.set_fp((rd & 31) as usize, v);
        return None;
    }

    if let Some((rd, rs)) = insn.fp_mov_pair {
        let v = state.fp_regs[(rs & 31) as usize];
        state.set_fp((rd & 31) as usize, v);
        return None;
    }

    if let Some((rd, rs, width)) = insn.fp_mov_gpr {
        // `fmov sN/dN, wM/xM`: reinterpret the GPR bit pattern as a float
        // when it is a known constant; `wzr`/`xzr` read as 0.0.
        let v = if rs == 31 {
            if width == 4 {
                AbsVal::FloatConst32(0.0f32.to_bits())
            } else {
                AbsVal::FloatConst64(0.0f64.to_bits())
            }
        } else {
            match state.regs[(rs & 31) as usize] {
                AbsVal::Const(c) => {
                    if width == 4 {
                        AbsVal::FloatConst32(c as u32)
                    } else {
                        AbsVal::FloatConst64(c)
                    }
                }
                _ => AbsVal::Unknown,
            }
        };
        state.set_fp((rd & 31) as usize, v);
        return None;
    }

    if elf.arch == Arch::Arm {
        if let Some((rd, pool_va)) = insn.arm_ldr_pc {
            let v = elf
                .va_to_offset(pool_va)
                .and_then(|o| read_u32(data, o, elf.is_le).ok())
                .map(|u| u as u64);
            state.set_reg(
                (rd & 15) as usize,
                match v {
                    Some(x) => AbsVal::Const(x),
                    None => AbsVal::Unknown,
                },
            );
            return None;
        }
        if let Some((rd, lo)) = insn.arm_movw {
            state.arm_lo16[(rd & 15) as usize] = Some(lo);
            state.set_reg((rd & 15) as usize, AbsVal::Const(lo as u64));
            return None;
        }
        if let Some((rd, hi)) = insn.arm_movt {
            if let Some(lo) = state.arm_lo16[(rd & 15) as usize] {
                let full = (((hi as u32) << 16) | (lo as u32)) as u64;
                state.set_reg((rd & 15) as usize, AbsVal::Const(full));
            } else {
                state.set_reg((rd & 15) as usize, AbsVal::Unknown);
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
                state.set_reg((rd & 15) as usize, AbsVal::Addr(pic));
            } else {
                state.set_reg((rd & 15) as usize, AbsVal::Unknown);
            }
            return None;
        }
    }

    if let Some(m) = insn.mem_op {
        // Post-index (`[base], #imm`): the displacement is the writeback
        // amount, not part of the address — the access itself is at
        // [base]. Pre-index (`[base, #imm]!`) and plain offsets use it.
        let eff_disp = if m.writeback && !m.pre_index {
            0
        } else {
            m.disp
        };
        let base_val = state.regs[(m.base & 31) as usize];
        if m.is_write {
            let stored = if m.is_fp {
                m.fp_reg
                    .map(|fr| state.fp_regs[(fr & 31) as usize])
                    .unwrap_or(AbsVal::Unknown)
            } else {
                state.regs[(m.reg & 31) as usize]
            };
            match base_val {
                AbsVal::StackOff(s) => {
                    state.stack_store(s.wrapping_add(eff_disp), stored);
                }
                AbsVal::ArgReg(a) => {
                    access_map.insert(
                        insn.va,
                        StructAccess {
                            site_va: insn.va,
                            base_arg: a,
                            offset: eff_disp,
                            width_bytes: m.width_bytes,
                            is_write: true,
                        },
                    );
                }
                AbsVal::FieldPtr { .. } => {
                    // Chained pointer store: the pointed-to object is
                    // not necessarily `arg` interior, so do not fold
                    // this into a field access on the argument.
                }
                _ => {}
            }
            return None;
        } else {
            let loaded = match base_val {
                AbsVal::StackOff(s) => state.stack_load(s.wrapping_add(eff_disp)),
                AbsVal::Page(p) => {
                    let slot = (p as i64).wrapping_add(eff_disp) as u64;
                    if m.is_fp {
                        read_fp_bits(data, elf, slot, m.width_bytes)
                    } else {
                        resolve_slot_load(data, elf, slot)
                    }
                }
                AbsVal::Addr(a) => {
                    let slot = (a as i64).wrapping_add(eff_disp) as u64;
                    if m.is_fp {
                        read_fp_bits(data, elf, slot, m.width_bytes)
                    } else {
                        resolve_slot_load(data, elf, slot)
                    }
                }
                AbsVal::ArgReg(a) => {
                    access_map.insert(
                        insn.va,
                        StructAccess {
                            site_va: insn.va,
                            base_arg: a,
                            offset: eff_disp,
                            width_bytes: m.width_bytes,
                            is_write: false,
                        },
                    );
                    AbsVal::FieldPtr {
                        base_arg: a,
                        off: eff_disp,
                    }
                }
                AbsVal::FieldPtr { base_arg, off } => {
                    if eff_disp == 0 {
                        // Dereferencing the pointed-to object at offset 0
                        // loads its vptr (UE4 objects carry the vptr
                        // first): the value IS the vtable pointer.
                        AbsVal::VtableLoad {
                            base_arg,
                            vptr_off: off,
                            slot_off: 0,
                        }
                    } else if off == 0 {
                        // This FieldPtr IS `this`'s vptr (loaded from
                        // [arg] at offset 0), so [vptr + off] is a
                        // vtable slot.
                        AbsVal::VtableLoad {
                            base_arg,
                            vptr_off: 0,
                            slot_off: eff_disp,
                        }
                    } else {
                        // An ordinary nested field load: keep walking the
                        // field chain (for later vtable resolution) but
                        // do not record a StructAccess on the argument —
                        // the loaded pointer usually denotes a different
                        // object, so arg+off+disp would be a wrong field.
                        AbsVal::FieldPtr {
                            base_arg,
                            off: off.wrapping_add(eff_disp),
                        }
                    }
                }
                AbsVal::VtableLoad {
                    base_arg,
                    vptr_off,
                    slot_off: _,
                } => {
                    // Loading a slot out of a vtable yields the slot's
                    // function pointer (same vtable, new slot).
                    AbsVal::VtableLoad {
                        base_arg,
                        vptr_off,
                        slot_off: eff_disp,
                    }
                }
                _ => AbsVal::Unknown,
            };
            if m.is_fp {
                // Keep the float typing: a float spilled to the stack and
                // reloaded, raw bits from a known address, or a bit-cast
                // of a known constant. Anything else is unknown.
                let val = match loaded {
                    AbsVal::FloatConst32(_) | AbsVal::FloatConst64(_) => loaded,
                    AbsVal::Const(c) => {
                        if m.width_bytes == 4 {
                            AbsVal::FloatConst32(c as u32)
                        } else {
                            AbsVal::FloatConst64(c)
                        }
                    }
                    _ => AbsVal::Unknown,
                };
                if let Some(fr) = m.fp_reg {
                    state.set_fp((fr & 31) as usize, val);
                }
                return None;
            }
            if (m.reg as usize) < 31 {
                state.set_reg(m.reg as usize, loaded);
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
                state.clear_reg(b);
            }
            w &= w - 1;
        }
        // FP arithmetic writes a float result we do not model: invalidate
        // the destination FP register instead of leaving a stale value
        // behind for a later call to report as an argument.
        if let Some(fp) = fp_arith_dest(insn) {
            state.clear_fp(fp);
        }
    } else if elf.arch == Arch::Arm {
        let mut w = insn.arm_regs_written;
        while w != 0 {
            let b = w.trailing_zeros() as usize;
            if b < 15 {
                state.clear_reg(b);
            }
            w &= w - 1;
        }
    }

    None
}

/// Destination FP register of an unhandled FP-arithmetic instruction
/// (`fadd s0,...`, `fcvt d2,...`,...), parsed from the operand string.
/// `fcmp`/`fccmp` write no register and are excluded, as is `fmov`
/// (handled structurally above). Used to invalidate stale float values.
fn fp_arith_dest(insn: &DecodedInsn) -> Option<usize> {
    const FP_WRITERS: &[&str] = &[
        "fadd", "fsub", "fmul", "fdiv", "fneg", "fabs", "fcvt", "fcvtzs", "fcvtzu", "fcvtns",
        "fcvtnu", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fcvtas", "fcvtau", "scvtf", "ucvtf",
        "fcsel", "fmadd", "fmsub", "fnmadd", "fnmsub", "fmax", "fmin", "fmaxnm", "fminnm",
        "frinta", "frinti", "frintm", "frintn", "frintp", "frintx", "frintz", "fsqrt", "frecpe",
        "frsqrte", "frecps", "frsqrts", "fmov",
    ];
    if !FP_WRITERS.contains(&insn.mnemonic.as_str()) {
        return None;
    }
    let first = insn.operands.split(',').next()?.trim();
    let num = first
        .strip_prefix('s')
        .or_else(|| first.strip_prefix('d'))
        .or_else(|| first.strip_prefix('q'))
        .or_else(|| first.strip_prefix('h'))
        .or_else(|| first.strip_prefix('b'))?;
    num.parse::<usize>().ok()
}

/// Raw float bits at a known file address (for `ldr sN/dN` from a resolved
/// address): the value is the float stored there, not a pointer, so it must
/// not go through `resolve_slot_load`.
fn read_fp_bits(data: &[u8], elf: &ElfBinary, slot_va: u64, width_bytes: u8) -> AbsVal {
    let Some(off) = elf.va_to_offset(slot_va) else {
        return AbsVal::Unknown;
    };
    if width_bytes == 4 {
        read_u32(data, off, elf.is_le)
            .map(AbsVal::FloatConst32)
            .unwrap_or(AbsVal::Unknown)
    } else {
        read_u64(data, off, elf.is_le)
            .map(AbsVal::FloatConst64)
            .unwrap_or(AbsVal::Unknown)
    }
}

fn resolve_slot_load(data: &[u8], elf: &ElfBinary, slot_va: u64) -> AbsVal {
    if elf.lookup_got_import(data, slot_va).is_some() {
        return AbsVal::GotLoad(slot_va);
    }
    // `.data.rel.ro` slots read as 0 in the file: the real pointer is the
    // `R_AARCH64_RELATIVE` addend, so consult the relocation table BEFORE
    // reading raw bytes (a raw 0 used to end the chain here).
    if let Some(v) = elf.relocs(data).relocated_value(slot_va) {
        if elf.va_to_offset(v).is_some() {
            return AbsVal::Addr(v);
        }
        return AbsVal::Const(v);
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
/// GP argument-register count implied by a demangled callee label:
/// parameter count plus `this` for methods. `None` when the label
/// carries no parseable signature (hex address, heuristic label).
fn demangled_param_cap(label: &str) -> Option<usize> {
    let open = label.find('(')?;
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in label[open..].char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let inner = label[open + 1..close].trim();
    let mut count = 0usize;
    if !inner.is_empty() && inner != "void" {
        let mut d = 0i32;
        count = 1;
        for c in inner.chars() {
            match c {
                '<' | '(' => d += 1,
                '>' | ')' => d -= 1,
                ',' if d == 0 => count += 1,
                _ => {}
            }
        }
    }
    if label[..open].contains("::") {
        count += 1;
    }
    Some(count)
}

fn build_call_site<'a, FStr, FSym>(
    data: &[u8],
    elf: &ElfBinary,
    funcs: &[FunctionEntry],
    block_id: usize,
    insn: &DecodedInsn,
    state: &AbsState,
    get_str: &FStr,
    get_sym: &FSym,
    this_vtable: Option<u64>,
    arg_vtables: &[Option<u64>],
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
            (
                Some(lit),
                format!("[0x{lit:X}]"),
                true,
                Confidence::Heuristic,
            )
        }
    } else if let Some(reg_idx) = insn.indirect_reg {
        let v = state.regs[(reg_idx & 31) as usize];
        match v {
            AbsVal::GotLoad(slot) => {
                if let Some(imp) = elf.lookup_got_import(data, slot) {
                    let dem = demangle_raw_with_scratch(&imp, &mut scratch);
                    (Some(slot), format!("{dem}@got"), true, Confidence::Resolved)
                } else {
                    (
                        Some(slot),
                        format!("got[0x{slot:X}]"),
                        true,
                        Confidence::Heuristic,
                    )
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
                // A virtual call through an object's own vptr: the
                // object's static type is either the containing class
                // (`this`) or a parameter class from the demangled
                // signature, so the vptr is that class's `_ZTV` and the
                // slot resolves through the RELATIVE relocations (whose
                // addends are the only copy of the values — the raw
                // `.data.rel.ro` qwords are 0).
                let zvt = if vptr_off == 0 {
                    if base_arg == 0 {
                        this_vtable
                    } else {
                        arg_vtables.get(base_arg as usize).copied().flatten()
                    }
                } else {
                    None
                };
                let resolved = zvt.and_then(|zvt| {
                    // `_ZTV` symbols point at the vtable header
                    // (offset-to-top + RTTI, 0x10 bytes); object
                    // vptrs address the first function slot, and
                    // `slot_off` is measured from the vptr.
                    let slot_va = zvt.wrapping_add(slot_off as u64).wrapping_add(0x10);
                    elf.relocs(data).relocated_value(slot_va)
                });
                if let Some(target) = resolved {
                    let lbl = resolve_va_name(data, elf, funcs, get_str, get_sym, target)
                        .unwrap_or_else(|| format!("0x{target:X}"));
                    (Some(target), lbl, true, Confidence::Resolved)
                } else {
                    let lbl = if vptr_off == 0 {
                        format!("vcall arg{base_arg}->vtable[+0x{slot_off:X}]")
                    } else {
                        format!("vcall (arg{base_arg}+0x{vptr_off:X})->vtable[+0x{slot_off:X}]")
                    };
                    (None, lbl, true, Confidence::Heuristic)
                }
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
        Arch::AArch64 => &[0, 1, 2, 3, 4, 5, 6, 7],
        Arch::Arm => &[0, 1, 2, 3],
        Arch::X86_64 => &[7, 6, 2, 1, 8, 9],
        _ => &[],
    };
    let mut args = Vec::new();
    let mut args_prepared = Vec::new();
    for (slot_i, &r) in arg_regs.iter().enumerate() {
        // The register holding an indirect call target is the callee
        // address, not an argument.
        if insn.indirect_reg == Some(r) {
            continue;
        }
        let val = state.regs[r as usize];
        if val != AbsVal::Unknown {
            let txt = format_abs_val(data, elf, funcs, get_str, get_sym, val);
            let rname = arg_reg_label(elf.arch, slot_i, r);
            args.push(format!("{rname}={txt}"));
            args_prepared.push(state.is_prepared(r as usize));
        } else if state.written_gpr & (1u32 << r) != 0 {
            // Written by this function but not statically known (e.g.
            // loaded in both arms of a branch with different values):
            // still emit the slot so the register flow into the call
            // survives lifting instead of dropping the argument.
            let rname = arg_reg_label(elf.arch, slot_i, r);
            args.push(format!("{rname}=?"));
            args_prepared.push(true);
        }
    }
    // Cap recorded GP arguments at the callee's demangled parameter
    // count: entry-passthrough values in registers beyond the
    // signature are not arguments, and recording them inflates the
    // caller's inferred parameter list.
    if target_va.is_some() {
        if let Some(cap) = demangled_param_cap(&target_label) {
            args.truncate(cap);
            args_prepared.truncate(cap);
        }
    }
    if elf.arch == Arch::AArch64 {
        for i in 0..8u8 {
            let val = state.fp_regs[i as usize];
            if val != AbsVal::Unknown {
                let txt = format_abs_val(data, elf, funcs, get_str, get_sym, val);
                let rname = match val {
                    AbsVal::FloatConst32(_) => format!("s{i}"),
                    AbsVal::FloatConst64(_) => format!("d{i}"),
                    _ => format!("v{i}"),
                };
                args.push(format!("{rname}={txt}"));
                args_prepared.push(state.is_fp_prepared(i as usize));
            } else if state.written_fp & (1u32 << i) != 0 {
                // Written by this function but not statically known:
                // emit a placeholder slot (see the GPR analogue).
                args.push(format!("s{i}=?"));
                args_prepared.push(true);
            }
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
        args_prepared,
    }
}

fn arg_reg_label(arch: Arch, arg_pos: usize, reg_idx: u8) -> &'static str {
    match arch {
        Arch::AArch64 => match reg_idx {
            0 => "x0",
            1 => "x1",
            2 => "x2",
            3 => "x3",
            4 => "x4",
            5 => "x5",
            6 => "x6",
            7 => "x7",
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
            4 => "r8",
            5 => "r9",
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
    // VA 0 is the null pointer / the ELF header page (the first PT_LOAD
    // covers it, so it looks "mappable"): it is never a real symbol,
    // string, or function, and resolving it follows the header bytes as
    // a bogus pointer (e.g. Const(0) once formatted as "strtod").
    if va == 0 {
        return None;
    }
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

/// Formats a float argument value: integral values keep one decimal so
/// they still read as floats (`1.0`, not `1`).
fn format_float(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 9_007_199_254_740_992.0 {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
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
        AbsVal::FloatConst32(bits) => format_float(f32::from_bits(bits) as f64),
        AbsVal::FloatConst64(bits) => format_float(f64::from_bits(bits)),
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
            |va| {
                strings
                    .binary_search_by_key(&va, |s| s.va)
                    .ok()
                    .map(|i| &strings[i])
            },
            |_| None,
        );

        assert_eq!(df.call_sites.len(), 1);
        let cs = &df.call_sites[0];
        assert!(cs.is_indirect);
        assert!(
            cs.target_label.contains("vtable[+0x48]"),
            "got {}",
            cs.target_label
        );
        assert!(
            cs.args.iter().any(|a| a == "x0=arg0"),
            "args: {:?}",
            cs.args
        );
        assert!(
            cs.args.iter().any(|a| a == "x1=\"hello_vcall\""),
            "args: {:?}",
            cs.args
        );
        assert!(cs.args.iter().any(|a| a == "x2=7"), "args: {:?}", cs.args);
        assert_eq!(df.struct_accesses.len(), 1);
        assert_eq!(df.struct_accesses[0].base_arg, 0);
        assert_eq!(df.struct_accesses[0].offset, 0);
        assert!(!df.truncated, "small synthetic function must not truncate");
    }

    /// The fixture, parsed with real layer-1 functions.
    /// Returns `None` (and skips the test) when the fixture is absent.
    fn fixture() -> Option<(Vec<u8>, ElfBinary, Vec<FunctionEntry>)> {
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        let Ok(data) = std::fs::read(path) else {
            eprintln!("skipping: fixture {path} not present");
            return None;
        };
        let elf = ElfBinary::parse(&data).expect("parse libUE4.so");
        let funcs = crate::analysis::functions::discover_layer1_functions(&elf);
        Some((data, elf, funcs))
    }

    /// Runs the full cfg + dataflow pipeline on the fixture for one
    /// function. Strings/symbols come from the real ELF (demangled).
    fn analyze_fixture(target_va: u64) -> Option<FunctionDataflow> {
        let (data, elf, funcs) = fixture()?;
        let cfg = crate::analysis::cfg::build_function_cfg(&data, &elf, &funcs, target_va);
        let strings = crate::analysis::strings::scan_strings(&data, &elf);
        let df = analyze_function_dataflow(
            &data,
            &elf,
            &funcs,
            &cfg,
            |va| {
                strings
                    .binary_search_by_key(&va, |s| s.va)
                    .ok()
                    .map(|i| &strings[i])
            },
            |va| {
                elf.symbols.iter().find(|s| s.va == va).map(|s| {
                    let raw = elf.sym_raw_bytes(&data, s);
                    let raw_str = std::str::from_utf8(raw).unwrap_or("");
                    Cow::Owned(
                        demangle_raw_with_scratch(raw_str, &mut DemangleScratch::default())
                            .into_owned(),
                    )
                })
            },
        );
        Some(df)
    }

    #[test]
    fn resolves_slot_load_from_relative_reloc() {
        // _ZTV4AMan+0x208 (0x6e27210) lives in.data.rel.ro: the raw file
        // bytes there are 0, so only the RELATIVE reloc yields the real
        // value 0x2fa4e28 (UObject::GetConfigOverridePlatform() const).
        let Some((data, elf, _funcs)) = fixture() else {
            return;
        };
        assert_eq!(
            resolve_slot_load(&data, &elf, 0x6e27210),
            AbsVal::Addr(0x2fa4e28)
        );
    }

    #[test]
    fn resolves_add_money_vtable_slot_to_real_function() {
        // AMan::AddMoney (0x334d700): `ldr x8, [x19]; ldr x20, [x8, #520];
        // bl FindFunctionChecked; blr x20` — the blr must resolve through
        // this's vtable (class AMan) to ProcessEvent. `slot_off` is
        // measured from the object vptr, i.e. _ZTV + 0x10 (header) + 520;
        // in the bench libUE4 that slot holds AActor::ProcessEvent
        // (0x45cda24), verified with the slot_check example.
        let Some(df) = analyze_fixture(0x334d700) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x334d738)
            .expect("blr x20 call site at 0x334d738");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x45cda24), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("ProcessEvent"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
    }

    #[test]
    fn resolves_three_level_field_ptr_chains_in_buy_ammo_pistol() {
        // UHUDWidget::BuyAmmoPistol (0x32bb088): two chains that must
        // survive the FieldPtr -> FieldPtr -> VtableLoad steps.
        // (a) ldr x8, [x20] / ldr x8, [x8, #328] / blr x8
        // (b) ldr x8, [x19, #648] / ldr x0, [x8, #1880] / ldr x8, [x0] /
        //     ldr x8, [x8, #1656] / blr x8
        let Some(df) = analyze_fixture(0x32bb088) else {
            return;
        };
        let cs_a = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x32bb0e0)
            .expect("blr x8 call site at 0x32bb0e0");
        assert!(cs_a.is_indirect, "cs_a: {:?}", cs_a);
        assert!(
            cs_a.target_label.contains("vtable[+0x148]"),
            "label: {}",
            cs_a.target_label
        );
        let cs_b = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x32bb170)
            .expect("blr x8 call site at 0x32bb170");
        assert!(cs_b.is_indirect, "cs_b: {:?}", cs_b);
        assert!(
            cs_b.target_label.contains("vtable[+0x678]"),
            "label: {}",
            cs_b.target_label
        );
    }

    #[test]
    fn records_br_tail_calls_as_call_sites() {
        // QueueWork (0x31a0b54): `br x1` at 0x31a0b68 after
        // `ldr x1, [x8, #16]` through this's vptr. The slot is
        // vptr-relative, so it reads _ZTV + 0x10 (header) + 0x10,
        // which holds FRunnable::Stop in the bench libUE4
        // (FImgMediaSchedulerThread vtable: Init/Run/Stop/Exit).
        let Some(df) = analyze_fixture(0x31a0b54) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x31a0b68)
            .expect("br x1 call site at 0x31a0b68");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x301e1f0), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("FRunnable::Stop"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
        // BeginPickupWeapon (0x3357968): the vtable pointer is spilled to
        // [sp, #8] across a call and reloaded into x3 before `br x3`.
        // The slot resolves through AMyPlayerController's own vtable to
        // the real function, so the label is the resolved name, not the
        // heuristic `vtable[+0x208]` form.
        let Some(df) = analyze_fixture(0x3357968) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x33579ac)
            .expect("br x3 call site at 0x33579ac");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, Some(0x45cda24), "cs: {:?}", cs);
        assert!(
            cs.target_label.contains("ProcessEvent"),
            "label: {}",
            cs.target_label
        );
        assert_eq!(cs.confidence, Confidence::Resolved);
        // PauseRendering (0x2f7beb4): the chain goes through a.bss object
        // whose runtime value is statically unknowable, so the site must
        // exist as an indirect `br` with no resolved target.
        let Some(df) = analyze_fixture(0x2f7beb4) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x2f7bf4c)
            .expect("br x1 call site at 0x2f7bf4c");
        assert_eq!(cs.mnemonic, "br");
        assert!(cs.is_indirect, "cs: {:?}", cs);
        assert_eq!(cs.target_va, None, "cs: {:?}", cs);
    }

    #[test]
    fn reports_x4_and_float_call_args() {
        // TransitionResource (0x3399ec8): ImagePipelineBarrier at
        // 0x3399fac takes x4 = [sp+8] (written after the previous call).
        // The dataflow's StackOff is relative to the *entry* SP, and the
        // prologue does `sub sp, sp, #0x60`, so current sp+8 is entry
        // sp-88 — the same address, expressed in entry-SP terms.
        let Some(df) = analyze_fixture(0x3399ec8) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x3399fac)
            .expect("call site at 0x3399fac");
        assert!(
            cs.args.iter().any(|a| a == "x0=(arg1+0x40)"),
            "args: {:?}",
            cs.args
        );
        assert!(
            cs.args.iter().any(|a| a == "x1=(arg2+0x10)"),
            "args: {:?}",
            cs.args
        );
        assert!(cs.args.iter().any(|a| a == "x2=0"), "args: {:?}", cs.args);
        assert!(
            cs.args.iter().any(|a| a == "x3=arg3"),
            "args: {:?}",
            cs.args
        );
        let x4 = cs.args.iter().position(|a| a == "x4=[sp-88]");
        assert!(x4.is_some(), "args: {:?}", cs.args);
        assert!(
            cs.args_prepared[x4.unwrap()],
            "prepared: {:?}",
            cs.args_prepared
        );
        // PlayWeaponAnimation3p (0x331aae4): the tail-call `b 0x32cda48`
        // at 0x331aaf8 passes `fmov s0, #1.0`; x1 is a passthrough arg.
        let Some(df) = analyze_fixture(0x331aae4) else {
            return;
        };
        let cs = df
            .call_sites
            .iter()
            .find(|c| c.site_va == 0x331aaf8)
            .expect("call site at 0x331aaf8");
        let s0 = cs.args.iter().position(|a| a == "s0=1.0");
        assert!(s0.is_some(), "args: {:?}", cs.args);
        assert!(
            cs.args_prepared[s0.unwrap()],
            "prepared: {:?}",
            cs.args_prepared
        );
        let x1 = cs.args.iter().position(|a| a == "x1=arg1");
        assert!(x1.is_some(), "args: {:?}", cs.args);
        assert!(
            !cs.args_prepared[x1.unwrap()],
            "x1 is passthrough, prepared: {:?}",
            cs.args_prepared
        );
    }

    /// Minimal synthetic AArch64 ELF: the given words as `.text` at 0x1000.
    fn make_a64_elf(words: &[u32]) -> (Vec<u8>, ElfBinary, Vec<FunctionEntry>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let elf = ElfBinary {
            is_64: true,
            is_le: true,
            arch: Arch::AArch64,
            e_type: 3,
            entry_va: 0x1000,
            stripped: true,
            segments: vec![],
            sections: vec![SectionInfo {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 6,
                addr: 0x1000,
                offset: 0,
                size: bytes.len() as u64,
                entsize: 0,
                link: 0,
            }],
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
            size: bytes.len() as u64,
            sym_idx: crate::analysis::functions::SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        (bytes, elf, funcs)
    }

    #[test]
    fn const_zero_formats_as_zero_not_a_bogus_string() {
        // Regression: Const(0) used to resolve VA 0 (the ELF header page,
        // which looks "mappable") as a pointer and format as whatever
        // string the header bytes landed on ("strtod").
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let s = format_abs_val(&data, &elf, &funcs, &|_| None, &|_| None, AbsVal::Const(0));
        assert_eq!(s, "0");
    }

    #[test]
    fn marks_truncated_on_stack_eviction() {
        // 65 distinct stack stores overflow the 64-slot spill model
        // (the old 16-slot bound evicted at 17 stores).
        let mut words = Vec::with_capacity(66);
        for i in 0..65u32 {
            // str x0, [sp, #(i*8)]: 0xF9000000 | ((i) << 10) | (31 << 5)
            words.push(0xF900_0000u32 | (i << 10) | (31 << 5));
        }
        words.push(0xD65F_03C0); // ret
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = crate::analysis::cfg::build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        assert!(
            df.truncated,
            "65 stack stores must overflow the spill model"
        );
    }

    #[test]
    fn sixty_four_stack_stores_do_not_truncate() {
        // The 64-slot bound itself must hold without eviction.
        let mut words = Vec::with_capacity(65);
        for i in 0..64u32 {
            words.push(0xF900_0000u32 | (i << 10) | (31 << 5));
        }
        words.push(0xD65F_03C0); // ret
        let (bytes, elf, funcs) = make_a64_elf(&words);
        let cfg = crate::analysis::cfg::build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        assert!(!df.truncated, "64 stack stores must fit the spill model");
        assert_eq!(df.max_stack_slots, 64);
    }

    #[test]
    fn measures_max_stack_slots_on_fixture() {
        // Prove the 64-slot bound against real code. Run
        // cfg + dataflow over a spread sample of libUE4.so
        // layer-1 functions plus the big example functions, and
        // record the high-water mark of simultaneously live spill slots.
        // The bound is safe only if no sampled function evicts (i.e. the
        // max stays below the capacity with headroom to spare).
        let Some((data, elf, funcs)) = fixture() else {
            return;
        };
        let strings = crate::analysis::strings::scan_strings(&data, &elf);
        let get_str = |va: u64| {
            strings
                .binary_search_by_key(&va, |s| s.va)
                .ok()
                .map(|i| &strings[i])
        };
        let get_sym = |va: u64| {
            elf.symbols.iter().find(|s| s.va == va).map(|s| {
                let raw = elf.sym_raw_bytes(&data, s);
                let raw_str = std::str::from_utf8(raw).unwrap_or("");
                Cow::Owned(
                    demangle_raw_with_scratch(raw_str, &mut DemangleScratch::default())
                        .into_owned(),
                )
            })
        };
        // Spread sample: every 113th layer-1 function (covers the whole
        // file) + the example functions, which are among the largest.
        let mut sample: Vec<u64> = funcs.iter().step_by(113).take(250).map(|f| f.va).collect();
        for va in [0x331aa94u64, 0x334d700, 0x32bb088, 0x3399ec8, 0x331aae4] {
            sample.push(va);
        }
        let mut max_seen = 0usize;
        let mut worst_va = 0u64;
        let mut visit_cap_truncated = 0usize;
        for va in &sample {
            let cfg = crate::analysis::cfg::build_function_cfg(&data, &elf, &funcs, *va);
            let df = analyze_function_dataflow(&data, &elf, &funcs, &cfg, get_str, get_sym);
            if df.max_stack_slots > max_seen {
                max_seen = df.max_stack_slots;
                worst_va = *va;
            }
            if df.truncated {
                // `truncated` also covers the per-block visit cap:
                // with max_seen below the capacity no sampled function
                // evicted a spill slot, so any truncation here is the
                // visit cap, not the stack.
                visit_cap_truncated += 1;
            }
        }
        eprintln!(
            "max live spill slots over {} fixture functions: {} (worst 0x{:X}); truncated (visit cap): {}",
            sample.len(),
            max_seen,
            worst_va,
            visit_cap_truncated
        );
        assert!(
            max_seen < ABS_STACK_SLOTS,
            "sampled max {max_seen} leaves no headroom under the {ABS_STACK_SLOTS}-slot bound"
        );
    }
}
