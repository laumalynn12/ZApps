use super::*;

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
    pub(super) fn join(self, other: AbsVal) -> AbsVal {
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
pub(super) const ABS_STACK_SLOTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AbsState {
    pub(super) regs: [AbsVal; 32],
    /// FP/SIMD scalar registers s0..s31 / d0..d31 (index = v-register
    /// number). Only float constants are modelled; anything else is
    /// `Unknown`.
    pub(super) fp_regs: [AbsVal; 32],
    /// Bit i set when `regs[i]` was written since function entry or since
    /// the last call (a "prepared" argument); clear at entry and on call
    /// clobber. A register holding a passthrough `ArgReg` value has its
    /// bit clear, so callers can tell prepared arguments apart from
    /// values merely carried in from the caller.
    pub(super) prepared_gpr: u32,
    /// Same as `prepared_gpr`, for `fp_regs`.
    pub(super) prepared_fp: u32,
    /// Bit i set when `regs[i]` was written since function entry or
    /// since the last call, regardless of whether the value is
    /// statically known. Unlike `prepared_gpr`, a write of `Unknown`
    /// (e.g. a load through an unknown base) still sets the bit, so
    /// call-site recording can emit a placeholder slot for arguments
    /// whose exact value the analysis could not determine.
    pub(super) written_gpr: u32,
    /// FP analogue of `written_gpr`.
    pub(super) written_fp: u32,
    pub(super) stack: [(i64, AbsVal); ABS_STACK_SLOTS],
    pub(super) stack_used: usize,
    /// Set when a `stack_store` had to evict the oldest slot (more than
    /// [`ABS_STACK_SLOTS`] live spill slots): the abstract stack is
    /// incomplete past that point, and the analysis is reported as
    /// `truncated`.
    pub(super) stack_evicted: bool,
    pub(super) arm_lo16: [Option<u16>; 16],
}

impl AbsState {
    pub(super) fn entry(arch: Arch) -> Self {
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
    pub(super) fn set_reg(&mut self, idx: usize, val: AbsVal) {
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
    pub(super) fn clear_reg(&mut self, idx: usize) {
        if idx >= 32 {
            return;
        }
        self.regs[idx] = AbsVal::Unknown;
        self.prepared_gpr &= !(1u32 << idx);
        self.written_gpr &= !(1u32 << idx);
    }

    /// Writes an FP register value, maintaining its prepared bit.
    pub(super) fn set_fp(&mut self, idx: usize, val: AbsVal) {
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
    pub(super) fn clear_fp(&mut self, idx: usize) {
        if idx >= 32 {
            return;
        }
        self.fp_regs[idx] = AbsVal::Unknown;
        self.prepared_fp &= !(1u32 << idx);
        self.written_fp &= !(1u32 << idx);
    }

    pub(super) fn is_prepared(&self, idx: usize) -> bool {
        idx < 32 && (self.prepared_gpr >> idx) & 1 == 1
    }

    pub(super) fn is_fp_prepared(&self, idx: usize) -> bool {
        idx < 32 && (self.prepared_fp >> idx) & 1 == 1
    }

    pub(super) fn join_from(&mut self, other: &AbsState) -> bool {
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

    pub(super) fn stack_store(&mut self, off: i64, val: AbsVal) {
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

    pub(super) fn stack_load(&self, off: i64) -> AbsVal {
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
