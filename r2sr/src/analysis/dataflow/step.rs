use super::*;

pub(super) fn step_instruction<'a, FStr, FSym>(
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
