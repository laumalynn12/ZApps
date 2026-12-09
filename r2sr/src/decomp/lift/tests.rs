    use super::*;
    use crate::analysis::cfg::build_function_cfg;
    use crate::analysis::dataflow::analyze_function_dataflow;
    use crate::analysis::functions::{FunctionEntry, FunctionSource};
    use crate::binary::elf::{RelocTable, SectionInfo};
    use std::collections::HashMap;

    /// Minimal synthetic AArch64 ELF for one function at 0x1000, mirroring
    /// the `make_a64_elf` helper in `analysis::cfg` tests.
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

    /// Decodes + CFG-builds + lifts `words` (little-endian A64 words at
    /// 0x1000) through the real pipeline, without `prop` (so lifted
    /// `Reg`/`Var` shapes can be asserted directly).
    fn lift_words(words: &[u32]) -> Vec<LiftedBlock> {
        let (bytes, elf, funcs) = make_a64_elf(words);
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        let ctx = LiftCtx::new(&bytes, &elf, &funcs, &cfg, &df, |_| None, |_| None);
        cfg.blocks.iter().map(|b| ctx.lift_block(b, None).0).collect()
    }

    fn all_stmts(blocks: &[LiftedBlock]) -> Vec<&Stmt> {
        blocks.iter().flat_map(|b| b.stmts.iter()).collect()
    }

    #[test]
    fn stlxr_stores_value_not_status() {
        // Real words from libUE4.so (`FAppEventManager::GetInstance`,
        // 0x2e7dec8): `ldaxr w10, [x9]` / `stlxr w11, w10, [x9]` / `ret`.
        let blocks = lift_words(&[0x885f_fd2a, 0x880b_fd2a, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        // The exclusive store must write w10 (operand 1) into memory…
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 10, .. },
                    ..
                }
            )),
            "stlxr must store w10: {stmts:?}"
        );
        // …and assign the (statically unknown) status to w11…
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 11, .. },
                    src: Expr::Raw(v),
                    ..
                } if v == "stxr_status"
            )),
            "stlxr must assign the status to w11: {stmts:?}"
        );
        // …and never store the status register as the value (the old bug).
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 11, .. },
                    ..
                }
            )),
            "status register must never be the stored value: {stmts:?}"
        );
        // The acquire load itself still lifts as a plain load into w10.
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 10, .. },
                    ..
                }
            )),
            "ldaxr must load into w10: {stmts:?}"
        );
    }

    #[test]
    fn stlxp_stores_both_values_not_status() {
        // Assembled `stlxp w11, w10, w12, [x9]` / `ret`.
        let blocks = lift_words(&[0x882b_b12a, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 10, .. },
                    ..
                }
            )),
            "stlxp must store w10: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 12, .. },
                    ..
                }
            )),
            "stlxp must store w12: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: 11, .. },
                    ..
                }
            )),
            "status register must never be a stored value: {stmts:?}"
        );
    }

    #[test]
    fn fp_str_ldr_roundtrip_never_uses_sp_as_value() {
        // `str s0, [sp, #16]` (0x334d764) / `ldr s0, [sp, #16]` / `ret`.
        let blocks = lift_words(&[0xbd00_13e0, 0xbd40_13e0, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "str + ldr, nothing dropped: {stmts:?}");
        // The store value is the FP register itself, never `sp`
        // (the old bug stored `Expr::Reg{31}`).
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Raw(v),
                    ..
                } if v == "s0"
            )),
            "str s0 must store the FP register: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Reg { reg: REG_SP, .. },
                    ..
                }
            )),
            "sp must never appear as a stored/loaded FP value: {stmts:?}"
        );
        // The load is lifted (not silently dropped) as a typed FP var.
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    ..
                }
            )),
            "ldr s0 must define a float var: {stmts:?}"
        );
    }

    #[test]
    fn fp_arithmetic_lifts_typed() {
        // Real words from 0x2e5b9b0 / 0x2e5b8f0 / 0x2e5b804 / 0x2e5b8f4:
        // `fmov s1, #2.0` / `fadd s1, s1, s0` / `fmov s9, s0` /
        // `fcmpe s9, s1` / `ret`.
        let blocks = lift_words(&[
            0x1e20_1001,
            0x1e20_2821,
            0x1e20_4009,
            0x1e21_2130,
            0xd65f_03c0,
        ]);
        let stmts = all_stmts(&blocks);
        // `fmov s1, #2.0` -> float var = 2.0 (an `FImm`, not a raw
        // string, so `prop` can fold it).
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    src: Expr::FImm(v),
                    ..
                } if *v == 2.0
            )),
            "fmov immediate must become a float literal: {stmts:?}"
        );
        // `fadd s1, s1, s0` -> float var = <s1> + s0
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Var {
                        ty: ValType::F32,
                        ..
                    },
                    src: Expr::Binary(BinOp::Add, _, _),
                    ..
                }
            )),
            "fadd must become a typed float add: {stmts:?}"
        );
        // `fcmpe` sets flags only, so exactly three assignments.
        assert_eq!(stmts.len(), 3, "fmov + fadd + fmov: {stmts:?}");
        assert!(
            !stmts.iter().any(|s| matches!(s, Stmt::Asm { .. })),
            "no FP insn may fall back to asm here: {stmts:?}"
        );
    }

    #[test]
    fn fp_pair_ldp_stp_lift() {
        // `ldp q0, q1, [x0, #16]` / `stp d0, d1, [x0, #16]` / `ret`.
        // (Callee-saved spills to sp are frame noise and skipped.)
        let blocks = lift_words(&[0xad40_8400, 0x6d01_0400, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        // Two 128-bit loads and two 64-bit stores, all FP-typed.
        assert_eq!(
            stmts
                .iter()
                .filter(|s| matches!(
                    s,
                    Stmt::Assign {
                        dst: LVal::Var {
                            ty: ValType::F128,
                            ..
                        },
                        ..
                    }
                ))
                .count(),
            2,
            "ldp q0, q1 must define two F128 vars: {stmts:?}"
        );
        assert_eq!(
            stmts
                .iter()
                .filter(|s| matches!(
                    s,
                    Stmt::Assign {
                        ty: ValType::F64,
                        ..
                    }
                ))
                .count(),
            2,
            "stp d0, d1 must store two doubles: {stmts:?}"
        );
    }

    #[test]
    fn cinc_lifts_as_ternary() {
        // `cmp w8, #0` / `cinc w8, w8, lt` / `ret`
        // (`BuyAmmoPistol`, 0x32bb0c4).
        let blocks = lift_words(&[0x7100_011f, 0x1a88_a508, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 8, .. },
                    src: Expr::Ternary { .. },
                    ..
                }
            )),
            "cinc must become a conditional select: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    src: Expr::Ternary { f, .. },
                    ..
                } if matches!(
                    f.as_ref(),
                    Expr::Binary(BinOp::Add, _, _)
                )
            )),
            "cinc false arm must be rn + 1: {stmts:?}"
        );
        assert!(
            !stmts.iter().any(|s| matches!(s, Stmt::Asm { .. })),
            "cinc must not fall back to asm: {stmts:?}"
        );
    }

    #[test]
    fn ccmp_gates_flags_for_following_branch() {
        // `cmp w0, #3` / `ccmp w1, #0, #4, ne` / `b.eq 0x1010` /
        // `mov w0, #1` / `ret`. The branch condition must be a gated
        // ternary (gate ? new comparison : nzcv flags), never the stale
        // pre-`ccmp` comparison.
        let words = [
            0x7100_0c1f,
            0x7a40_1824,
            0x5400_0040,
            0x5280_0020,
            0xd65f_03c0,
        ];
        let blocks = lift_words(&words);
        let cond = match &blocks[0].term {
            BlockTerm::CondBranch { cond, .. } => cond,
            other => panic!("expected CondBranch term, got {other:?}"),
        };
        let dbg = format!("{cond:?}");
        assert!(
            dbg.contains("Ternary"),
            "ccmp must gate the flags for the branch: {dbg}"
        );
        // `nzcv #4` means Z=1, so `eq` is true when the gate fails.
        assert!(
            dbg.contains("Imm(1)"),
            "nzcv #4 must make eq true on gate-false: {dbg}"
        );
    }

    #[test]
    fn post_index_ldr_advances_base() {
        // `ldr w1, [x22], #4` / `ret` (0x2e5b878).
        let blocks = lift_words(&[0xb840_46c1, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "load + base advance: {stmts:?}");
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 1, .. },
                    ..
                }
            )),
            "post-index load must define w1: {stmts:?}"
        );
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 22, bits: 64 },
                    src: Expr::Binary(BinOp::Add, a, b),
                    ..
                } if matches!(a.as_ref(), Expr::Reg { reg: 22, .. })
                    && matches!(b.as_ref(), Expr::Imm(4))
            )),
            "post-index load must advance x22 by 4: {stmts:?}"
        );
    }

    #[test]
    fn pre_index_str_updates_base_before_sp_exception() {
        // `str x21, [x9, #-48]!` (assembled) / `ret`: non-SP pre-index
        // writeback must emit `x9 = x9 - 48` after the store.
        let blocks = lift_words(&[0xf81d_0d35, 0xd65f_03c0]);
        let stmts = all_stmts(&blocks);
        assert_eq!(stmts.len(), 2, "store + base update: {stmts:?}");
        assert!(
            stmts.iter().any(|s| matches!(
                s,
                Stmt::Assign {
                    dst: LVal::Reg { reg: 9, bits: 64 },
                    src: Expr::Binary(BinOp::Sub, a, b),
                    ..
                } if matches!(a.as_ref(), Expr::Reg { reg: 9, .. })
                    && matches!(b.as_ref(), Expr::Imm(48))
            )),
            "pre-index store must move x9 by -48: {stmts:?}"
        );
    }

    #[test]
    fn add_ammo_decompiles_without_asm_for_smull_movk() {
        // Full-pipeline check on the real `AWeapon::AddAmmo` (0x331aa94):
        // the `mov`/`movk`/`smull` magic-constant sequence must be lifted,
        // never `asm(...)`. The `% 5` recovery itself is the prop
        // worker's job; lifting must not lose the sequence.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        let out = s
            .decompile_function(0x331aa94, 0)
            .expect("decompile AddAmmo");
        assert!(out.contains("AddAmmo"), "output names the function: {out}");
        assert!(
            !out.contains("asm(\"smull"),
            "smull must be lifted, not asm: {out}"
        );
        assert!(
            !out.contains("asm(\"movk"),
            "movk must be lifted, not asm: {out}"
        );
        assert!(
            !out.contains("asm(\"mov"),
            "mov must be lifted, not asm: {out}"
        );
    }

    /// Decompiles `va` via the public API, retrying when the 1500 ms
    /// decompile budget is exceeded. The dataflow phase alone takes
    /// ~1 s on this fixture under load, so a single attempt is flaky
    /// when other workers are building in parallel; the timeout
    /// output is not cached, so a retry re-runs the pipeline. If
    /// every attempt times out, the last (timeout) output is
    /// returned and the caller's assertions fail honestly.
    fn decompile_retry(s: &crate::analysis::session::AnalysisSession, va: u64) -> String {
        let mut last = String::new();
        for _ in 0..3 {
            last = s
                .decompile_function(va, 0)
                .unwrap_or_else(|e| panic!("decompile 0x{va:X}: {e}"));
            if !last.contains("skipped: decompile timeout") {
                return last;
            }
        }
        last
    }

    #[test]
    fn add_money_decompiles_as_void_with_stack_slot() {
        // `AMan::AddMoney` writes x0 at 0x334d734 (the argument to
        // `ProcessEvent`) but returns nothing, so it must decompile
        // as `void` with no `return x0;` — and its `[sp, #8]` spill
        // must name the stable `stack_0x8` local.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        let out = decompile_retry(&s, 0x334d700);
        assert!(
            out.contains("void AMan_AddMoney("),
            "AddMoney must be void: {out}"
        );
        assert!(
            !out.contains("return x0") && !out.contains("return v"),
            "AddMoney must not return a value: {out}"
        );
        assert!(
            out.contains("stack_0x8"),
            "AddMoney spill must name stack_0x8: {out}"
        );
    }

    #[test]
    fn tick_and_release_resources_print_switch_default() {
        // On the real functions: `FAppEventManager::Tick`
        // (0x2f7b5f8, default 0x2f7b91c) and
        // `FVulkanRHI::FDeferredDeletionQueue::ReleaseResources`
        // (0x337c7c4, default 0x337c888) must both print a `switch`
        // with a `default:` arm.
        let path = "/home/hatch/workspace/fixtures/libUE4.so";
        if !std::path::Path::new(path).exists() {
            return; // Fixture not present in this checkout; nothing to check.
        }
        let s =
            crate::analysis::session::AnalysisSession::open(path).expect("open libUE4.so fixture");
        for (va, name) in [(0x2f7b5f8u64, "Tick"), (0x337c7c4u64, "ReleaseResources")] {
            let out = decompile_retry(&s, va);
            assert!(
                out.contains("switch ("),
                "{name} must contain a switch: {out}"
            );
            assert!(
                out.contains("default:"),
                "{name} must print default:: {out}"
            );
        }
    }
