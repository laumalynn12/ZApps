    use super::*;
    use crate::analysis::cfg::{build_function_cfg, FunctionCfg};
    use crate::analysis::dataflow::analyze_function_dataflow;
    use crate::analysis::functions::{FunctionEntry, FunctionSource, SYNTHETIC_SYM};
    use crate::binary::elf::{Arch, ElfBinary, RelocTable, SectionInfo};
    use crate::decomp::lift::LiftCtx;

    /// Runs raw AArch64 words at 0x1000 through decode -> CFG -> dataflow
    /// -> lift -> propagate and returns the final lifted blocks.
    fn run_through_prop(words: &[u32]) -> Vec<LiftedBlock> {
        run_through_prop_full(words).0
    }

    /// Like `run_through_prop`, but also returns the `PropResult`
    /// (parameter kinds / return status / variable types).
    fn run_through_prop_full(words: &[u32]) -> (Vec<LiftedBlock>, PropResult) {
        let mut bytes = vec![0u8; 512];
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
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
                size: (words.len() * 4) as u64,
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
            size: (words.len() * 4) as u64,
            sym_idx: SYNTHETIC_SYM,
            source: FunctionSource::Symbol,
            is_named: true,
        }];
        let cfg = build_function_cfg(&bytes, &elf, &funcs, 0x1000);
        let df = analyze_function_dataflow(&bytes, &elf, &funcs, &cfg, |_| None, |_| None);
        let ctx = LiftCtx::new(&bytes, &elf, &funcs, &cfg, &df, |_| None, |_| None);
        let mut lifted: Vec<LiftedBlock> =
            cfg.blocks.iter().map(|b| ctx.lift_block(b, None).0).collect();
        let prop = propagate_function(&cfg, &mut lifted, Arch::AArch64);
        (lifted, prop)
    }

    fn stmt_has_fimm(blocks: &[LiftedBlock], want: f64) -> bool {
        fn expr_has(e: &Expr, want: f64) -> bool {
            match e {
                Expr::FImm(v) => *v == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            })
        })
    }

    fn stmt_has_int_imm(blocks: &[LiftedBlock], want: u64) -> bool {
        fn expr_has(e: &Expr, want: u64) -> bool {
            match e {
                Expr::Imm(v) => *v == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            })
        })
    }

    fn stmt_has_raw(blocks: &[LiftedBlock], want: &str) -> bool {
        fn expr_has(e: &Expr, want: &str) -> bool {
            match e {
                Expr::Raw(s) => s == want,
                Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                    expr_has(base, want)
                }
                Expr::Binary(_, a, b) => expr_has(a, want) || expr_has(b, want),
                Expr::Ternary { cond, t, f } => {
                    expr_has(cond, want) || expr_has(t, want) || expr_has(f, want)
                }
                Expr::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                _ => false,
            }
        }
        blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => expr_has(src, want),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_has(a, want)),
                Stmt::Return { value: Some(v), .. } => expr_has(v, want),
                _ => false,
            }) || match &b.term {
                BlockTerm::Return { value: Some(v), .. } => expr_has(v, want),
                BlockTerm::CondBranch { cond, .. } => expr_has(cond, want),
                _ => false,
            }
        })
    }

    fn expr_has_div_or_mod_by(e: &Expr, n: i64, want_mod: bool) -> bool {
        match e {
            Expr::Binary(op, a, b) => {
                let hit = match op {
                    BinOp::SDiv | BinOp::UDiv if !want_mod => match b.as_ref() {
                        Expr::Imm(v) => *v as i64 == n,
                        Expr::SImm(v) => *v == n,
                        _ => false,
                    },
                    BinOp::SMod | BinOp::UMod if want_mod => match b.as_ref() {
                        Expr::Imm(v) => *v as i64 == n,
                        Expr::SImm(v) => *v == n,
                        _ => false,
                    },
                    _ => false,
                };
                hit || expr_has_div_or_mod_by(a, n, want_mod)
                    || expr_has_div_or_mod_by(b, n, want_mod)
            }
            Expr::Unary(_, inner)
            | Expr::Field { base: inner, .. }
            | Expr::Load { addr: inner, .. } => expr_has_div_or_mod_by(inner, n, want_mod),
            Expr::Ternary { cond, t, f } => {
                expr_has_div_or_mod_by(cond, n, want_mod)
                    || expr_has_div_or_mod_by(t, n, want_mod)
                    || expr_has_div_or_mod_by(f, n, want_mod)
            }
            Expr::Call { args, .. } => args.iter().any(|a| expr_has_div_or_mod_by(a, n, want_mod)),
            _ => false,
        }
    }

    fn block_has_div_or_mod_by(blocks: &[LiftedBlock], n: i64, want_mod: bool) -> bool {
        let stmt_hit = |st: &Stmt| match st {
            Stmt::Assign { src, .. } => expr_has_div_or_mod_by(src, n, want_mod),
            Stmt::Call { args, .. } => args.iter().any(|a| expr_has_div_or_mod_by(a, n, want_mod)),
            Stmt::Return { value: Some(v), .. } => expr_has_div_or_mod_by(v, n, want_mod),
            _ => false,
        };
        blocks.iter().any(|b| {
            b.stmts.iter().any(&stmt_hit)
                || match &b.term {
                    BlockTerm::Return { value: Some(v), .. } => {
                        expr_has_div_or_mod_by(v, n, want_mod)
                    }
                    BlockTerm::CondBranch { cond, .. } => expr_has_div_or_mod_by(cond, n, want_mod),
                    _ => false,
                }
        })
    }

    fn minimal_cfg() -> FunctionCfg {
        FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1010,
            truncated: false,
            switch_tables: 0,
            switch_defaults: Vec::new(),
            blocks: vec![],
            edges: vec![],
        }
    }

    #[test]
    fn fp_folding_fadd_fmul_fsub_fdiv() {
        // `fmov s1, #2.0; fadd s2, s1, s1` folds to `4.0`,
        // then `fmul`/`fsub`/`fdiv` on the folded constants fold too.
        // The stores keep every value alive (a bare FP result would
        // be dead-store-eliminated before it could be observed).
        let words: [u32; 10] = [
            0x1e20_1001, // fmov s1, #2.0
            0x1e21_2822, // fadd s2, s1, s1        -> 4.0
            0x1e22_0843, // fmul s3, s2, s2        -> 16.0
            0x1e21_3864, // fsub s4, s3, s1        -> 14.0
            0x1e21_1865, // fdiv s5, s3, s1        -> 8.0
            0xbd00_03e2, // str s2, [sp, #0]
            0xbd00_0be3, // str s3, [sp, #8]
            0xbd00_13e4, // str s4, [sp, #16]
            0xbd00_1be5, // str s5, [sp, #24]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        for want in [4.0f64, 16.0, 14.0, 8.0] {
            assert!(
                stmt_has_fimm(&blocks, want),
                "expected folded float {want} after propagation: {blocks:?}"
            );
        }
    }

    #[test]
    fn fp_literal_pool_decodes_float_not_int_bits() {
        // A literal-pool entry holding `2.0f` (`0x40000000`)
        // must decode to the float `2.0`, never `Imm(1073741824)`.
        // `ldr s0, =0x1014; fadd s1, s0, s0; str s1, [sp, #8]; ret`.
        let words: [u32; 6] = [
            0x1c00_00a0, // ldr s0, [pc, #20] -> 0x1014
            0x1e20_2801, // fadd s1, s0, s0
            0xbd00_0be1, // str s1, [sp, #8]
            0xd65f_03c0, // ret
            0x0000_0000, // (padding)
            0x4000_0000, // 2.0f at 0x1014
        ];
        let blocks = run_through_prop(&words);
        assert!(
            stmt_has_fimm(&blocks, 4.0),
            "literal-pool 2.0f must fold fadd to 4.0: {blocks:?}"
        );
        assert!(
            !stmt_has_int_imm(&blocks, 1073741824),
            "literal-pool float bits must never appear as Imm(1073741824): {blocks:?}"
        );
    }

    #[test]
    fn fp_mov_bit_transfer_decodes_float() {
        // `mov w0, #0x3f800000; fmov s0, w0` is the float
        // `1.0f`, so `fadd s1, s0, s0` folds to `2.0`.
        let words: [u32; 5] = [
            0x52a7_f000, // movz w0, #0x3f80, lsl #16  (0x3f800000)
            0x1e27_0000, // fmov s0, w0
            0x1e20_2801, // fadd s1, s0, s0
            0xbd00_0be1, // str s1, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            stmt_has_fimm(&blocks, 2.0),
            "mov+fmov bit transfer must fold fadd to 2.0: {blocks:?}"
        );
        assert!(
            !stmt_has_int_imm(&blocks, 0x3f80_0000),
            "float bit pattern must not leak as an integer: {blocks:?}"
        );
    }

    #[test]
    fn cset_produces_bool_type() {
        // A `cset` result is a condition — typed `bool`, not `int`.
        // The value is stored twice so its assignment survives
        // single-use inlining and can be observed.
        let words: [u32; 5] = [
            0x7100_001f, // cmp w0, #0
            0x1a9f_07e1, // cset w1, eq (csinc w1, wzr, wzr, eq)
            0xb900_0be1, // str w1, [sp, #8]
            0xb900_13e1, // str w1, [sp, #16]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    ty: ValType::Bool,
                    ..
                }
            ))),
            "cset must produce a Bool-typed assignment: {blocks:?}"
        );
    }

    #[test]
    fn fp_arg_param_is_float_and_double() {
        // An `s0` parameter prints as `float`, a `d0` one as `double`.
        let (blocks, prop) = run_through_prop_full(&[
            0x1e21_2800, // fadd s0, s0, s1
            0xbd00_0be0, // str s0, [sp, #8]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(prop.param_kinds[0], ParamKind::F32, "s0 param must be F32");
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, a, _),
                    ..
                } if matches!(a.as_ref(), Expr::FArg { index: 0, bits: 32 })
            ))),
            "s0 argument must read as an FArg, not raw s0: {blocks:?}"
        );
        let (_, prop_d) = run_through_prop_full(&[
            0x1e61_2800, // fadd d0, d0, d1
            0xfd00_0be0, // str d0, [sp, #8]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            prop_d.param_kinds[0],
            ParamKind::F64,
            "d0 param must be F64"
        );
    }

    #[test]
    fn cross_block_fp_value_uses_ssa_slot() {
        // Item 4: an FP value defined in block A (`fmov s1, #2.0`)
        // and used in block B (`fadd s0, s1, s1`) must name the same
        // SSA slot in B — never print as raw `s1` there.
        let words: [u32; 5] = [
            0x1e20_1001, // fmov s1, #2.0
            0x1400_0001, // b 0x1008
            0x1e21_2820, // fadd s0, s1, s1
            0xbd00_0be0, // str s0, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert_eq!(blocks.len(), 2, "two blocks expected: {blocks:?}");
        assert!(
            !stmt_has_raw(&blocks, "s1"),
            "cross-block FP value must not print as raw s1: {blocks:?}"
        );
        let has_var_add = blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                // `fadd s0, s1, s1` reads the cross-block FP Var for
                // both operands — or, after the `x + x -> 2 * x`
                // simplification, `Var * 2`.
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, a, c),
                    ..
                } => {
                    matches!(a.as_ref(), Expr::Var { .. }) && matches!(c.as_ref(), Expr::Var { .. })
                }
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Mul, a, c),
                    ..
                } => matches!(a.as_ref(), Expr::Var { .. }) && matches!(c.as_ref(), Expr::Imm(2)),
                _ => false,
            })
        });
        assert!(
            has_var_add,
            "fadd in block B must read the cross-block FP Var: {blocks:?}"
        );
    }

    fn propagate_hand_built(blocks: &mut [LiftedBlock], edges: Vec<(usize, usize)>) -> PropResult {
        use crate::analysis::cfg::{CfgEdge, CfgEdgeKind};
        let cfg = FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1020,
            truncated: false,
            switch_tables: 0,
            switch_defaults: Vec::new(),
            blocks: vec![],
            edges: edges
                .iter()
                .map(|(f, t)| CfgEdge {
                    from_block: *f,
                    to_block: Some(*t),
                    to_va: 0x1000 + (*t as u64) * 0x10,
                    kind: CfgEdgeKind::Fallthrough,
                    switch_case: None,
                })
                .collect(),
        };
        propagate_function(&cfg, blocks, Arch::AArch64)
    }

    #[test]
    fn returns_value_is_reaching_def_kind_not_ever_written() {
        // x0 is written, then a call clobbers it, but nothing
        // carries a value to `ret` — the function returns void.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 0, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1004,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "ProcessEvent".to_string(),
                    args: vec![Expr::Arg { index: 0, bits: 64 }],
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1008,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert!(
            !prop.returns_value,
            "AddMoney shape (x0 written, then a call) must be void"
        );
        assert!(
            matches!(blocks[0].term, BlockTerm::Return { value: None, .. }),
            "return x0 must be stripped for a void function: {:?}",
            blocks[0].term
        );

        // Same block, but the return value is computed by an
        // assignment (`x0 = a1 + 1; ret`): it IS a return value.
        let mut blocks2 = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![Stmt::Assign {
                va: 0x1000,
                dst: LVal::Reg { reg: 0, bits: 64 },
                src: Expr::Binary(
                    BinOp::Add,
                    Box::new(Expr::Arg { index: 0, bits: 64 }),
                    Box::new(Expr::Imm(1)),
                ),
                ty: ValType::I64,
            }],
            term: BlockTerm::Return {
                va: 0x1004,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop2 = propagate_hand_built(&mut blocks2, vec![]);
        assert!(
            prop2.returns_value,
            "`x0 = a1 + 1; ret` must return a value"
        );

        // Cross-block: the value is computed in block 0 and carried
        // to the `ret` in block 1 — live-in at the return block.
        let mut blocks3 = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 0, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x100c,
                stmts: vec![],
                term: BlockTerm::Return {
                    va: 0x1008,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let prop3 = propagate_hand_built(&mut blocks3, vec![(0, 1)]);
        assert!(
            prop3.returns_value,
            "value carried across blocks to `ret` must return a value"
        );

        // Cross-block shape: block 0 ends with a call that defines
        // x0; block 1 is just the epilogue + `ret`. The call's
        // result must not count as a return value, even though x0
        // is "live" at the `ret` (the synthetic `Return` use makes
        // it look live — that reading is exactly the bug this rule
        // fixes).
        let mut blocks4 = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Call {
                    va: 0x1000,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "ProcessEvent".to_string(),
                    args: vec![Expr::Arg { index: 0, bits: 64 }],
                    is_tail: false,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x100c,
                stmts: vec![],
                term: BlockTerm::Return {
                    va: 0x1008,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let prop4 = propagate_hand_built(&mut blocks4, vec![(0, 1)]);
        assert!(
            !prop4.returns_value,
            "call result carried across blocks to `ret` must be void"
        );
    }

    #[test]
    fn passthrough_entry_arg_is_not_a_return_value() {
        // x0 is read (copied to x1) but never defined anywhere: the
        // value reaching `ret` is the untouched entry argument, so
        // the function returns void and `return x0` is stripped.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![Stmt::Assign {
                va: 0x1000,
                dst: LVal::Reg { reg: 1, bits: 64 },
                src: Expr::Arg { index: 0, bits: 64 },
                ty: ValType::I64,
            }],
            term: BlockTerm::Return {
                va: 0x1004,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert!(
            !prop.returns_value,
            "untouched entry x0 reaching `ret` must be void"
        );
        assert!(
            matches!(blocks[0].term, BlockTerm::Return { value: None, .. }),
            "return x0 must be stripped for a void function: {:?}",
            blocks[0].term
        );
    }

    #[test]
    fn call_args_trim_to_defined_or_parameter_registers() {
        // Only x0 and x1 are read outside calls, so a call that was
        // lifted with six argument registers keeps just two, and the
        // function has two parameters.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1020,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 1, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Reg { reg: 2, bits: 64 },
                    src: Expr::Arg { index: 1, bits: 32 },
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1008,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "Callee".to_string(),
                    args: (0..6).map(|i| Expr::Arg { index: i, bits: 64 }).collect(),
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1010,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        assert_eq!(prop.param_count, 2, "only x0/x1 are parameters");
        let call = blocks[0]
            .stmts
            .iter()
            .find_map(|st| match st {
                Stmt::Call { args, .. } => Some(args),
                _ => None,
            })
            .expect("call must survive propagation");
        assert_eq!(
            call.len(),
            2,
            "call must keep only the justified arguments: {call:?}"
        );
        assert!(
            matches!(call[0], Expr::Arg { index: 0, .. })
                && matches!(call[1], Expr::Arg { index: 1, .. }),
            "kept arguments must be x0 and x1: {call:?}"
        );
    }

    #[test]
    fn call_args_keep_defined_registers_and_tail_calls() {
        // A bare register placeholder stands for a value defined
        // earlier in the function, so it stays an argument; an
        // unjustified trailing argument after it is still dropped.
        // A tail call forwards everything untouched.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 1, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Reg { reg: 2, bits: 64 },
                    src: Expr::Imm(7),
                    ty: ValType::I64,
                },
                Stmt::Call {
                    va: 0x1008,
                    ret_reg: Some(0),
                    ret_var: None,
                    target_va: None,
                    target: "Callee".to_string(),
                    args: vec![
                        Expr::Arg { index: 0, bits: 64 },
                        Expr::Reg { reg: 2, bits: 64 },
                        Expr::Arg { index: 3, bits: 64 },
                    ],
                    is_tail: false,
                },
            ],
            term: BlockTerm::Return {
                va: 0x100c,
                value: Some(Expr::Reg { reg: 0, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop = propagate_hand_built(&mut blocks, vec![]);
        let call = blocks[0]
            .stmts
            .iter()
            .find_map(|st| match st {
                Stmt::Call { args, .. } => Some(args),
                _ => None,
            })
            .expect("call must survive propagation");
        assert_eq!(
            call.len(),
            2,
            "defined x2 stays, trailing x3 goes: {call:?}"
        );
        assert!(
            matches!(call[0], Expr::Arg { index: 0, .. }),
            "first kept argument must be x0: {call:?}"
        );
        let _ = prop;

        // Wrapper shape: the tail call forwards all three arguments.
        let mut wrap = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1008,
            stmts: vec![],
            term: BlockTerm::TailCall {
                va: 0x1000,
                target: "Callee".to_string(),
                target_va: None,
                args: (0..3).map(|i| Expr::Arg { index: i, bits: 64 }).collect(),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let prop_w = propagate_hand_built(&mut wrap, vec![]);
        assert_eq!(prop_w.param_count, 3, "wrapper forwards 3 params");
        match &wrap[0].term {
            BlockTerm::TailCall { args, .. } => {
                assert_eq!(args.len(), 3, "tail call keeps all arguments: {args:?}")
            }
            t => panic!("expected a tail call term, got {t:?}"),
        }
    }

    #[test]
    fn asm_writes_invalidate_stale_register() {
        // An `asm(...)` that writes x9 must invalidate the SSA slot
        // for x9 — a later read must not reuse the value from before
        // the `asm`, and x9 must not be live-in to the block on the
        // strength of that read.
        let mut blocks = vec![
            LiftedBlock {
                id: 0,
                start_va: 0x1000,
                end_va: 0x1008,
                stmts: vec![Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Reg { reg: 9, bits: 64 },
                    src: Expr::Arg { index: 0, bits: 64 },
                    ty: ValType::I64,
                }],
                term: BlockTerm::Fallthrough { next_block: 1 },
                regs_read: 0,
                regs_written: 0,
            },
            LiftedBlock {
                id: 1,
                start_va: 0x1008,
                end_va: 0x1010,
                stmts: vec![
                    Stmt::Asm {
                        va: 0x1008,
                        text: "cinc x9, x9, lt".to_string(),
                        writes: 1 << 9,
                    },
                    Stmt::Assign {
                        va: 0x100c,
                        dst: LVal::Reg { reg: 0, bits: 64 },
                        src: Expr::Reg { reg: 9, bits: 64 },
                        ty: ValType::I64,
                    },
                ],
                term: BlockTerm::Return {
                    va: 0x1010,
                    value: Some(Expr::Reg { reg: 0, bits: 64 }),
                },
                regs_read: 0,
                regs_written: 0,
            },
        ];
        let _ = propagate_hand_built(&mut blocks, vec![(0, 1)]);
        // The `x0 = x9` assignment is inlined into the `ret` term,
        // so the read of x9 is observed there: it must be the raw
        // `x9` (the value after the `asm` overwrote it), not the
        // pre-`asm` SSA Var for the argument value.
        assert!(
            matches!(
                blocks[1].term,
                BlockTerm::Return {
                    value: Some(Expr::Reg { reg: 9, .. }),
                    ..
                }
            ),
            "read after asm must be the raw x9, not the pre-asm SSA Var: {:?}",
            blocks[1].term
        );
    }

    #[test]
    fn recovers_gcc_sub_div10() {
        // `x / 10` lowers to `Sub(AShr(prod, 35),
        // AShr(x, 31))` instead of the `Add` pair.
        //   mov w8, #0xCCCD; movk w8, #0xCCCC, lsl #16  (M = 0xCCCCCCCD)
        //   smull x8, w0, w8; asr x9, x8, #35
        //   asr w1, w0, #31; sub w0, w9, w1; ret
        let words: [u32; 7] = [
            0x5299_99a8,
            0x72b9_9988,
            0x9b28_7c08,
            0x9363_fd09,
            0x131f_7c01,
            0x4b01_0120,
            0xd65f_03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&words), 10, false),
            "expected GCC x / 10"
        );
    }

    #[test]
    fn recovers_llvm_add_shift_div7() {
        // `x / 7` lowers to
        //   `smull; lsr x8, x8, #32; add w8, w0, w8; asr w8, w8, #2;
        //    add w8, w8, w0, lsr #31`  (M = 0x92492493, signed magic).
        // The `mov w0, w8` returns the quotient so the division
        // survives dead-store elimination.
        let words: [u32; 9] = [
            0x5284_9269, // mov w9, #0x2493
            0x72b2_4929, // movk w9, #0x9249, lsl #16
            0x9b29_7c08, // smull x8, w0, w9
            0xd360_fd08, // lsr x8, x8, #32
            0x0b08_0008, // add w8, w0, w8
            0x1302_7d08, // asr w8, w8, #2
            0x0b40_7d08, // add w8, w8, w0, lsr #31
            0x2a08_03e0, // mov w0, w8
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 7, false),
            "expected LLVM x / 7: {blocks:?}"
        );
    }

    #[test]
    fn recovers_msub_mod10() {
        // Item 7: `msub` must lift as `Sub(ra, Mul)` so `% 10`
        // recovers: `x / 10` via the Clang magic into w9, then
        // `msub w0, w9, w10, w0` == `x - (x / 10) * 10`.
        let words: [u32; 8] = [
            0x5299_99a8, // mov w8, #0xCCCD
            0x72b9_9988, // movk w8, #0xCCCC, lsl #16
            0x9b28_7c08, // smull x8, w0, w8
            0x9363_fd09, // asr x9, x8, #35
            0x8b48_fd29, // add x9, x9, x8, lsr #63  (q = x / 10)
            0x5280_014a, // mov w10, #10
            0x1b0a_8120, // msub w0, w9, w10, w0     (x - q * 10)
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 10, true),
            "expected (x % 10) via msub: {blocks:?}"
        );
        assert!(
            !blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Asm { text, .. } if text.starts_with("msub")
            ))),
            "msub must be lifted, not asm: {blocks:?}"
        );
    }

    #[test]
    fn stack_slot_spill_reload_share_name() {
        // `str w1, [sp, #8]` / `ldr w0, [sp, #8]` name the same
        // stable stack local instead of `sp + 8`.
        let words: [u32; 3] = [
            0xb900_0be1, // str w1, [sp, #8]
            0xb940_0be0, // ldr w0, [sp, #8]
            0xd65f_03c0, // ret
        ];
        let blocks = run_through_prop(&words);
        let slot_id = crate::decomp::ir::stack_var_id(8).expect("stack_0x8 id");
        assert!(
            blocks.iter().any(|b| b.stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    dst: LVal::Var { id, .. },
                    ..
                } if *id == slot_id
            ))),
            "spill must define stack_0x8: {blocks:?}"
        );
        // The reload's value is inlined into the `ret` term, so it
        // is observed there rather than in a statement source.
        let reads_slot = blocks.iter().any(|b| {
            b.stmts.iter().any(|st| match st {
                Stmt::Assign { src, .. } => matches!(
                    src,
                    Expr::Var { id, .. } if *id == slot_id
                ),
                _ => false,
            }) || matches!(
                b.term,
                BlockTerm::Return {
                    value: Some(Expr::Var { id, .. }),
                    ..
                } if id == slot_id
            )
        });
        assert!(reads_slot, "reload must read stack_0x8: {blocks:?}");
        assert!(
            !stmt_has_raw(&blocks, "sp"),
            "no bare sp may remain in the spill/reload: {blocks:?}"
        );
    }

    #[test]
    fn verify_magic_divisors_known_pairs() {
        // (checked against Python + real codegen):
        assert_eq!(verify_magic_divisor(0x6666_6667, 33, true), Some(5));
        assert_eq!(verify_magic_divisor(0x5555_5556, 32, true), Some(3));
        assert_eq!(verify_magic_divisor(0x2492_4925, 32, true), Some(7));
        assert_eq!(verify_magic_divisor(0xCCCC_CCCD, 35, true), Some(10));
        assert_eq!(verify_magic_divisor(0x51EB_851F, 37, true), Some(100));
        // LLVM's /10 uses the /5 magic with shift 34.
        assert_eq!(verify_magic_divisor(0x6666_6667, 34, true), Some(10));
        // Unsigned magic still works.
        assert_eq!(verify_magic_divisor(0x6666_6667, 33, false), Some(5));
        // Negative magic (LLVM `x / -5`: `mov w8, #0x99999999`).
        assert_eq!(verify_magic_divisor(0x9999_9999, 33, true), Some(-5));
        // Bogus pairs must not verify.
        assert_eq!(verify_magic_divisor(0x6666_6667, 32, true), None);
        assert_eq!(verify_magic_divisor(0, 33, true), None);
        assert_eq!(verify_magic_divisor(0x6666_6667, 31, true), None);
    }

    #[test]
    fn recovers_addammo_mod5_end_to_end() {
        // Exact bytes of AWeapon::AddAmmo (libUE4.so 0x331AA94), plus
        // `mov w0, w9; ret` so the recovered value is returned:
        //   ldrsw x8, [x0, #820]
        //   mov w9, #0x66660000; movk w9, #0x6667; M = 0x66666667
        //   add w10, w8, #0x1; x = field + 1
        //   smull x9, w10, w9
        //   lsr x11, x9, #63; asr x9, x9, #33
        //   add w9, w9, w11; add w9, w9, w9, lsl #2; q * 5
        //   sub w9, w10, w9; (x + 1) % 5
        let words: [u32; 12] = [
            0xb9833408, 0x52acccc9, 0x728ccce9, 0x1100050a, 0x9b297d49, 0xd37ffd2b, 0x9361fd29,
            0x0b0b0129, 0x0b090929, 0x4b090149, 0x2a0903e0, 0xd65f03c0,
        ];
        let blocks = run_through_prop(&words);
        assert!(
            block_has_div_or_mod_by(&blocks, 5, true),
            "expected (x + 1) % 5 after propagation, got {blocks:?}"
        );
    }

    #[test]
    fn recovers_llvm_div10_div100_and_neg5() {
        // LLVM/rustc -O codegen (from aarch64 rustc):
        //   d10:  smull; asr #34; add (lsr #63)   M = 0x66666667
        let d10: [u32; 6] = [
            0x528ccce8, 0x72acccc8, 0x9b287c08, 0x9362fd09, 0x8b48fd20, 0xd65f03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&d10), 10, false),
            "expected x / 10"
        );
        //   d100: smull; asr #37; add (lsr #63)   M = 0x51EB851F
        let d100: [u32; 6] = [
            0x5290a3e8, 0x72aa3d68, 0x9b287c08, 0x9365fd09, 0x8b48fd20, 0xd65f03c0,
        ];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&d100), 100, false),
            "expected x / 100"
        );
        //   dn5:  mov w8, #0x99999999 (negative magic); smull; asr #33;
        //         add (lsr #63)  ->  x / -5
        let dn5: [u32; 5] = [0x3201e7e8, 0x9b287c08, 0x9361fd09, 0x8b48fd20, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&dn5), -5, false),
            "expected x / -5"
        );
    }

    #[test]
    fn recovers_pow2_signed_div_rounding() {
        // (x + ((x >> 31) >> (32 - k))) >> k  ==  x / 2^k (signed, C).
        // 32-bit /8: asr w1, w0, #31; lsr w1, w1, #29; add w0, w0, w1;
        //            asr w0, w0, #3; ret
        let pow2_8: [u32; 5] = [0x131f7c01, 0x531d7c21, 0x0b010000, 0x13037c00, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&pow2_8), 8, false),
            "expected x / 8"
        );
        // 64-bit /16: asr x1, x0, #63; lsr x1, x1, #60; add x0, x0, x1;
        //             asr x0, x0, #4; ret
        let pow2_16: [u32; 5] = [0x937ffc01, 0xd37cfc21, 0x8b010000, 0x9344fc00, 0xd65f03c0];
        assert!(
            block_has_div_or_mod_by(&run_through_prop(&pow2_16), 16, false),
            "expected x / 16"
        );
    }

    #[test]
    fn asm_is_barrier_for_load_inlining() {
        // A single-use load must not be inlined across an `asm(...)`
        // that may write memory; its definition must survive.
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1010,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Var {
                        id: 1,
                        ty: ValType::I64,
                    },
                    src: Expr::Load {
                        addr: Box::new(Expr::Binary(
                            BinOp::Add,
                            Box::new(Expr::Arg { index: 0, bits: 64 }),
                            Box::new(Expr::Imm(8)),
                        )),
                        width: 8,
                        signed: false,
                    },
                    ty: ValType::I64,
                },
                Stmt::Asm {
                    va: 0x1004,
                    text: "str x0, [x1]".to_string(),
                    writes: 1 << 0,
                },
                Stmt::Assign {
                    va: 0x1008,
                    dst: LVal::Var {
                        id: 2,
                        ty: ValType::I64,
                    },
                    src: Expr::Binary(
                        BinOp::Add,
                        Box::new(Expr::Var { id: 1, bits: 64 }),
                        Box::new(Expr::Imm(1)),
                    ),
                    ty: ValType::I64,
                },
            ],
            term: BlockTerm::Return {
                va: 0x100c,
                value: Some(Expr::Var { id: 2, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let cfg = minimal_cfg();
        let _ = propagate_function(&cfg, &mut blocks, Arch::AArch64);
        assert!(
            blocks[0].stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Load { .. },
                    ..
                }
            )),
            "load def was inlined across Stmt::Asm: {:?}",
            blocks[0].stmts
        );
    }

    #[test]
    fn deep_expr_does_not_dangle_after_inlining() {
        // v1 is used exactly once, inside an expression whose depth
        // is >= MAX_EXPR_DEPTH, where `map_vars` is a no-op. Inlining v1
        // would kill its definition while the use still names it.
        let mut deep: Expr = Expr::Var { id: 1, bits: 64 };
        for _ in 0..11 {
            deep = Expr::Binary(BinOp::Xor, Box::new(deep), Box::new(Expr::Imm(1)));
        }
        assert!(deep.depth() >= MAX_EXPR_DEPTH);
        let mut blocks = vec![LiftedBlock {
            id: 0,
            start_va: 0x1000,
            end_va: 0x1008,
            stmts: vec![
                Stmt::Assign {
                    va: 0x1000,
                    dst: LVal::Var {
                        id: 1,
                        ty: ValType::I64,
                    },
                    src: Expr::Binary(
                        BinOp::Add,
                        Box::new(Expr::Arg { index: 0, bits: 64 }),
                        Box::new(Expr::Imm(1)),
                    ),
                    ty: ValType::I64,
                },
                Stmt::Assign {
                    va: 0x1004,
                    dst: LVal::Var {
                        id: 2,
                        ty: ValType::I64,
                    },
                    src: deep,
                    ty: ValType::I64,
                },
            ],
            term: BlockTerm::Return {
                va: 0x1008,
                value: Some(Expr::Var { id: 2, bits: 64 }),
            },
            regs_read: 0,
            regs_written: 0,
        }];
        let cfg = minimal_cfg();
        let _ = propagate_function(&cfg, &mut blocks, Arch::AArch64);
        let mut defined = HashSet::new();
        let mut referenced: Vec<u32> = Vec::new();
        for b in &blocks {
            for st in &b.stmts {
                match st {
                    Stmt::Assign {
                        dst: LVal::Var { id, .. },
                        src,
                        ..
                    } => {
                        defined.insert(*id);
                        src.collect_vars(&mut referenced);
                    }
                    Stmt::Assign { src, .. } => src.collect_vars(&mut referenced),
                    Stmt::Call { args, .. } => {
                        for a in args {
                            a.collect_vars(&mut referenced);
                        }
                    }
                    Stmt::Return { value: Some(v), .. } => v.collect_vars(&mut referenced),
                    _ => {}
                }
            }
            match &b.term {
                BlockTerm::Return { value: Some(v), .. } => v.collect_vars(&mut referenced),
                BlockTerm::CondBranch { cond, .. } => cond.collect_vars(&mut referenced),
                _ => {}
            }
        }
        // The (arg0 + 1) definition must survive: it is used inside the
        // deep expression, which cannot be substituted into.
        assert!(
            blocks[0].stmts.iter().any(|st| matches!(
                st,
                Stmt::Assign {
                    src: Expr::Binary(BinOp::Add, _, _),
                    ..
                }
            )),
            "deep-use def was killed: {:?}",
            blocks[0].stmts
        );
        for vid in referenced {
            assert!(
                defined.contains(&vid),
                "dangling Var v{vid} referenced but never defined: {:?}",
                blocks[0].stmts
            );
        }
    }
