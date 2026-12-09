    use super::*;
    use crate::analysis::cfg::{CfgEdge, CfgEdgeKind, FunctionCfg};
    use crate::decomp::ir::ValType;
    use crate::decomp::print::render_function;
    use crate::decomp::prop::{ParamKind, PropResult};
    use std::collections::{HashMap, HashSet};

    fn blk(id: usize, va: u64, stmts: Vec<Stmt>, term: BlockTerm) -> LiftedBlock {
        LiftedBlock {
            id,
            start_va: va,
            end_va: va + 4,
            stmts,
            term,
            regs_read: 0,
            regs_written: 0,
        }
    }

    fn assign(va: u64, id: u32, src: Expr) -> Stmt {
        Stmt::Assign {
            va,
            dst: LVal::Var {
                id,
                ty: ValType::I64,
            },
            src,
            ty: ValType::I64,
        }
    }

    fn var(id: u32) -> Expr {
        Expr::Var { id, bits: 64 }
    }

    fn cmp(op: BinOp, id: u32, rhs: u64) -> Expr {
        Expr::Binary(op, Box::new(var(id)), Box::new(Expr::Imm(rhs)))
    }

    fn ret(va: u64) -> BlockTerm {
        BlockTerm::Return { va, value: None }
    }

    fn cond_branch(va: u64, cond: Expr, true_block: usize, false_block: usize) -> BlockTerm {
        BlockTerm::CondBranch {
            va,
            cond,
            true_block: Some(true_block),
            true_va: 0x1000 + (true_block as u64) * 0x10,
            false_block: Some(false_block),
            false_va: 0x1000 + (false_block as u64) * 0x10,
        }
    }

    fn cfg_of(edges: &[(usize, usize)]) -> FunctionCfg {
        FunctionCfg {
            func_name: "test".to_string(),
            start_va: 0x1000,
            end_va: 0x1100,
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
        }
    }

    fn render(blocks: &[LiftedBlock], cfg: &FunctionCfg) -> String {
        let structured = structure_cfg(cfg, blocks);
        let prop = PropResult {
            param_count: 0,
            param_kinds: [ParamKind::Int64; 8],
            returns_value: false,
            var_types: HashMap::new(),
            single_def_vars: HashSet::new(),
        };
        render_function(0x1000, "test", &prop, &structured, false, false)
    }

    #[test]
    fn while_cond_synthesized_from_header() {
        // 0: header (empty, `if (v1 < 10) goto 1 else goto 3`)
        // 1: body -> 2; 2: latch, jump -> 0; 3: exit, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                cond_branch(0x1000, cmp(BinOp::SLt, 1, 10), 1, 3),
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                BlockTerm::Jump {
                    target_block: Some(0),
                    target_va: 0x1000,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 3), (1, 2), (2, 0)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("while (v1 < 10) {"),
            "header condition must become while(cond):\n{out}"
        );
        assert!(!out.contains("while (1)"), "no while(1) fallback:\n{out}");
        let loop_pos = out.find("while (v1 < 10)").unwrap();
        let body_pos = out.find("v2 = 7").expect("body stmt present");
        assert!(loop_pos < body_pos, "body inside the loop:\n{out}");
    }

    #[test]
    fn while_cond_not_synthesized_when_header_has_stmts() {
        // Same shape, but the header computes the tested value
        // (`v1 =...` before the test). Hoisting the test above those
        // statements would change the first iteration, so the loop
        // must stay `while (1)` with the test inside.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 1, Expr::Imm(0))],
                cond_branch(0x1000, cmp(BinOp::SLt, 1, 10), 1, 3),
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                BlockTerm::Jump {
                    target_block: Some(0),
                    target_va: 0x1000,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 3), (1, 2), (2, 0)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("while (1) {"),
            "header with statements must stay while(1):\n{out}"
        );
        assert!(
            out.contains("if (v1 < 10)"),
            "the header test stays inside as an if:\n{out}"
        );
    }

    #[test]
    fn do_while_synthesized_from_latch() {
        // 0: header -> 1; 1: body -> 2; 2: latch
        // (`if (v1 != 0) goto 0 else goto 3`); 3: exit, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 2, Expr::Imm(1))],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 3, Expr::Imm(2))],
                BlockTerm::Fallthrough { next_block: 2 },
            ),
            blk(
                2,
                0x1020,
                vec![],
                cond_branch(0x1020, cmp(BinOp::Ne, 1, 0), 0, 3),
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 2), (2, 0), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("do {"),
            "latch test must become do-while:\n{out}"
        );
        assert!(
            out.contains("} while (v1 != 0);"),
            "latch condition is the do-while test:\n{out}"
        );
        assert!(!out.contains("while (1)"), "no while(1) fallback:\n{out}");
        // Latch-block statements stay in the body, before the test.
        let body_end = out.find("} while (v1 != 0);").unwrap();
        assert!(
            out.find("v2 = 1").unwrap() < body_end && out.find("v3 = 2").unwrap() < body_end,
            "body statements inside the do-while:\n{out}"
        );
    }

    #[test]
    fn for_loop_synthesized_from_counted_pattern() {
        // 0: `v1 = 0` -> 1; 1: header (`if (v1 < 10) goto 2 else 4`)
        // 2: body -> 3; 3: latch (`v1 = v1 + 1`) -> 1; 4: exit.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![assign(0x1000, 1, Expr::Imm(0))],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(
                1,
                0x1010,
                vec![],
                cond_branch(0x1010, cmp(BinOp::SLt, 1, 10), 2, 4),
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 2, Expr::Imm(7))],
                BlockTerm::Fallthrough { next_block: 3 },
            ),
            blk(
                3,
                0x1030,
                vec![assign(
                    0x1030,
                    1,
                    Expr::Binary(BinOp::Add, Box::new(var(1)), Box::new(Expr::Imm(1))),
                )],
                BlockTerm::Fallthrough { next_block: 1 },
            ),
            blk(4, 0x1040, vec![], ret(0x1040)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 2), (1, 4), (2, 3), (3, 1)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("for (v1 = 0; v1 < 10; v1 = v1 + 1) {"),
            "counted loop must become a for:\n{out}"
        );
        assert_eq!(
            out.matches("v1 = 0").count(),
            1,
            "init appears only in the for header:\n{out}"
        );
        assert_eq!(
            out.matches("v1 = v1 + 1").count(),
            1,
            "step appears only in the for header:\n{out}"
        );
        assert!(out.contains("v2 = 7"), "body statement kept:\n{out}");
    }

    #[test]
    fn branch_chain_merges_to_or() {
        // BuyAmmoPistol shape (0x32BB0A0-0x32BB0B8): four branches to
        // the same target 5, each falling through to the next test.
        // 0: entry -> 1; 1: `x0 == 0 -> 5 else 2`
        // 2: `x1 != 0 -> 5 else 3`; 3: `x2 == 0 -> 5 else 4`
        // 4: `x3 != 0 -> 5 else 6`; 5: target; 6: fall-through.
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(3, 0x1030, vec![], cond_branch(0x1030, eq0(2), 5, 4)),
            blk(4, 0x1040, vec![], cond_branch(0x1040, ne0(3), 5, 6)),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("if (x0 == 0 || x1 != 0 || x2 == 0 || x3 != 0) {"),
            "four branches must merge into one || condition:\n{out}"
        );
        assert_eq!(
            out.matches("if (").count(),
            1,
            "exactly one if for the whole chain:\n{out}"
        );
        assert!(
            out.contains("goto label_1050;"),
            "merged if jumps to the common target:\n{out}"
        );
        assert!(out.contains("v10 = 1"), "target block kept:\n{out}");
        assert!(out.contains("v11 = 2"), "fall-through block kept:\n{out}");
    }

    #[test]
    fn branch_chain_not_merged_when_later_link_has_stmts() {
        // Same chain, but the third link computes something first:
        // its statements would be skipped by a full merge, so the
        // four-way merge must not happen. (A shorter merge starting
        // at a later link is fine — its first link's statements were
        // already emitted — so this asserts on the full chain only.)
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(
                3,
                0x1030,
                vec![assign(0x1030, 9, Expr::Imm(3))],
                cond_branch(0x1030, eq0(2), 5, 4),
            ),
            blk(4, 0x1040, vec![], cond_branch(0x1040, ne0(3), 5, 6)),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            !out.contains("x0 == 0 || x1 != 0 || x2 == 0 || x3 != 0"),
            "full chain must not merge past a link with statements:\n{out}"
        );
        assert!(
            out.contains("v9 = 3"),
            "the link's statements must still be emitted:\n{out}"
        );
    }

    #[test]
    fn branch_chain_merges_to_statement_block_destination() {
        // The BuyAmmoPistol shape (0x32BB088 chain): a run of empty
        // test blocks followed by a block that does work. The empty
        // links merge into one `if (c1 || c2 || c3) goto T;` and the
        // work block is the fall-through destination — its statements
        // are emitted right after, in order, never skipped.
        let reg = |r: u8| Expr::Reg { reg: r, bits: 64 };
        let eq0 = |r: u8| Expr::Binary(BinOp::Eq, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let ne0 = |r: u8| Expr::Binary(BinOp::Ne, Box::new(reg(r)), Box::new(Expr::Imm(0)));
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(1, 0x1010, vec![], cond_branch(0x1010, eq0(0), 5, 2)),
            blk(2, 0x1020, vec![], cond_branch(0x1020, ne0(1), 5, 3)),
            blk(3, 0x1030, vec![], cond_branch(0x1030, eq0(2), 5, 4)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 9, Expr::Imm(3))],
                cond_branch(0x1040, ne0(3), 5, 6),
            ),
            blk(
                5,
                0x1050,
                vec![assign(0x1050, 10, Expr::Imm(1))],
                ret(0x1050),
            ),
            blk(
                6,
                0x1060,
                vec![assign(0x1060, 11, Expr::Imm(2))],
                ret(0x1060),
            ),
        ];
        let cfg = cfg_of(&[
            (0, 1),
            (1, 5),
            (1, 2),
            (2, 5),
            (2, 3),
            (3, 5),
            (3, 4),
            (4, 5),
            (4, 6),
        ]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("x0 == 0 || x1 != 0 || x2 == 0"),
            "three empty links merge, work block is the destination:\n{out}"
        );
        assert!(
            out.find("x0 == 0 || x1 != 0 || x2 == 0").unwrap() < out.find("v9 = 3").unwrap(),
            "merged if comes before the destination's statements:\n{out}"
        );
        assert!(
            out.contains("v9 = 3"),
            "destination statements kept:\n{out}"
        );
        assert!(
            out.contains("x3 != 0"),
            "the destination's own branch still runs:\n{out}"
        );
    }

    #[test]
    fn multi_exit_loop_emits_exits_in_order() {
        // Loop {0,1,2} with two exits: 3 (via the latch test) and 4
        // (via a branch in the body). Both exit blocks fall through
        // to 5 (return). Exit 3 is the primary exit; exit 4 must be
        // emitted right after it, not as a far-away island.
        let blocks = vec![
            blk(0, 0x1000, vec![], BlockTerm::Fallthrough { next_block: 1 }),
            blk(
                1,
                0x1010,
                vec![],
                cond_branch(0x1010, cmp(BinOp::Eq, 1, 0), 4, 2),
            ),
            blk(
                2,
                0x1020,
                vec![],
                cond_branch(0x1020, cmp(BinOp::Eq, 2, 0), 3, 0),
            ),
            blk(
                3,
                0x1030,
                vec![assign(0x1030, 10, Expr::Imm(1))],
                BlockTerm::Fallthrough { next_block: 5 },
            ),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 11, Expr::Imm(2))],
                BlockTerm::Fallthrough { next_block: 5 },
            ),
            blk(5, 0x1050, vec![], ret(0x1050)),
        ];
        let cfg = cfg_of(&[(0, 1), (1, 4), (1, 2), (2, 3), (2, 0), (3, 5), (4, 5)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("do {") && out.contains("} while (v2 != 0);"),
            "latch test must become do-while:\n{out}"
        );
        let pos10 = out.find("v10 = 1").expect("exit 1 kept");
        let pos11 = out.find("v11 = 2").expect("exit 2 kept");
        assert!(pos10 < pos11, "primary exit before secondary exit:\n{out}");
        assert!(
            out.contains("goto label_1040;"),
            "branch to the second exit stays a goto inside the loop:\n{out}"
        );
        assert!(
            out.contains("label_1040:"),
            "second exit label is printed adjacently:\n{out}"
        );
        let loop_end = out.find("} while (v2 != 0);").unwrap();
        assert!(
            out.find("goto label_1040;").unwrap() < loop_end,
            "goto to second exit is inside the loop:\n{out}"
        );
    }

    #[test]
    fn switch_case_break_added_when_body_falls_through() {
        // All three cases flow to the merge block 3: each needs a
        // `break` (falling through would run the merge twice — once
        // via the case, once after the switch).
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                BlockTerm::Switch {
                    va: 0x1000,
                    index: var(9),
                    cases: vec![
                        (vec![0], Some(1), 0x1010),
                        (vec![1], Some(2), 0x1020),
                        (vec![2], Some(4), 0x1040),
                    ],
                    default_block: None,
                    default_va: None,
                },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 10, Expr::Imm(1))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 11, Expr::Imm(2))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 12, Expr::Imm(3))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 2), (0, 4), (1, 3), (2, 3), (4, 3)]);
        let out = render(&blocks, &cfg);
        assert_eq!(
            out.matches("break;").count(),
            3,
            "each fall-through case needs a break:\n{out}"
        );
    }

    #[test]
    fn switch_case_break_omitted_after_return_or_goto() {
        // Cases ending in `return` (or a goto, via the merge block
        // already visited) must not get a dead `break` after them.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                BlockTerm::Switch {
                    va: 0x1000,
                    index: var(9),
                    cases: vec![
                        (vec![0], Some(1), 0x1010),
                        (vec![1], Some(2), 0x1020),
                        (vec![2], Some(4), 0x1040),
                    ],
                    default_block: None,
                    default_va: None,
                },
            ),
            blk(
                1,
                0x1010,
                vec![assign(0x1010, 10, Expr::Imm(1))],
                ret(0x1010),
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 11, Expr::Imm(2))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
            blk(
                4,
                0x1040,
                vec![assign(0x1040, 12, Expr::Imm(3))],
                ret(0x1040),
            ),
        ];
        let cfg = cfg_of(&[(0, 1), (0, 2), (0, 4), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert_eq!(
            out.matches("break;").count(),
            0,
            "no dead break after return/goto cases:\n{out}"
        );
        assert!(out.contains("v10 = 1"), "case 0 kept:\n{out}");
        assert!(out.contains("v11 = 2"), "case 1 kept:\n{out}");
        assert!(out.contains("v12 = 3"), "case 2 kept:\n{out}");
    }

    #[test]
    fn switch_bounds_check_does_not_swallow_default() {
        // A bounds check `if (v9 > 12) goto default else goto
        // switch` must not be emitted as an `if` that swallows the
        // default block — the switch must print its `default:` arm.
        // 0: bounds check (true -> 2 default, false -> 1 switch)
        // 1: switch (case 0 -> 3, default -> 2)
        // 2: default body -> 3; 3: merge, return.
        let blocks = vec![
            blk(
                0,
                0x1000,
                vec![],
                cond_branch(0x1000, cmp(BinOp::UGt, 9, 12), 2, 1),
            ),
            blk(
                1,
                0x1010,
                vec![],
                BlockTerm::Switch {
                    va: 0x1010,
                    index: var(9),
                    cases: vec![(vec![0], Some(3), 0x1030)],
                    default_block: Some(2),
                    default_va: Some(0x1020),
                },
            ),
            blk(
                2,
                0x1020,
                vec![assign(0x1020, 10, Expr::Imm(9))],
                BlockTerm::Jump {
                    target_block: Some(3),
                    target_va: 0x1030,
                },
            ),
            blk(3, 0x1030, vec![], ret(0x1030)),
        ];
        let cfg = cfg_of(&[(0, 2), (0, 1), (1, 3), (1, 2), (2, 3)]);
        let out = render(&blocks, &cfg);
        assert!(
            out.contains("switch (v9)"),
            "switch must be printed:\n{out}"
        );
        assert!(
            out.contains("default:"),
            "default arm must be printed:\n{out}"
        );
        assert!(
            out.contains("v10 = 9"),
            "default body must be printed:\n{out}"
        );
        assert!(
            !out.contains("if ("),
            "bounds check must not be emitted as an if:\n{out}"
        );
    }
