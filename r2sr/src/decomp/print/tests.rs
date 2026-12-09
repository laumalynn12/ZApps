
    use super::*;

    fn render_expr(e: &Expr) -> String {
        let mut out = String::new();
        write_expr(&mut out, e, 0, NumStyle::Auto, false);
        out
    }

    #[test]
    fn sxt32_sign_extends_from_bit_31() {
        // `(int64_t)` alone would zero-extend a `uint32_t`
        // inner value; the print must reinterpret the low 32 bits as
        // signed first.
        let e = Expr::Unary(UnaryOp::Sxt32, Box::new(Expr::Var { id: 5, bits: 32 }));
        assert_eq!(render_expr(&e), "(int64_t)(int32_t)v5");
        // Non-atom inner value keeps its parentheses.
        let e2 = Expr::Unary(
            UnaryOp::Sxt32,
            Box::new(Expr::Binary(
                BinOp::Add,
                Box::new(Expr::Arg { index: 1, bits: 32 }),
                Box::new(Expr::Imm(1)),
            )),
        );
        assert_eq!(render_expr(&e2), "(int64_t)(int32_t)(a2 + 1)");
        // The other sign/zero-extension casts are unchanged.
        assert_eq!(
            render_expr(&Expr::Unary(
                UnaryOp::Zxt32,
                Box::new(Expr::Var { id: 5, bits: 32 })
            )),
            "(uint32_t)v5"
        );
    }

    #[test]
    fn raw_prints_comment_placeholder_not_identifier() {
        // `cond_b.hi` is not valid C at all and keeps the
        // comment-marked `0` form. Bare identifiers (`switch_idx`,
        // `indirect_target`, `stxr_status`) print verbatim: they are
        // undefined names, but conditions like `stxr_status != 0`
        // stay readable instead of collapsing to `0 != 0`.
        assert_eq!(
            render_expr(&Expr::Raw("cond_b.hi".to_string())),
            "/* raw: cond_b.hi */ 0"
        );
        assert_eq!(
            render_expr(&Expr::Raw("switch_idx".to_string())),
            "switch_idx"
        );
        assert_eq!(
            render_expr(&Expr::Raw("indirect_target".to_string())),
            "indirect_target"
        );
        assert_eq!(
            render_expr(&Expr::Raw("stxr_status".to_string())),
            "stxr_status"
        );
        // A comment terminator inside the text must not break out.
        assert_eq!(
            render_expr(&Expr::Raw("a*/b".to_string())),
            "/* raw: a* /b */ 0"
        );
        // Genuine values still print verbatim: float literals and
        // FP/SIMD register names.
        assert_eq!(render_expr(&Expr::Raw("2.0".to_string())), "2.0");
        assert_eq!(render_expr(&Expr::Raw("0.0".to_string())), "0.0");
        assert_eq!(render_expr(&Expr::Raw("s0".to_string())), "s0");
        assert_eq!(render_expr(&Expr::Raw("d12".to_string())), "d12");
    }

    #[test]
    fn or_of_conditions_prints_logical_or() {
        // An `Or` of two comparisons is 0/1-valued, so it prints as
        // logical `||` (with short-circuit semantics) rather than `|`.
        let cmp = |id: u32| {
            Expr::Binary(
                BinOp::Eq,
                Box::new(Expr::Var { id, bits: 64 }),
                Box::new(Expr::Imm(0)),
            )
        };
        let e = Expr::Binary(BinOp::Or, Box::new(cmp(1)), Box::new(cmp(2)));
        assert_eq!(render_expr(&e), "v1 == 0 || v2 == 0");
        // A plain `Or` of non-conditions still prints `|`.
        let e2 = Expr::Binary(
            BinOp::Or,
            Box::new(Expr::Var { id: 1, bits: 64 }),
            Box::new(Expr::Var { id: 2, bits: 64 }),
        );
        assert_eq!(render_expr(&e2), "v1 | v2");
        // A `||` under a bitwise parent needs parentheses (`||`
        // binds looser than `|`).
        let e3 = Expr::Binary(
            BinOp::Or,
            Box::new(e),
            Box::new(Expr::Var { id: 3, bits: 64 }),
        );
        assert_eq!(render_expr(&e3), "(v1 == 0 || v2 == 0) | v3");
    }

    #[test]
    fn depth_overflow_prints_parenthesized_placeholder() {
        // A literal `...` is not a valid C expression.
        let mut e = Expr::Imm(1);
        for _ in 0..24 {
            e = Expr::Binary(BinOp::Add, Box::new(e), Box::new(Expr::Imm(1)));
        }
        let out = render_expr(&e);
        assert!(
            out.contains("(/* truncated */ 0)"),
            "depth overflow must print a parenthesized placeholder: {out}"
        );
        assert!(
            !out.contains("..."),
            "no bare `...` may remain in the output: {out}"
        );
    }

    #[test]
    fn field_access_cast_wraps_whole_access() {
        // `(int)a1->field_0x10` only works because `->` binds
        // tighter than the cast; the cast must wrap the whole access.
        let e = Expr::Field {
            base: Box::new(Expr::Arg { index: 0, bits: 64 }),
            off: 0x10,
            width: 4,
            signed: true,
        };
        assert_eq!(render_expr(&e), "(int)(a1->field_0x10)");
        let e2 = Expr::Field {
            base: Box::new(Expr::Arg { index: 0, bits: 64 }),
            off: 0x10,
            width: 4,
            signed: false,
        };
        assert_eq!(render_expr(&e2), "a1->field_0x10");
    }
