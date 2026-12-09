use super::*;

#[derive(Debug, Clone)]
pub struct CmpFlags {
    pub lhs: Expr,
    pub rhs: Expr,
    pub is_tst: bool,
    /// Set for `ccmp`/`ccmn` : `(gate_cc, gate_prev, else_nzcv)`.
    /// The comparison in `lhs`/`rhs` only takes effect when `gate_cc`
    /// holds under `gate_prev` (the flags before the `ccmp`); when the
    /// gate is false the NZCV flags are the 4-bit `else_nzcv` immediate
    /// (`N`=bit 3, `Z`=bit 2, `C`=bit 1, `V`=bit 0). `None` for plain
    /// `cmp`/`cmn`/`tst`/`adds`/`subs` comparisons.
    pub gate: Option<(CondCode, Box<CmpFlags>, u8)>,
}

impl CmpFlags {
    /// Plain (ungated) comparison flags.
    pub fn plain(lhs: Expr, rhs: Expr, is_tst: bool) -> Self {
        CmpFlags {
            lhs,
            rhs,
            is_tst,
            gate: None,
        }
    }

    /// Evaluates a condition code against a constant NZCV value
    /// (`N`=bit 3, `Z`=bit 2, `C`=bit 1, `V`=bit 0).
    pub fn eval_const_nzcv(nzcv: u8, cc: CondCode) -> bool {
        let n = nzcv & 0x8 != 0;
        let z = nzcv & 0x4 != 0;
        let c = nzcv & 0x2 != 0;
        let v = nzcv & 0x1 != 0;
        match cc {
            CondCode::Eq => z,
            CondCode::Ne => !z,
            CondCode::Hs => c,
            CondCode::Lo => !c,
            CondCode::Mi => n,
            CondCode::Pl => !n,
            CondCode::Vs => v,
            CondCode::Vc => !v,
            CondCode::Hi => c && !z,
            CondCode::Ls => !c || z,
            CondCode::Ge => n == v,
            CondCode::Lt => n != v,
            CondCode::Gt => !z && n == v,
            CondCode::Le => z || n != v,
            CondCode::Al => true,
        }
    }

    pub fn to_cond_expr(&self, cc: CondCode) -> Expr {
        if let Some((gate_cc, gate_prev, else_nzcv)) = &self.gate {
            // Flags after `ccmp`: gate ? this comparison : constant nzcv.
            let gate_expr = gate_prev.to_cond_expr(*gate_cc);
            let t = self.eval_comparison(cc);
            let f = Expr::Imm(u64::from(CmpFlags::eval_const_nzcv(*else_nzcv, cc)));
            return Expr::Ternary {
                cond: Box::new(gate_expr),
                t: Box::new(t),
                f: Box::new(f),
            };
        }
        self.eval_comparison(cc)
    }

    /// Evaluates `cc` against the comparison in `lhs`/`rhs` (ignoring
    /// any `gate`); the pre-existing `to_cond_expr` body.
    fn eval_comparison(&self, cc: CondCode) -> Expr {
        if self.is_tst {
            let masked = Expr::Binary(
                BinOp::And,
                Box::new(self.lhs.clone()),
                Box::new(self.rhs.clone()),
            );
            return match cc {
                CondCode::Eq => Expr::Binary(BinOp::Eq, Box::new(masked), Box::new(Expr::Imm(0))),
                CondCode::Ne => Expr::Binary(BinOp::Ne, Box::new(masked), Box::new(Expr::Imm(0))),
                CondCode::Mi => Expr::Binary(BinOp::SLt, Box::new(masked), Box::new(Expr::Imm(0))),
                CondCode::Pl => Expr::Binary(BinOp::SGe, Box::new(masked), Box::new(Expr::Imm(0))),
                _ => Expr::Binary(BinOp::Ne, Box::new(masked), Box::new(Expr::Imm(0))),
            };
        }
        let op = match cc {
            CondCode::Eq => BinOp::Eq,
            CondCode::Ne => BinOp::Ne,
            CondCode::Ge => BinOp::SGe,
            CondCode::Lt => BinOp::SLt,
            CondCode::Gt => BinOp::SGt,
            CondCode::Le => BinOp::SLe,
            CondCode::Hs => BinOp::UGe,
            CondCode::Lo => BinOp::ULt,
            CondCode::Hi => BinOp::UGt,
            CondCode::Ls => BinOp::ULe,
            CondCode::Mi => BinOp::SLt,
            CondCode::Pl => BinOp::SGe,
            CondCode::Vs | CondCode::Vc => BinOp::Ne,
            CondCode::Al => return Expr::Imm(1),
        };
        Expr::Binary(op, Box::new(self.lhs.clone()), Box::new(self.rhs.clone()))
    }
}

#[derive(Debug, Clone)]
pub enum LVal {
    Reg { reg: u8, bits: u8 },
    Var { id: u32, ty: ValType },
    Field { base: Expr, off: i64, width: u8 },
    Mem { addr: Expr, width: u8 },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign {
        va: u64,
        dst: LVal,
        src: Expr,
        ty: ValType,
    },
    Call {
        va: u64,
        ret_reg: Option<u8>,
        ret_var: Option<(u32, ValType)>,
        target_va: Option<u64>,
        target: String,
        args: Vec<Expr>,
        is_tail: bool,
    },
    Return {
        va: u64,
        value: Option<Expr>,
    },
    Asm {
        va: u64,
        text: String,
        /// GPR write mask (`a64_regs_written`, bit `r` = `xR` written).
        /// `prop` invalidates these slots so a later read never reuses a
        /// stale value; 0 when unknown.
        writes: u32,
    },
}

#[derive(Debug, Clone)]
pub enum BlockTerm {
    Fallthrough {
        next_block: usize,
    },
    Jump {
        target_block: Option<usize>,
        target_va: u64,
    },
    CondBranch {
        va: u64,
        cond: Expr,
        true_block: Option<usize>,
        true_va: u64,
        false_block: Option<usize>,
        false_va: u64,
    },
    Switch {
        va: u64,
        index: Expr,
        cases: Vec<(Vec<usize>, Option<usize>, u64)>,
        default_block: Option<usize>,
        default_va: Option<u64>,
    },
    Return {
        va: u64,
        value: Option<Expr>,
    },
    TailCall {
        va: u64,
        target_va: Option<u64>,
        target: String,
        args: Vec<Expr>,
    },
    NoreturnCall {
        va: u64,
    },
    IndirectJump {
        va: u64,
        target: Expr,
    },
    Truncated {
        va: u64,
    },
}

#[derive(Debug, Clone)]
pub struct LiftedBlock {
    pub id: usize,
    pub start_va: u64,
    pub end_va: u64,
    pub stmts: Vec<Stmt>,
    pub term: BlockTerm,
    pub regs_read: u32,
    pub regs_written: u32,
}
