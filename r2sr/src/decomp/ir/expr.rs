use super::*;

#[derive(Debug, Clone)]
pub enum Expr {
    Imm(u64),
    SImm(i64),
    /// IEEE-754 floating-point constant (stored as `f64`; an `F32`
    /// value is the `f64` widening of the `f32` bits, so `2.0` prints
    /// exactly and folding stays exact for the constants codegen emits).
    FImm(f64),
    Arg {
        index: u8,
        bits: u8,
    },
    /// An incoming FP argument register (`sN`/`dN`, AAPCS FP arg `N`).
    /// Distinct from `Arg` (GPR `xN`/`wN`): `s0` and `x0` are different
    /// registers that happen to share a parameter slot number.
    FArg {
        index: u8,
        bits: u8,
    },
    Var {
        id: u32,
        bits: u8,
    },
    Reg {
        reg: u8,
        bits: u8,
    },
    StrLit(String),
    Sym {
        va: u64,
        name: String,
    },
    Field {
        base: Box<Expr>,
        off: i64,
        width: u8,
        signed: bool,
    },
    Load {
        addr: Box<Expr>,
        width: u8,
        signed: bool,
    },
    Unary(UnaryOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Ternary {
        cond: Box<Expr>,
        t: Box<Expr>,
        f: Box<Expr>,
    },
    Call {
        target_va: Option<u64>,
        target: String,
        args: Vec<Expr>,
    },
    Raw(String),
}

impl Expr {
    pub fn depth(&self) -> usize {
        self.depth_bounded(MAX_EXPR_DEPTH + 4)
    }

    fn depth_bounded(&self, limit: usize) -> usize {
        if limit == 0 {
            return 0;
        }
        match self {
            Expr::Imm(_)
            | Expr::SImm(_)
            | Expr::FImm(_)
            | Expr::Arg { .. }
            | Expr::FArg { .. }
            | Expr::Var { .. }
            | Expr::Reg { .. }
            | Expr::StrLit(_)
            | Expr::Sym { .. }
            | Expr::Raw(_) => 1,
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                1 + base.depth_bounded(limit - 1)
            }
            Expr::Binary(_, a, b) => 1 + a.depth_bounded(limit - 1).max(b.depth_bounded(limit - 1)),
            Expr::Ternary { cond, t, f } => {
                1 + cond
                    .depth_bounded(limit - 1)
                    .max(t.depth_bounded(limit - 1))
                    .max(f.depth_bounded(limit - 1))
            }
            Expr::Call { args, .. } => {
                let mut m = 0usize;
                for a in args {
                    m = m.max(a.depth_bounded(limit - 1));
                }
                1 + m
            }
        }
    }

    pub fn has_memory_or_call(&self) -> bool {
        match self {
            Expr::Load { .. } | Expr::Field { .. } | Expr::Call { .. } => true,
            Expr::Unary(_, e) => e.has_memory_or_call(),
            Expr::Binary(_, a, b) => a.has_memory_or_call() || b.has_memory_or_call(),
            Expr::Ternary { cond, t, f } => {
                cond.has_memory_or_call() || t.has_memory_or_call() || f.has_memory_or_call()
            }
            _ => false,
        }
    }

    pub fn is_trivial_atom(&self) -> bool {
        matches!(
            self,
            Expr::Imm(_)
                | Expr::SImm(_)
                | Expr::FImm(_)
                | Expr::Arg { .. }
                | Expr::FArg { .. }
                | Expr::Var { .. }
                | Expr::StrLit(_)
                | Expr::Sym { .. }
        )
    }

    pub fn invert_condition(self) -> Expr {
        match self {
            Expr::Unary(UnaryOp::LogNot, inner) => *inner,
            Expr::Binary(op, a, b) => {
                if let Some(inv) = op.invert_cmp() {
                    Expr::Binary(inv, a, b)
                } else {
                    Expr::Unary(UnaryOp::LogNot, Box::new(Expr::Binary(op, a, b)))
                }
            }
            other => Expr::Unary(UnaryOp::LogNot, Box::new(other)),
        }
    }

    pub fn collect_regs_mask(&self, mask: &mut u32) {
        match self {
            Expr::Reg { reg, .. } if *reg < 31 => {
                *mask |= 1u32 << *reg;
            }
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.collect_regs_mask(mask);
            }
            Expr::Binary(_, a, b) => {
                a.collect_regs_mask(mask);
                b.collect_regs_mask(mask);
            }
            Expr::Ternary { cond, t, f } => {
                cond.collect_regs_mask(mask);
                t.collect_regs_mask(mask);
                f.collect_regs_mask(mask);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    a.collect_regs_mask(mask);
                }
            }
            _ => {}
        }
    }
}

impl Expr {
    pub fn map_vars(self, f: &mut dyn FnMut(u32, u8) -> Expr) -> Expr {
        if self.depth() >= MAX_EXPR_DEPTH {
            return self;
        }
        match self {
            Expr::Var { id, bits } => f(id, bits),
            Expr::Field {
                base,
                off,
                width,
                signed,
            } => Expr::Field {
                base: Box::new(base.map_vars(f)),
                off,
                width,
                signed,
            },
            Expr::Load {
                addr,
                width,
                signed,
            } => Expr::Load {
                addr: Box::new(addr.map_vars(f)),
                width,
                signed,
            },
            Expr::Unary(op, e) => Expr::Unary(op, Box::new(e.map_vars(f))),
            Expr::Binary(op, a, b) => {
                Expr::Binary(op, Box::new(a.map_vars(f)), Box::new(b.map_vars(f)))
            }
            Expr::Ternary { cond, t, f: f_expr } => Expr::Ternary {
                cond: Box::new(cond.map_vars(f)),
                t: Box::new(t.map_vars(f)),
                f: Box::new(f_expr.map_vars(f)),
            },
            Expr::Call {
                target_va,
                target,
                args,
            } => Expr::Call {
                target_va,
                target,
                args: args.into_iter().map(|a| a.map_vars(f)).collect(),
            },
            other => other,
        }
    }

    pub fn rewrite_regs(self, f: &mut dyn FnMut(u8, u8) -> Expr) -> Expr {
        if self.depth() >= MAX_EXPR_DEPTH {
            return self;
        }
        match self {
            Expr::Reg { reg, bits } => f(reg, bits),
            Expr::Field {
                base,
                off,
                width,
                signed,
            } => Expr::Field {
                base: Box::new(base.rewrite_regs(f)),
                off,
                width,
                signed,
            },
            Expr::Load {
                addr,
                width,
                signed,
            } => Expr::Load {
                addr: Box::new(addr.rewrite_regs(f)),
                width,
                signed,
            },
            Expr::Unary(op, e) => Expr::Unary(op, Box::new(e.rewrite_regs(f))),
            Expr::Binary(op, a, b) => {
                Expr::Binary(op, Box::new(a.rewrite_regs(f)), Box::new(b.rewrite_regs(f)))
            }
            Expr::Ternary { cond, t, f: f_expr } => Expr::Ternary {
                cond: Box::new(cond.rewrite_regs(f)),
                t: Box::new(t.rewrite_regs(f)),
                f: Box::new(f_expr.rewrite_regs(f)),
            },
            Expr::Call {
                target_va,
                target,
                args,
            } => Expr::Call {
                target_va,
                target,
                args: args.into_iter().map(|a| a.rewrite_regs(f)).collect(),
            },
            other => other,
        }
    }

    pub fn collect_vars(&self, out: &mut Vec<u32>) {
        match self {
            Expr::Var { id, .. } => out.push(*id),
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.collect_vars(out);
            }
            Expr::Binary(_, a, b) => {
                a.collect_vars(out);
                b.collect_vars(out);
            }
            Expr::Ternary { cond, t, f } => {
                cond.collect_vars(out);
                t.collect_vars(out);
                f.collect_vars(out);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    a.collect_vars(out);
                }
            }
            _ => {}
        }
    }

    pub fn count_var_uses(&self, target_id: u32) -> usize {
        match self {
            Expr::Var { id, .. } if *id == target_id => 1,
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.count_var_uses(target_id)
            }
            Expr::Binary(_, a, b) => a.count_var_uses(target_id) + b.count_var_uses(target_id),
            Expr::Ternary { cond, t, f } => {
                cond.count_var_uses(target_id)
                    + t.count_var_uses(target_id)
                    + f.count_var_uses(target_id)
            }
            Expr::Call { args, .. } => args.iter().map(|a| a.count_var_uses(target_id)).sum(),
            _ => 0,
        }
    }

    pub fn collect_arg_usage(&self, usage: &mut [ArgUsage; 8]) {
        match self {
            Expr::Arg { index, bits } if (*index as usize) < 8 => {
                if *bits == 32 {
                    usage[*index as usize].read_32 = true;
                } else {
                    usage[*index as usize].read_64 = true;
                }
            }
            Expr::FArg { index, bits } if (*index as usize) < 8 => {
                if *bits == 32 {
                    usage[*index as usize].read_f32 = true;
                } else {
                    usage[*index as usize].read_f64 = true;
                }
            }
            Expr::Field { base, .. } => {
                mark_ptr_base_arg(base, usage);
                base.collect_arg_usage(usage);
            }
            Expr::Load { addr, .. } => {
                mark_ptr_base_arg(addr, usage);
                addr.collect_arg_usage(usage);
            }
            Expr::Unary(_, e) => e.collect_arg_usage(usage),
            Expr::Binary(_, a, b) => {
                a.collect_arg_usage(usage);
                b.collect_arg_usage(usage);
            }
            Expr::Ternary { cond, t, f } => {
                cond.collect_arg_usage(usage);
                t.collect_arg_usage(usage);
                f.collect_arg_usage(usage);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    a.collect_arg_usage(usage);
                }
            }
            _ => {}
        }
    }

    /// Rewrites `Raw("sN"/"dN"/...)` FP-register reads through `f`
    /// (used by `prop` to connect a cross-block FP read to its SSA
    /// slot); every other expression shape is preserved, and the
    /// depth guard mirrors `map_vars` so a rewrite can never dangle.
    pub fn rewrite_fp_reads(self, f: &mut dyn FnMut(u8, u8) -> Expr) -> Expr {
        if self.depth() >= MAX_EXPR_DEPTH {
            return self;
        }
        match self {
            Expr::Raw(s) => match parse_fp_reg_name(&s) {
                Some((r, bits)) => f(r, bits),
                None => Expr::Raw(s),
            },
            Expr::Field {
                base,
                off,
                width,
                signed,
            } => Expr::Field {
                base: Box::new(base.rewrite_fp_reads(f)),
                off,
                width,
                signed,
            },
            Expr::Load {
                addr,
                width,
                signed,
            } => Expr::Load {
                addr: Box::new(addr.rewrite_fp_reads(f)),
                width,
                signed,
            },
            Expr::Unary(op, e) => Expr::Unary(op, Box::new(e.rewrite_fp_reads(f))),
            Expr::Binary(op, a, b) => Expr::Binary(
                op,
                Box::new(a.rewrite_fp_reads(f)),
                Box::new(b.rewrite_fp_reads(f)),
            ),
            Expr::Ternary { cond, t, f: f_expr } => Expr::Ternary {
                cond: Box::new(cond.rewrite_fp_reads(f)),
                t: Box::new(t.rewrite_fp_reads(f)),
                f: Box::new(f_expr.rewrite_fp_reads(f)),
            },
            Expr::Call {
                target_va,
                target,
                args,
            } => Expr::Call {
                target_va,
                target,
                args: args.into_iter().map(|a| a.rewrite_fp_reads(f)).collect(),
            },
            other => other,
        }
    }

    /// Collects every FP-register name (`sN`/`dN`/`qN`/…) appearing as
    /// a `Raw` read inside this expression.
    pub fn collect_fp_raws(&self, out: &mut Vec<(u8, u8)>) {
        match self {
            Expr::Raw(s) => {
                if let Some((r, bits)) = parse_fp_reg_name(s) {
                    out.push((r, bits));
                }
            }
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.collect_fp_raws(out);
            }
            Expr::Binary(_, a, b) => {
                a.collect_fp_raws(out);
                b.collect_fp_raws(out);
            }
            Expr::Ternary { cond, t, f } => {
                cond.collect_fp_raws(out);
                t.collect_fp_raws(out);
                f.collect_fp_raws(out);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    a.collect_fp_raws(out);
                }
            }
            _ => {}
        }
    }
}

