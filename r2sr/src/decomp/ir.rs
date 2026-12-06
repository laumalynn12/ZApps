//! Intermediate representation for lightweight C-like decompilation.

pub const REG_FP: u8 = 29;
pub const REG_LR: u8 = 30;
pub const REG_SP: u8 = 31;
pub const REG_ZERO: u8 = 32;
pub const MAX_EXPR_DEPTH: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    AShr,
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    BitAndNz,
    BitAndZ,
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::SDiv | BinOp::UDiv => "/",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr | BinOp::AShr => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::SLt | BinOp::ULt => "<",
            BinOp::SLe | BinOp::ULe => "<=",
            BinOp::SGt | BinOp::UGt => ">",
            BinOp::SGe | BinOp::UGe => ">=",
            BinOp::BitAndNz => "&",
            BinOp::BitAndZ => "&",
        }
    }

    pub fn is_cmp(self) -> bool {
        matches!(
            self,
            BinOp::Eq
                | BinOp::Ne
                | BinOp::SLt
                | BinOp::SLe
                | BinOp::SGt
                | BinOp::SGe
                | BinOp::ULt
                | BinOp::ULe
                | BinOp::UGt
                | BinOp::UGe
                | BinOp::BitAndNz
                | BinOp::BitAndZ
        )
    }

    pub fn invert_cmp(self) -> Option<Self> {
        Some(match self {
            BinOp::Eq => BinOp::Ne,
            BinOp::Ne => BinOp::Eq,
            BinOp::SLt => BinOp::SGe,
            BinOp::SGe => BinOp::SLt,
            BinOp::SLe => BinOp::SGt,
            BinOp::SGt => BinOp::SLe,
            BinOp::ULt => BinOp::UGe,
            BinOp::UGe => BinOp::ULt,
            BinOp::ULe => BinOp::UGt,
            BinOp::UGt => BinOp::ULe,
            BinOp::BitAndNz => BinOp::BitAndZ,
            BinOp::BitAndZ => BinOp::BitAndNz,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    BitNot,
    LogNot,
    Sxt8,
    Sxt16,
    Sxt32,
    Zxt8,
    Zxt16,
    Zxt32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondCode {
    Eq,
    Ne,
    Hs,
    Lo,
    Mi,
    Pl,
    Vs,
    Vc,
    Hi,
    Ls,
    Ge,
    Lt,
    Gt,
    Le,
    Al,
}

impl CondCode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eq" => Some(CondCode::Eq),
            "ne" => Some(CondCode::Ne),
            "hs" | "cs" => Some(CondCode::Hs),
            "lo" | "cc" => Some(CondCode::Lo),
            "mi" => Some(CondCode::Mi),
            "pl" => Some(CondCode::Pl),
            "vs" => Some(CondCode::Vs),
            "vc" => Some(CondCode::Vc),
            "hi" => Some(CondCode::Hi),
            "ls" => Some(CondCode::Ls),
            "ge" => Some(CondCode::Ge),
            "lt" => Some(CondCode::Lt),
            "gt" => Some(CondCode::Gt),
            "le" => Some(CondCode::Le),
            "al" => Some(CondCode::Al),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    Imm(u64),
    SImm(i64),
    Arg(u8),
    Var(u32),
    Reg(u8),
    StrLit(String),
    Sym { va: u64, name: String },
    Field { base: Box<Expr>, off: i64, width: u8 },
    Load { addr: Box<Expr>, width: u8, signed: bool },
    Unary(UnaryOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Ternary { cond: Box<Expr>, t: Box<Expr>, f: Box<Expr> },
    Call { target_va: Option<u64>, target: String, args: Vec<Expr> },
    Raw(String),
}

impl Expr {
    pub fn reg_or_arg(r: u8, is_entry_arg_hint: bool) -> Self {
        if r == REG_ZERO {
            Expr::Imm(0)
        } else if is_entry_arg_hint && r < 8 {
            Expr::Arg(r)
        } else {
            Expr::Reg(r)
        }
    }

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
            | Expr::Arg(_)
            | Expr::Var(_)
            | Expr::Reg(_)
            | Expr::StrLit(_)
            | Expr::Sym { .. }
            | Expr::Raw(_) => 1,
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                1 + base.depth_bounded(limit - 1)
            }
            Expr::Binary(_, a, b) => {
                1 + a
                    .depth_bounded(limit - 1)
                    .max(b.depth_bounded(limit - 1))
            }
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
                | Expr::Arg(_)
                | Expr::Var(_)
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

    pub fn count_reg_uses(&self, reg: u8) -> usize {
        match self {
            Expr::Reg(r) if *r == reg => 1,
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.count_reg_uses(reg)
            }
            Expr::Binary(_, a, b) => a.count_reg_uses(reg) + b.count_reg_uses(reg),
            Expr::Ternary { cond, t, f } => {
                cond.count_reg_uses(reg) + t.count_reg_uses(reg) + f.count_reg_uses(reg)
            }
            Expr::Call { args, .. } => args.iter().map(|a| a.count_reg_uses(reg)).sum(),
            _ => 0,
        }
    }

    pub fn subst_reg(self, reg: u8, replacement: &Expr) -> Expr {
        if self.depth() >= MAX_EXPR_DEPTH {
            return self;
        }
        match self {
            Expr::Reg(r) if r == reg => replacement.clone(),
            Expr::Field { base, off, width } => Expr::Field {
                base: Box::new(base.subst_reg(reg, replacement)),
                off,
                width,
            },
            Expr::Load { addr, width, signed } => Expr::Load {
                addr: Box::new(addr.subst_reg(reg, replacement)),
                width,
                signed,
            },
            Expr::Unary(op, e) => Expr::Unary(op, Box::new(e.subst_reg(reg, replacement))),
            Expr::Binary(op, a, b) => Expr::Binary(
                op,
                Box::new(a.subst_reg(reg, replacement)),
                Box::new(b.subst_reg(reg, replacement)),
            ),
            Expr::Ternary { cond, t, f } => Expr::Ternary {
                cond: Box::new(cond.subst_reg(reg, replacement)),
                t: Box::new(t.subst_reg(reg, replacement)),
                f: Box::new(f.subst_reg(reg, replacement)),
            },
            Expr::Call { target_va, target, args } => Expr::Call {
                target_va,
                target,
                args: args.into_iter().map(|a| a.subst_reg(reg, replacement)).collect(),
            },
            other => other,
        }
    }

    pub fn collect_arg_indices(&self, mask: &mut u8) {
        match self {
            Expr::Arg(i) if *i < 8 => {
                *mask |= 1u8 << *i;
            }
            Expr::Field { base, .. } | Expr::Load { addr: base, .. } | Expr::Unary(_, base) => {
                base.collect_arg_indices(mask);
            }
            Expr::Binary(_, a, b) => {
                a.collect_arg_indices(mask);
                b.collect_arg_indices(mask);
            }
            Expr::Ternary { cond, t, f } => {
                cond.collect_arg_indices(mask);
                t.collect_arg_indices(mask);
                f.collect_arg_indices(mask);
            }
            Expr::Call { args, .. } => {
                for a in args {
                    a.collect_arg_indices(mask);
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct CmpFlags {
    pub lhs: Expr,
    pub rhs: Expr,
    pub is_tst: bool,
}

impl CmpFlags {
    pub fn to_cond_expr(&self, cc: CondCode) -> Expr {
        if self.is_tst {
            let masked = Expr::Binary(BinOp::And, Box::new(self.lhs.clone()), Box::new(self.rhs.clone()));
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
    Reg(u8),
    Var(u32),
    Field { base: Expr, off: i64, width: u8 },
    Mem { addr: Expr, width: u8 },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign { va: u64, dst: LVal, src: Expr },
    Call {
        va: u64,
        ret_reg: Option<u8>,
        ret_var: Option<u32>,
        target_va: Option<u64>,
        target: String,
        args: Vec<Expr>,
        is_tail: bool,
    },
    Return { va: u64, value: Option<Expr> },
    Asm { va: u64, text: String },
}

#[derive(Debug, Clone)]
pub enum BlockTerm {
    Fallthrough { next_block: usize },
    Jump { target_block: Option<usize>, target_va: u64 },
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
    Return { va: u64, value: Option<Expr> },
    TailCall { va: u64, target_va: Option<u64>, target: String, args: Vec<Expr> },
    NoreturnCall { va: u64 },
    IndirectJump { va: u64, target: Expr },
    Truncated { va: u64 },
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

pub fn parse_a64_reg(tok: &str) -> Option<u8> {
    let clean = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    match clean.as_str() {
        "fp" | "x29" | "w29" => Some(REG_FP),
        "lr" | "x30" | "w30" => Some(REG_LR),
        "sp" | "wsp" => Some(REG_SP),
        "xzr" | "wzr" => Some(REG_ZERO),
        _ => {
            if let Some(rest) = clean.strip_prefix('x').or_else(|| clean.strip_prefix('w')) {
                if let Ok(n) = rest.parse::<u8>() {
                    if n <= 30 {
                        return Some(n);
                    }
                }
            }
            None
        }
    }
}

pub fn parse_imm_u64(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches('#').trim_end_matches('!').trim();
    if let Some(neg) = t.strip_prefix('-') {
        let abs = parse_unsigned_literal(neg)?;
        return Some((-(abs as i64)) as u64);
    }
    parse_unsigned_literal(t)
}

pub fn parse_imm_i64(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_start_matches('#').trim_end_matches('!').trim();
    if let Some(neg) = t.strip_prefix('-') {
        let abs = parse_unsigned_literal(neg)?;
        return Some(-(abs as i64));
    }
    parse_unsigned_literal(t).map(|u| u as i64)
}

fn parse_unsigned_literal(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Sanitizes an ELF symbol or demangled name into a compact clickable identifier.
pub fn format_func_ident(raw: &str, fallback_va: u64) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return format!("sub_{fallback_va:x}");
    }
    // Strip parameter lists if C++ demangler emitted them, keeping Foo::Bar cleanly readable
    let head = if let Some(idx) = trimmed.find('(') {
        let prefix = trimmed[..idx].trim();
        if prefix.is_empty() { trimmed } else { prefix }
    } else {
        trimmed
    };
    let head = head.strip_suffix("@plt").or_else(|| head.strip_suffix("@got")).unwrap_or(head);
    let last = head.rsplit_once(' ').map(|(_, r)| r).unwrap_or(head);
    let clean = last.replace("::", "_").replace("$$", "_");
    let mut out = String::with_capacity(clean.len().min(72));
    for ch in clean.chars().take(72) {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            out.push(ch);
        } else if ch == '.' || ch == '~' {
            out.push('_');
        }
    }
    if out.is_empty() {
        format!("sub_{fallback_va:x}")
    } else {
        out
    }
}
