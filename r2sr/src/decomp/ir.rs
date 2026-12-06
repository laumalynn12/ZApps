//! Intermediate representation for lightweight C-like decompilation.

pub const REG_FP: u8 = 29;
pub const REG_LR: u8 = 30;
pub const REG_SP: u8 = 31;
pub const REG_ZERO: u8 = 32;
pub const MAX_EXPR_DEPTH: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValType {
    Unknown,
    I32,
    U32,
    I64,
    U64,
    Ptr,
}

impl ValType {
    pub fn from_load(width: u8, signed: bool) -> Self {
        match (width, signed) {
            (1 | 2 | 4, true) => ValType::I32,
            (1 | 2 | 4, false) => ValType::U32,
            (_, true) => ValType::I64,
            (_, false) => ValType::U64,
        }
    }

    pub fn from_bits(bits: u8, signed: bool) -> Self {
        match (bits, signed) {
            (32, true) => ValType::I32,
            (32, false) => ValType::U32,
            (_, true) => ValType::I64,
            (_, false) => ValType::U64,
        }
    }

    pub fn ctype(self) -> &'static str {
        match self {
            ValType::I32 => "int",
            ValType::U32 => "uint32_t",
            ValType::I64 | ValType::Unknown => "int64_t",
            ValType::U64 => "uint64_t",
            ValType::Ptr => "char *",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ArgUsage {
    pub read_64: bool,
    pub read_32: bool,
    pub used_as_ptr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    MulWideS,
    MulWideU,
    SDiv,
    UDiv,
    SMod,
    UMod,
    And,
    Or,
    Xor,
    Shl,
    UShr32,
    UShr64,
    AShr32,
    AShr64,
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
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul | BinOp::MulWideS | BinOp::MulWideU => "*",
            BinOp::SDiv | BinOp::UDiv => "/",
            BinOp::SMod | BinOp::UMod => "%",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::UShr32 | BinOp::UShr64 | BinOp::AShr32 | BinOp::AShr64 => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::SLt | BinOp::ULt => "<",
            BinOp::SLe | BinOp::ULe => "<=",
            BinOp::SGt | BinOp::UGt => ">",
            BinOp::SGe | BinOp::UGe => ">=",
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
    Arg { index: u8, bits: u8 },
    Var { id: u32, bits: u8 },
    Reg { reg: u8, bits: u8 },
    StrLit(String),
    Sym { va: u64, name: String },
    Field { base: Box<Expr>, off: i64, width: u8, signed: bool },
    Load { addr: Box<Expr>, width: u8, signed: bool },
    Unary(UnaryOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Ternary { cond: Box<Expr>, t: Box<Expr>, f: Box<Expr> },
    Call { target_va: Option<u64>, target: String, args: Vec<Expr> },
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
            | Expr::Arg { .. }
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
                | Expr::Arg { .. }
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
            Expr::Field { base, off, width, signed } => Expr::Field {
                base: Box::new(base.map_vars(f)),
                off,
                width,
                signed,
            },
            Expr::Load { addr, width, signed } => Expr::Load {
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
            Expr::Call { target_va, target, args } => Expr::Call {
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
            Expr::Field { base, off, width, signed } => Expr::Field {
                base: Box::new(base.rewrite_regs(f)),
                off,
                width,
                signed,
            },
            Expr::Load { addr, width, signed } => Expr::Load {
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
            Expr::Call { target_va, target, args } => Expr::Call {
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
            Expr::Binary(_, a, b) => {
                a.count_var_uses(target_id) + b.count_var_uses(target_id)
            }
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
}

pub fn mark_ptr_base_arg(expr: &Expr, usage: &mut [ArgUsage; 8]) {
    match expr {
        Expr::Arg { index, .. } if (*index as usize) < 8 => {
            usage[*index as usize].used_as_ptr = true;
            usage[*index as usize].read_64 = true;
        }
        Expr::Binary(BinOp::Add | BinOp::Sub, a, b) => {
            if matches!(a.as_ref(), Expr::Arg { .. }) {
                mark_ptr_base_arg(a, usage);
            } else if matches!(b.as_ref(), Expr::Arg { .. }) {
                mark_ptr_base_arg(b, usage);
            } else {
                mark_ptr_base_arg(a, usage);
            }
        }
        _ => {}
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
    Reg { reg: u8, bits: u8 },
    Var { id: u32, ty: ValType },
    Field { base: Expr, off: i64, width: u8 },
    Mem { addr: Expr, width: u8 },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Assign { va: u64, dst: LVal, src: Expr, ty: ValType },
    Call {
        va: u64,
        ret_reg: Option<u8>,
        ret_var: Option<(u32, ValType)>,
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
    parse_a64_reg_bits(tok).map(|(r, _)| r)
}

/// Parses an AArch64 register token and returns `(reg_index, width_bits)` (`32` or `64`).
pub fn parse_a64_reg_bits(tok: &str) -> Option<(u8, u8)> {
    let clean = tok.trim().trim_end_matches(',').trim_end_matches(']').trim_end_matches('!').to_ascii_lowercase();
    match clean.as_str() {
        "fp" | "x29" => Some((REG_FP, 64)),
        "w29" => Some((REG_FP, 32)),
        "lr" | "x30" => Some((REG_LR, 64)),
        "w30" => Some((REG_LR, 32)),
        "sp" => Some((REG_SP, 64)),
        "wsp" => Some((REG_SP, 32)),
        "xzr" => Some((REG_ZERO, 64)),
        "wzr" => Some((REG_ZERO, 32)),
        _ => {
            if let Some(rest) = clean.strip_prefix('x') {
                if let Ok(n) = rest.parse::<u8>() {
                    if n <= 30 {
                        return Some((n, 64));
                    }
                }
            } else if let Some(rest) = clean.strip_prefix('w') {
                if let Ok(n) = rest.parse::<u8>() {
                    if n <= 30 {
                        return Some((n, 32));
                    }
                }
            }
            None
        }
    }
}

pub fn parse_imm_u64(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches('#').trim_end_matches(']').trim_end_matches('!').trim();
    if let Some(neg) = t.strip_prefix('-') {
        let abs = parse_unsigned_literal(neg)?;
        return Some((-(abs as i64)) as u64);
    }
    parse_unsigned_literal(t)
}

fn parse_unsigned_literal(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Extracts optional receiver class identifier from `ClassName::Method` or `ClassName$$Method`.
pub fn extract_class_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let head = trimmed.split('(').next().unwrap_or(trimmed).trim();
    let no_ret = head.rsplit_once(' ').map(|(_, r)| r).unwrap_or(head);
    let cls = if let Some((c, _)) = no_ret.rsplit_once("::") {
        c
    } else if let Some((c, _)) = no_ret.rsplit_once("$$") {
        c
    } else {
        return None;
    };
    let cls_clean = cls.rsplit("::").next().unwrap_or(cls).trim();
    if !cls_clean.is_empty()
        && cls_clean.len() <= 48
        && cls_clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && cls_clean
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
    {
        Some(cls_clean.to_string())
    } else {
        None
    }
}

/// Sanitizes an ELF symbol or demangled name into a compact clickable identifier.
pub fn format_func_ident(raw: &str, fallback_va: u64) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return format!("sub_{fallback_va:x}");
    }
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
