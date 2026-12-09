use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValType {
    Unknown,
    I32,
    U32,
    I64,
    U64,
    Ptr,
    F32,
    F64,
    F128,
    /// Result of a condition (`cset`/`csetm`, comparisons): 0/1-valued.
    Bool,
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

    /// FP/SIMD scalar type for a load/store of `width` bytes (`s` = 4,
    /// `d` = 8, `q` = 16). Narrow `b`/`h` element accesses fold to `F32`;
    /// they carry no dedicated IR type yet.
    pub fn from_fp_width(width: u8) -> Self {
        match width {
            4 => ValType::F32,
            8 => ValType::F64,
            16 => ValType::F128,
            _ => ValType::F32,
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
            ValType::F32 => "float",
            ValType::F64 => "double",
            ValType::F128 => "long double",
            ValType::Bool => "bool",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ArgUsage {
    pub read_64: bool,
    pub read_32: bool,
    pub used_as_ptr: bool,
    /// Read as a 32-bit FP argument (`sN`).
    pub read_f32: bool,
    /// Read as a 64-bit FP argument (`dN`).
    pub read_f64: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    MulWideS,
    MulWideU,
    MulHiU,
    MulHiS,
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
            BinOp::Mul | BinOp::MulWideS | BinOp::MulWideU | BinOp::MulHiU | BinOp::MulHiS => {
                "*"
            }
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
    Clz,
    Clz32,
    Fsqrt,
    Fcvtzs32,
    Fcvtzs64,
    Fcvtzu32,
    Fcvtzu64,
    Scvtf32,
    Scvtf64,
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
