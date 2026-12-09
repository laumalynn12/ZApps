//! Intermediate representation for lightweight C-like decompilation.

pub const REG_FP: u8 = 29;
pub const REG_LR: u8 = 30;
pub const REG_SP: u8 = 31;
pub const REG_ZERO: u8 = 32;
pub const MAX_EXPR_DEPTH: usize = 12;

mod block;
mod expr;
mod parse;
mod types;
mod vars;

pub use block::*;
pub use expr::*;
pub use parse::*;
pub use types::*;
pub use vars::*;
