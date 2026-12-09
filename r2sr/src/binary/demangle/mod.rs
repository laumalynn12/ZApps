//! Built-in Itanium C++ ABI symbol demangler with recursion, substitution, and size bounds.
//!
//! Substitution rules follow libiberty (`cp-demangle.c`, `d_add_substitution`)
//! as verified against `c++filt` on libUE4.so's `.dynsym`:
//! * A nested name contributes each *proper prefix* (all components except the
//!   last) as a substitution candidate, in order.
//! * A template-id contributes its template *name* (without arguments) and,
//!   when used as a type, the full template-id.
//! * Pointer/reference/const/volatile-qualified types, function types, array
//!   types and `decltype` types are substitution candidates.
//! * The full function name is NEVER a candidate, and neither is a whole
//!   template-id used as a function name.
//! * A component that is itself a substitution (`S_`, `St`, `Sa`, …) is NOT
//!   re-added (it is already in the table); every other candidate IS added
//!   again even if an identical string is already present (no dedup —
//!   `c++filt` re-adds duplicate prefixes, e.g. `_Z1fN1N1AEN1N1BES2_`).
//! * Builtin types, `Dn` (`decltype(nullptr)`) and bare substitutions used as
//!   a type are NOT candidates.

const MAX_OUTPUT_BYTES: usize = 4096;
const MAX_SUBS: usize = 256;
const MAX_DEPTH: u8 = 32;

#[derive(Default)]
pub struct DemangleScratch {
    subs: Vec<String>,
}


mod core;
mod exprs;
mod format;
mod names;
mod typeparse;
mod types;

#[cfg(test)]
mod tests;

pub use core::{demangle_symbol, demangle_symbol_with_scratch};

use format::*;
use types::*;
