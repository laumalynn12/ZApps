//! Function signatures for matching stripped functions across builds.
//!
//! A signature identifies a function independently of its address: the
//! masked instruction bytes (address immediates cleared), the CFG metric
//! tuple, a hash over the basic-block bytes, and the names of referenced
//! callees/strings plus callers. Signatures are generated from a library
//! that still has symbols and applied to a stripped build of (nearly) the
//! same code.

use crate::analysis::cfg::{CfgEdgeKind, FunctionCfg};
use crate::analysis::session::AnalysisSession;
use crate::analysis::xrefs::step_adrp_state;
use crate::binary::demangle::DemangleScratch;
use crate::binary::elf::Arch;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]

mod codec;
mod generate;
mod index;
mod mask;
mod types;

#[cfg(test)]
mod tests;

pub use codec::{parse_signatures, serialize_signatures};
pub use generate::{bytes_score, generate_signatures};
pub use index::SignIndex;
pub use types::{SignGraph, SignItem, SignMatch, SignOptions};

use codec::*;
use mask::*;
