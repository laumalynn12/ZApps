//! il2cppdumper_core — dumps Il2Cpp metadata from Unity binaries.
//!
//! Public API:
//! - [`run`] dumps an il2cpp binary + global-metadata pair into an output
//!   directory (dump.cs, il2cpp.h, script.json, stringliteral.json and
//!   DummyDll/*.dll).
//! - [`Config`] holds the dump options (`force_version` is `f64`, not
//!   `u32`, because metadata versions are fractional, e.g. 24.1/24.2/24.3).
//! - [`Logger`] / [`Prompter`] let embedders (CLI, JNI) supply logging and
//!   interactive prompts.

pub(crate) mod binary;
pub mod bmh;
pub mod config;
pub(crate) mod constants;
pub(crate) mod cursor;
pub(crate) mod executor;
pub mod metadata;
pub(crate) mod model;
pub(crate) mod output;
pub(crate) mod run;
pub(crate) mod search;

pub use config::{Config, LogLevel, Logger, NullLogger, NullPrompter, Prompter, RunSummary};
pub use run::{run, CANCELLED_MESSAGE};
