//! Public API types: Config, Logger, Prompter, RunSummary.
//!
//! `force_version` is `f64`, not `u32`: metadata versions are fractional
//! (24.1/24.2/24.3/24.4/24.5, 27.1/27.2), which an integer cannot represent.
//! JSON integers (e.g. `24`) still deserialize into f64.

use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_int(self) -> i32 {
        match self {
            LogLevel::Info => 0,
            LogLevel::Warn => 1,
            LogLevel::Error => 2,
        }
    }
}

pub trait Logger: Send + Sync {
    fn log(&self, level: LogLevel, msg: &str);
}

pub trait Prompter: Send + Sync {
    /// Returns the entered value, or None if the user cancelled.
    fn prompt_hex(&self, title: &str, message: &str, default: Option<u64>) -> Option<u64>;
    /// Returns the chosen option index, or None if the user cancelled.
    fn prompt_choice(&self, title: &str, message: &str, options: &[String]) -> Option<usize>;
}

/// A prompter that always cancels (used by tests / headless runs).
pub struct NullPrompter;
impl Prompter for NullPrompter {
    fn prompt_hex(&self, _t: &str, _m: &str, _d: Option<u64>) -> Option<u64> {
        None
    }
    fn prompt_choice(&self, _t: &str, _m: &str, _o: &[String]) -> Option<usize> {
        None
    }
}

/// A logger that discards everything.
pub struct NullLogger;
impl Logger for NullLogger {
    fn log(&self, _l: LogLevel, _m: &str) {}
}

fn default_true() -> bool {
    true
}

/// Dump options. Serialized as snake_case JSON; missing fields fall back
/// to the defaults in `Default`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Emit method declarations in dump.cs.
    pub dump_method: bool,
    /// Emit field declarations in dump.cs.
    pub dump_field: bool,
    /// Emit property declarations in dump.cs.
    pub dump_property: bool,
    /// Emit custom-attribute annotations in dump.cs.
    pub dump_attribute: bool,
    /// Emit field offsets in dump.cs.
    pub dump_field_offset: bool,
    /// Emit method offsets in dump.cs.
    pub dump_method_offset: bool,
    /// Emit TypeDefIndex comments in dump.cs.
    pub dump_type_def_index: bool,
    /// Generate the DummyDll assemblies.
    pub generate_dummy_dll: bool,
    /// Generate il2cpp.h, script.json and stringliteral.json.
    pub generate_struct: bool,
    /// Add the public-key token to generated DummyDll assemblies.
    pub dummy_dll_add_token: bool,
    /// Wait for a key press after a CLI dump finishes (desktop only).
    #[serde(default = "default_true")]
    pub require_any_key: bool,
    /// Use `force_version` instead of the metadata version.
    pub force_il2cpp_version: bool,
    /// Metadata version to force (fractional, e.g. 24.3); 0.0 means unset
    /// in the Android app, where the default is also 24.3.
    pub force_version: f64,
    /// Treat the binary as a dump file even when it is not detected as one.
    pub force_dump: bool,
    /// Do not follow redirected (relocated) pointers when reloading a dump.
    pub no_redirected_pointer: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            dump_method: true,
            dump_field: true,
            dump_property: false,
            dump_attribute: false,
            dump_field_offset: true,
            dump_method_offset: true,
            dump_type_def_index: true,
            generate_dummy_dll: true,
            generate_struct: true,
            dummy_dll_add_token: true,
            require_any_key: true,
            force_il2cpp_version: false,
            force_version: 24.3,
            force_dump: false,
            no_redirected_pointer: false,
        }
    }
}

impl Config {
    /// Parse a JSON config; missing fields fall back to the defaults.
    pub fn from_json(json: &str) -> anyhow::Result<Config> {
        Ok(serde_json::from_str(json)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub output_dir: String,
    pub dump_cs_lines: u64,
    pub dll_count: u64,
}

/// Shared cancellation flag type used by `run`.
pub type CancelFlag = AtomicBool;
