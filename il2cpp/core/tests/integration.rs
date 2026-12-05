//! Unit + integration tests for il2cppdumper_core.
//!
//! The end-to-end tests need the sample pairs under `samples/f` and
//! `samples/s` (repo root, two levels up from this file's crate).

use il2cppdumper_core::bmh;
use il2cppdumper_core::config::{
    Config, LogLevel, Logger, NullLogger, NullPrompter, Prompter, RunSummary,
};
use il2cppdumper_core::metadata::Metadata;
use il2cppdumper_core::{run, CANCELLED_MESSAGE};
use std::sync::atomic::AtomicBool;

struct VecLogger {
    messages: std::sync::Mutex<Vec<(LogLevel, String)>>,
}

impl VecLogger {
    fn new() -> VecLogger {
        VecLogger {
            messages: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Logger for VecLogger {
    fn log(&self, level: LogLevel, msg: &str) {
        self.messages.lock().unwrap().push((level, msg.to_string()));
    }
}

struct FixedHexPrompter {
    value: Option<u64>,
}

impl Prompter for FixedHexPrompter {
    fn prompt_hex(&self, _title: &str, _message: &str, _default: Option<u64>) -> Option<u64> {
        self.value
    }
    fn prompt_choice(&self, _title: &str, _message: &str, _options: &[String]) -> Option<usize> {
        Some(0)
    }
}

fn sample_dir(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("samples")
        .join(name)
}

fn sample_metadata(name: &str) -> Vec<u8> {
    std::fs::read(sample_dir(name).join("global-metadata.dat")).expect("sample metadata")
}

fn sample_lib(name: &str) -> Vec<u8> {
    std::fs::read(sample_dir(name).join("libil2cpp.so")).expect("sample lib")
}

// Boyer-Moore-Horspool

#[test]
fn bmh_finds_bytes() {
    let hay = b"the quick brown fox jumps over the lazy dog";
    assert_eq!(bmh::search_bytes(hay, b"fox").first().copied(), Some(16));
    assert_eq!(bmh::search_bytes(hay, b"the").first().copied(), Some(0));
    assert_eq!(bmh::search_bytes(hay, b"dog").first().copied(), Some(40));
    assert!(bmh::search_bytes(hay, b"cat").is_empty());
    assert!(bmh::search_bytes(b"aaa", b"aaaa").is_empty());
    // Overlapping pattern: all occurrences.
    assert_eq!(bmh::search_bytes(b"aaaaa", b"aaa"), vec![0, 1, 2]);
    // Multiple occurrences.
    assert_eq!(bmh::search_bytes(hay, b"the"), vec![0, 31]);
}

#[test]
fn bmh_finds_hex_with_wildcards() {
    let hay = [0x00u8, 0x12, 0x34, 0x56, 0x78, 0x9a, 0x00];
    assert_eq!(bmh::search_hex(&hay, "12 34 56").first().copied(), Some(1));
    assert_eq!(bmh::search_hex(&hay, "12 ? 56").first().copied(), Some(1));
    assert_eq!(bmh::search_hex(&hay, "? 34 56").first().copied(), Some(1));
    assert_eq!(bmh::search_hex(&hay, "78 9a").first().copied(), Some(4));
    assert!(bmh::search_hex(&hay, "ff").is_empty());
    assert_eq!(bmh::search_hex(&hay, "0x12 0x34").first().copied(), Some(1));
}

// Metadata header parsing

#[test]
fn metadata_header_parses_both_samples() {
    for name in ["f", "s"] {
        let data = sample_metadata(name);
        let metadata = Metadata::new(data).expect("metadata parses");
        assert_eq!(metadata.version, 31.0);
        assert!(!metadata.type_defs.is_empty());
        assert!(!metadata.image_defs.is_empty());
        assert!(!metadata.method_defs.is_empty());
    }
}

/// Sample f's `Il2CppMethodDefinition` records are 40 bytes (one extra i32
/// per record) while sample s's are the usual 36; the stride must be
/// detected from `methods_size / sum(method_count)`, and the method count
/// must equal that sum in both cases.
#[test]
fn metadata_method_def_stride_detected() {
    let s = Metadata::new(sample_metadata("s")).expect("s metadata parses");
    assert!(!s.method_def_extra_field);
    assert_eq!(s.method_defs.len(), 122705);
    assert_eq!(
        s.method_defs.len(),
        s.type_defs
            .iter()
            .map(|t| t.method_count as usize)
            .sum::<usize>()
    );
    // s tokens are per-module sequential starting at 0x06000001.
    assert_eq!(s.method_defs[0].token, 0x06000001);

    let f = Metadata::new(sample_metadata("f")).expect("f metadata parses");
    assert!(f.method_def_extra_field);
    assert_eq!(f.method_defs.len(), 336329);
    assert_eq!(
        f.method_defs.len(),
        f.type_defs
            .iter()
            .map(|t| t.method_count as usize)
            .sum::<usize>()
    );
    assert_eq!(f.method_defs[0].token, 0x06000001);
    // The extra field is -1 for the first methods and a small index for
    // concrete methods of the first image; it must not shift the token.
    assert_eq!(f.method_defs[0].extra_method_index, -1);
    assert!(f.method_defs.iter().any(|m| m.extra_method_index >= 0));
    // parameter_start must stay in range (a 36-byte read of 40-byte
    // records used to produce 0x8000000 here).
    assert!(f
        .method_defs
        .iter()
        .all(|m| m.parameter_start == -1 || (m.parameter_start as usize) < f.parameter_defs.len()));
}

#[test]
fn metadata_rejects_bad_magic() {
    let mut data = sample_metadata("s");
    data[0] = 0x00;
    let err = Metadata::new(data).err().expect("should fail");
    assert!(
        err.to_string().contains("not valid metadata file"),
        "unexpected error: {err}"
    );
}

#[test]
fn metadata_rejects_truncated_file() {
    let data = sample_metadata("s")[..64].to_vec();
    assert!(Metadata::new(data).is_err());
}

#[test]
fn metadata_rejects_unknown_version() {
    let mut data = sample_metadata("s");
    // version is the second u32 in the header.
    data[4..8].copy_from_slice(&999i32.to_le_bytes());
    let err = Metadata::new(data).err().expect("should fail");
    assert!(
        err.to_string().contains("version"),
        "unexpected error: {err}"
    );
}

#[test]
fn metadata_rejects_encrypted_looking_data() {
    // Random bytes with a valid magic but garbage afterwards.
    let mut data = vec![0u8; 1024];
    data[0..4].copy_from_slice(&0xFAB11BAFu32.to_le_bytes());
    assert!(Metadata::new(data).is_err());
}

// run() behaviour

#[test]
fn run_rejects_bad_metadata_path() {
    let cancel = AtomicBool::new(false);
    let err = run(
        "does/not/exist.dat",
        "does/not/exist.so",
        "out",
        &Config::default(),
        &NullLogger,
        &NullPrompter,
        &cancel,
    )
    .unwrap_err();
    assert!(err.to_string().contains("does/not/exist.dat"));
}

#[test]
fn run_rejects_bad_lib_magic() {
    let dir = tempfile::tempdir().unwrap();
    let metadata_path = sample_dir("s").join("global-metadata.dat");
    let bad_lib = dir.path().join("bad.so");
    std::fs::write(&bad_lib, b"not an il2cpp binary at all, just text........").unwrap();
    let cancel = AtomicBool::new(false);
    let err = run(
        metadata_path.to_str().unwrap(),
        bad_lib.to_str().unwrap(),
        dir.path().join("out").to_str().unwrap(),
        &Config::default(),
        &NullLogger,
        &NullPrompter,
        &cancel,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not supported"),
        "unexpected error: {err}"
    );
}

#[test]
fn run_rejects_truncated_lib() {
    let dir = tempfile::tempdir().unwrap();
    let metadata_path = sample_dir("s").join("global-metadata.dat");
    let mut lib = sample_lib("s");
    lib.truncate(4096);
    let bad_lib = dir.path().join("trunc.so");
    std::fs::write(&bad_lib, &lib).unwrap();
    let cancel = AtomicBool::new(false);
    let result = run(
        metadata_path.to_str().unwrap(),
        bad_lib.to_str().unwrap(),
        dir.path().join("out").to_str().unwrap(),
        &Config::default(),
        &NullLogger,
        &NullPrompter,
        &cancel,
    );
    assert!(result.is_err(), "truncated lib should fail");
}

#[test]
fn run_honours_cancel_flag() {
    let dir = tempfile::tempdir().unwrap();
    let metadata_path = sample_dir("s").join("global-metadata.dat");
    let lib_path = sample_dir("s").join("libil2cpp.so");
    let cancel = AtomicBool::new(true);
    let err = run(
        metadata_path.to_str().unwrap(),
        lib_path.to_str().unwrap(),
        dir.path().join("out").to_str().unwrap(),
        &Config::default(),
        &NullLogger,
        &NullPrompter,
        &cancel,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains(CANCELLED_MESSAGE),
        "unexpected error: {err}"
    );
}

// End-to-end on both samples

/// Runs a sample end to end. Returns the summary and the tempdir that owns
/// the outputs; the tempdir is deleted when the caller drops it, so the
/// outputs stay alive only for the duration of the assertions.
fn run_sample(name: &str) -> (RunSummary, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let metadata_path = sample_dir(name).join("global-metadata.dat");
    let lib_path = sample_dir(name).join("libil2cpp.so");
    let logger = VecLogger::new();
    let prompter = FixedHexPrompter { value: Some(0) };
    let cancel = AtomicBool::new(false);
    // All dump options on, matching the run used for diffing.
    let config = Config {
        dump_property: true,
        dump_attribute: true,
        ..Default::default()
    };
    let summary = run(
        metadata_path.to_str().unwrap(),
        lib_path.to_str().unwrap(),
        out.to_str().unwrap(),
        &config,
        &logger,
        &prompter,
        &cancel,
    )
    .unwrap_or_else(|e| panic!("sample {name} run failed: {e:#}"));
    (summary, dir)
}

fn assert_outputs(name: &str) {
    let (summary, dir) = run_sample(name);
    let out = dir.path().join("out");
    assert!(
        summary.dump_cs_lines > 1000,
        "sample {name}: dump.cs too small"
    );
    assert!(
        summary.dll_count > 1,
        "sample {name}: expected several DLLs"
    );
    let dump_cs = std::fs::read_to_string(out.join("dump.cs")).expect("dump.cs");
    assert_eq!(dump_cs.lines().count() as u64, summary.dump_cs_lines);
    assert!(
        dump_cs.contains("public class "),
        "sample {name}: dump.cs has no type declarations"
    );
    for required in ["il2cpp.h", "script.json", "stringliteral.json"] {
        let p = out.join(required);
        assert!(p.exists(), "sample {name}: missing {required}");
        assert!(
            std::fs::metadata(&p).unwrap().len() > 0,
            "sample {name}: empty {required}"
        );
    }
    let script: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("script.json")).unwrap()).unwrap();
    assert!(script["ScriptMethod"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false));
    assert!(script["Addresses"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false));
    let dummy_dir = out.join("DummyDll");
    assert!(dummy_dir.is_dir(), "sample {name}: missing DummyDll dir");
    // Count every file, not just *.dll: one assembly is written as
    // `__Generated` with no extension, so filtering on the extension
    // undercounts by one (169 vs 170 for sample s).
    let dlls: Vec<_> = std::fs::read_dir(&dummy_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .collect();
    assert_eq!(
        dlls.len() as u64,
        summary.dll_count,
        "sample {name}: dll count mismatch"
    );
    for dll in &dlls {
        let bytes = std::fs::read(dll.path()).unwrap();
        assert!(
            bytes.len() > 512,
            "sample {name}: suspiciously small DLL {}",
            dll.path().display()
        );
        assert_eq!(
            &bytes[0..2],
            b"MZ",
            "sample {name}: DLL {} is not a PE file",
            dll.path().display()
        );
    }
    println!(
        "sample {name}: dump.cs {} lines, {} DLLs, il2cpp.h {} bytes",
        summary.dump_cs_lines,
        summary.dll_count,
        std::fs::metadata(out.join("il2cpp.h")).unwrap().len()
    );
}

#[test]
fn end_to_end_sample_s() {
    assert_outputs("s");
}

#[test]
fn end_to_end_sample_f() {
    assert_outputs("f");
}
