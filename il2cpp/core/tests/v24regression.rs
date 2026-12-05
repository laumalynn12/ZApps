//! Regression test for metadata v24.2 (Among Us 2019.10.2).
//!
//! The parser used to fail during "Initializing metadata..." with
//! "read past end of stream at 0x362a2c": it treated the metadata-usage
//! lists/pairs and attribute-type-range header values as element counts,
//! but they are BYTE SIZES (divide by the record size) — so the code read
//! 8x too many bytes and ran off the end of the file. The fix reads them
//! as byte sizes, and the metadata-usage scan now iterates usage kinds in
//! a fixed order instead of HashMap order, so script.json is deterministic.
//!
//! Inputs live in `~/workspace/v39-samples/amongus-v24/` (durable). If the
//! pair is absent, the test passes vacuously (prints a skip note) so the
//! suite stays green on machines without the sample.

use il2cppdumper_core::config::{Config, NullLogger, NullPrompter};
use il2cppdumper_core::run;
use std::sync::atomic::AtomicBool;

fn find_v24_pair() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let m = root.join("v39-samples/amongus-v24/global-metadata.dat");
    let l = root.join("v39-samples/amongus-v24/libil2cpp.so");
    if m.exists() && l.exists() {
        return Some((m, l));
    }
    None
}

#[test]
fn end_to_end_v24_metadata_usage_byte_sizes() {
    let Some((metadata_path, lib_path)) = find_v24_pair() else {
        println!("v24 sample not present, skipping");
        return;
    };
    // Sanity: this is the Among Us v24.2 pair.
    assert_eq!(std::fs::metadata(&metadata_path).unwrap().len(), 3_549_740);
    assert_eq!(std::fs::metadata(&lib_path).unwrap().len(), 18_450_904);

    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let cancel = AtomicBool::new(false);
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
        &NullLogger,
        &NullPrompter,
        &cancel,
    )
    .unwrap_or_else(|e| panic!("v24 run failed: {e:#}"));

    // Same expectations as the verified CLI run:
    // CodeRegistration 0x10ce610, MetadataRegistration 0x10cee28,
    // 175,768 dump.cs lines, 48 DLLs, all four text outputs byte-identical
    // to ~/workspace/v39-samples/amongus-v24-refout/.
    assert_eq!(
        summary.dump_cs_lines, 175_768,
        "v24 dump.cs line count changed"
    );
    assert_eq!(summary.dll_count, 48, "v24 DLL count changed");
    let dump_cs = std::fs::read_to_string(out.join("dump.cs")).expect("dump.cs");
    assert!(
        dump_cs.contains("public class "),
        "v24 dump.cs has no type declarations"
    );
    assert!(
        dump_cs.contains("MonoBehaviour"),
        "v24 dump.cs has no UnityEngine types"
    );
    for required in ["il2cpp.h", "script.json", "stringliteral.json"] {
        let p = out.join(required);
        assert!(p.exists(), "v24 missing {required}");
        assert!(
            std::fs::metadata(&p).unwrap().len() > 0,
            "v24 empty {required}"
        );
    }
    // script.json must be deterministic: run the scan order check by
    // comparing against the reference byte-for-byte when it is present.
    let refout = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("v39-samples/amongus-v24-refout");
    for name in ["dump.cs", "il2cpp.h", "script.json", "stringliteral.json"] {
        let ref_path = refout.join(name);
        if ref_path.exists() {
            assert_eq!(
                std::fs::read(out.join(name)).unwrap(),
                std::fs::read(&ref_path).unwrap(),
                "v24 {name} differs from the expected output"
            );
        }
    }
}
