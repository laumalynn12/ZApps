//! Regression test for metadata v39 (Unity 6000.x): a .so whose data
//! pointers exist only as R_AARCH64_RELATIVE relocation addends.
//!
//! The inputs were supplied by the user and live in `~/workspace/user/files/`
//! (durable copies); `/tmp/v39/` is also accepted when present. If neither
//! location has the pair, the test passes vacuously (prints a skip note)
//! so the suite stays green on machines without the sample.

use il2cppdumper_core::config::{Config, NullLogger, NullPrompter};
use il2cppdumper_core::run;
use std::sync::atomic::AtomicBool;

fn find_v39_pair() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    // Canonical location from the task brief.
    let tmp = std::path::Path::new("/tmp/v39");
    let m = tmp.join("global-metadata.dat");
    let l = tmp.join("libil2cpp.so");
    if m.exists() && l.exists() {
        return Some((m, l));
    }
    // Durable copies uploaded with the task.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let m = root.join("user/files/global-metadata_0_2dus.dat");
    let l = root.join("user/files/libil2cpp_1_3jgh.so");
    if m.exists() && l.exists() {
        return Some((m, l));
    }
    None
}

#[test]
fn end_to_end_v39_relocation_only_pointers() {
    let Some((metadata_path, lib_path)) = find_v39_pair() else {
        println!("v39 sample not present, skipping");
        return;
    };
    // Sanity: this is the v39 pair (4,444,716-byte metadata).
    assert_eq!(std::fs::metadata(&metadata_path).unwrap().len(), 4_444_716);
    assert_eq!(std::fs::metadata(&lib_path).unwrap().len(), 37_746_640);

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
    .unwrap_or_else(|e| panic!("v39 run failed: {e:#}"));

    // Same expectations as the verified CLI run:
    // CodeRegistration 0x21a1048, MetadataRegistration 0x226f5e0,
    // 384,003 dump.cs lines, 49 DLLs.
    assert_eq!(
        summary.dump_cs_lines, 384_003,
        "v39 dump.cs line count changed"
    );
    assert_eq!(summary.dll_count, 49, "v39 DLL count changed");
    let dump_cs = std::fs::read_to_string(out.join("dump.cs")).expect("dump.cs");
    assert!(
        dump_cs.contains("public class "),
        "v39 dump.cs has no type declarations"
    );
    // The decompiler emits types flat (no `namespace` blocks), so check for
    // a UnityEngine type by name and the image header instead.
    assert!(
        dump_cs.contains("MonoBehaviour"),
        "v39 dump.cs has no UnityEngine types"
    );
    assert!(
        dump_cs.contains("// Image 2: UnityEngine.CoreModule.dll"),
        "v39 dump.cs image list is wrong"
    );
    for required in ["il2cpp.h", "script.json", "stringliteral.json"] {
        let p = out.join(required);
        assert!(p.exists(), "v39 missing {required}");
        assert!(
            std::fs::metadata(&p).unwrap().len() > 0,
            "v39 empty {required}"
        );
    }
    let script: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("script.json")).unwrap()).unwrap();
    assert!(script["ScriptMethod"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false));
}
