//! Regression test for metadata v27 (a sample pair, version
//! 23.1.5): a .so whose assembly-name strings are stripped/obfuscated
//! — the file contains no ".dll" string at all, so the
//! "mscorlib.dll"-anchored 2019 search cannot find CodeRegistration,
//! and whose typeDefinitionsSizes table points into .rodata, so the
//! MetadataRegistration search's data-range check rejects it.
//!
//! Auto mode must find both registrations structurally
//! (CodeRegistration 0x2c49da0, MetadataRegistration 0x2c4e168 — the
//! binary is really v27.1 layout, hence the "Change il2cpp version
//! to: 27.1" promotion on Init) and dump, and the orphan-module
//! remap must resolve most method addresses even though every
//! CodeGenModule name is unreadable.
//!
//! The pair lives in the v27 sample directory under `~/workspace/`
//! (see the pair-finding helper for the exact path). If it is
//! absent, the
//! test passes vacuously (prints a skip note) so the suite stays
//! green on machines without the sample.

use il2cppdumper_core::config::{Config, NullLogger, NullPrompter};
use il2cppdumper_core::run;
use std::sync::atomic::AtomicBool;

fn find_mlb_pair() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let m = root.join("v39-samples/mlbtsb-v27/global-metadata.dat");
    let l = root.join("v39-samples/mlbtsb-v27/libil2cpp.so");
    if m.exists() && l.exists() {
        return Some((m, l));
    }
    None
}

#[test]
fn end_to_end_mlb_v27_obfuscated_strings() {
    let Some((metadata_path, lib_path)) = find_mlb_pair() else {
        println!("MLB v27 sample not present, skipping");
        return;
    };
    // Sanity: this is the v27 pair (9,805,800-byte metadata).
    assert_eq!(std::fs::metadata(&metadata_path).unwrap().len(), 9_805_800);
    assert_eq!(std::fs::metadata(&lib_path).unwrap().len(), 56_776_016);

    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let cancel = AtomicBool::new(false);
    let config = Config {
        dump_property: true,
        dump_attribute: true,
        ..Default::default()
    };
    // NullPrompter: auto mode must succeed on its own; any manual
    // prompt would fail the run.
    let summary = run(
        metadata_path.to_str().unwrap(),
        lib_path.to_str().unwrap(),
        out.to_str().unwrap(),
        &config,
        &NullLogger,
        &NullPrompter,
        &cancel,
    )
    .unwrap_or_else(|e| panic!("MLB v27 run failed: {e:#}"));

    // Same expectations as the verified CLI auto run with
    // --dump-property --dump-attribute (the same config this test
    // uses): CodeRegistration 0x2c49da0, MetadataRegistration
    // 0x2c4e168, 598,753 dump.cs lines, 91 DLLs.
    assert_eq!(
        summary.dump_cs_lines, 598_753,
        "MLB v27 dump.cs line count changed"
    );
    assert_eq!(summary.dll_count, 91, "MLB v27 DLL count changed");
    let dump_cs = std::fs::read_to_string(out.join("dump.cs")).expect("dump.cs");
    assert!(
        dump_cs.contains("// Image 0: mscorlib.dll"),
        "MLB v27 dump.cs image list is wrong"
    );
    assert!(
        dump_cs.contains("Assembly-CSharp"),
        "MLB v27 dump.cs has no game assembly"
    );
    // Orphan-module remap: most methods must have a real RVA. Before
    // the remap only 36,048 of ~118,841 RVA lines resolved; after it
    // 150,246 resolve and only 5,496 stay at -1 (with
    // --dump-property --dump-attribute; 113,345 resolve with default
    // config).
    let unresolved = dump_cs.matches("// RVA: -1").count();
    assert!(
        unresolved < 10_000,
        "MLB v27 too many unresolved method RVAs: {unresolved} (orphan remap broken?)"
    );
    let resolved = dump_cs.matches("// RVA: 0x").count();
    assert!(
        resolved > 100_000,
        "MLB v27 too few resolved method RVAs: {resolved} (orphan remap broken?)"
    );
    for required in ["il2cpp.h", "script.json", "stringliteral.json"] {
        let p = out.join(required);
        assert!(p.exists(), "MLB v27 missing {required}");
        assert!(
            std::fs::metadata(&p).unwrap().len() > 0,
            "MLB v27 empty {required}"
        );
    }
}
