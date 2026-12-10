# AGENTS.md — ZApps

Android Kotlin app (`com.zapp.app`, compileSdk/targetSdk 35, minSdk 24, version 1.3.1)
bundling RE tools: IL2CPP dumper, RE Studio ELF browser/decompiler, anti-split APK merger,
`.so` injector, hex editor, MCP server for RE Studio, and a proot-based Linux terminal.
Three codebases in one APK: Kotlin app (`app/`), Rust IL2CPP dumper workspace (`il2cpp/`),
Rust RE engine crate (`r2sr/`).

## Verify (CI is the source of truth)

Root `.github/workflows/build.yml` is **manual dispatch only** — pushes trigger nothing.
Job order: `rust-test` → `build-native` (arm64-v8a + armeabi-v7a) → `android`
(`testDebugUnitTest assembleDebug assembleRelease`). Full run ≈5 min.

```bash
gh workflow run build.yml --ref main
gh run watch <run-id> --exit-status   # get id from: gh run list --workflow build.yml --limit 1
```

Local equivalents mirroring CI exactly:

```bash
(cd r2sr && cargo test --lib -- --nocapture)
(cd il2cpp && cargo test --workspace --lib)
./gradlew :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease   # JDK 17
```

Non-obvious coverage gaps in that CI:

- `--lib` skips integration tests: `r2sr/tests/jni_sync.rs` (Kotlin↔Rust JNI signature
  sync check) and `il2cpp/core/tests/*` are **not** run by root CI. Run
  `(cd r2sr && cargo test)` explicitly when touching JNI or the TSV protocol.
- Full `(cd il2cpp && cargo test --workspace)` needs git-ignored sample fixtures under
  `il2cpp/samples/{f,s}/` (`global-metadata.dat` + `libil2cpp.so`); without them
  `integration.rs` fails, while `*regression.rs` tests skip themselves. Never commit fixtures.
- `il2cpp` crate contribution checks (its README): `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets`, `cargo test --locked --workspace`.
- There is no ktlint/detekt/editorconfig — don't invent lint gates.

Focused tests:

```bash
./gradlew :app:testDebugUnitTest --tests "com.zapp.app.hex.data.HexDocumentTest"
(cd r2sr && cargo test --lib <filter>)        # (cd il2cpp && cargo test --workspace --lib <filter>)
```

## Native build gotchas (most likely to break things)

- **`libTools.so` is not in the repo.** `app/src/main/jniLibs/{arm64-v8a,armeabi-v7a}/`
  contain only prebuilt `libproot.so` + `libloader.so` (no source here — don't rebuild/delete).
  A local `./gradlew assemble*` therefore produces an APK whose dumper/RE/terminal crash with
  `UnsatisfiedLinkError` until you build and copy `libTools.so` in. CI builds it and places it
  into `jniLibs/` before Gradle. Local rebuild (Rust + Android NDK r28c), from `README.md`:

  ```bash
  cd il2cpp
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=<ndk>/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
  cargo build --release --target aarch64-linux-android -p il2cppdumper_jni
  cp target/aarch64-linux-android/release/libTools.so ../../app/src/main/jniLibs/arm64-v8a/libTools.so
  ```

- One `libTools.so` serves everything: crate `il2cppdumper-jni` (`il2cpp/jni/`, lib name `Tools`)
  bundles `il2cppdumper_core` + `r2sr` (path dep `../../r2sr`) + the Rust PTY (`termux_pty.rs`).
  JNI dispatchers live in `il2cpp/jni/src/lib.rs`; `r2sr/src/jni/mod.rs` holds handlers only
  (no `Java_` exports). A native change can break dumper, RE Studio, and terminal at once.
- Adding/renaming a JNI method requires syncing **four** places: Kotlin `external fun`,
  Rust `Java_...` export, the hardcoded symbol list in `.github/workflows/build.yml`
  (CI greps every export, and also asserts ELF LOAD alignment ≥ 0x4000), and
  `r2sr/tests/jni_sync.rs` expectations.
- `il2cpp/.cargo/config.toml` sets `--remap-path-prefix` and `-Wl,-z,max-page-size=16384`
  per Android target. Don't override target rustflags via `RUSTFLAGS` env — it silently
  drops the 16 KiB alignment CI requires. Release profile (`il2cpp/Cargo.toml`) is
  `opt-level="z"`, thin LTO, strip, and deliberately **no** `panic=abort` (JNI must not abort the app).
- `app/build.gradle`: `useLegacyPackaging=true` is required so `System.loadLibrary("Tools")`
  can mmap the library. ARSCLib is consumed through the custom `stripArscStubs` task, which
  strips `android/` + `org/xmlpull/` stubs into `build/libs/ARSCLib-android.jar` — depend on
  that, never on raw ARSCLib.
- Release signing reads root `keystore.properties` (`storeFile/storePassword/keyAlias/keyPassword`,
  git-ignored); absent means the release APK is unsigned. `proguard-rules.pro` keeps
  `com.zapp.app.il2cpp.**` and `com.zapp.app.re.**` by name for JNI plus apksig reflection —
  renaming/moving those classes breaks release builds silently.
- `il2cpp/.github/workflows/android.yml` is a nested replica: GitHub never runs it. Root
  `.github/workflows/` (`build.yml`, plus manual-only `benchmark.yml`/`zign-bench.yml` for
  r2sr perf benches that need external `.so` fixtures, `accuracy.yml` for the LLVM-oracle
  accuracy gate, `r2-compare.yml` for the radare2 comparison) is the only real CI.

## Architecture that isn't obvious from filenames

- `MainActivity` (`singleTop`) hosts all sections by hide/show — fragments are cached and
  **never destroyed** on drawer switch, deliberately: RE Studio session/state lives in the
  process singleton `ReStudioStore`, terminal sessions in the foreground `TerminalService`
  (lazy-started on first Terminal open, max 8). Don't assume fragment lifecycle resets state.
  Extracted controllers follow one pattern — `PseudoTabController`, `ReMcpTabController`,
  `TerminalThemeController`, `GraphTabController`, `FlowDrawerController`, `ListTabController`,
  `DisasmLoaderController`, `TabChromeController`, `RowClickController`, `NavController`,
  `LibraryOpenController`, `GotoDialogController`, `ContextActionsController`,
  `ReListDialogController`: constructor takes `fragment` + a `getBinding` lambda (+ callback
  lambdas). Reuse it instead of growing the god fragments (`ReStudioFragment`, `TerminalFragment`).
- Intent routing in `MainActivity.handleExternalOpen`: `.so/.elf/.apk` → RE Studio, anything
  else → hex editor. External files arrive via `/proc/self/fd` descriptors or real paths —
  dumper and RE Studio both depend on that, since SAF grants often have no readable path.
- RE Studio's Kotlin↔Rust data plane is **tab-separated strings**: Rust `*_tsv()` in
  `r2sr/src/analysis/session/` (`summary.rs`, `functions.rs`, `symbols.rs`, `inspect.rs`,
  `lookup.rs`) ↔ column-index parsers in `re/ReModels.kt` (`ReTsvParser`).
  Change the format on both sides together (and its tests on both sides); Rust must sanitize
  tab/newline out of names/strings or Kotlin rows corrupt silently.
- `com.termux.*` (`app/src/main/java/com/termux/`) is vendored upstream Java (terminal
  emulator/view/shared) — the README's "Kotlin only" rule applies to new app code, not it.
  Its `JNI.java` deliberately has **no** `loadLibrary`: `libTools.so` must already be loaded
  (via `NativeTools`/`ReEngineNative` init or `TerminalService.ensureNativeLoaded`) before
  the first terminal session, or PTY calls fail.
- DWARF support lives in `r2sr/src/binary/dwarf/` (v2–v5: CUs, subprograms, line programs,
  `.debug_ranges`/`.debug_rnglists`); session parses lazily via `dwarf_info()` and exposes
  `dwarf_summary_tsv`/`query_dwarf_functions_tsv`/`lookup_dwarf_line_tsv`. Subprogram names and
  declaration locations resolve recursively through `DW_AT_specification`/`DW_AT_abstract_origin`
  (concrete DIE wins) with qualified namespace/class names; concrete DIEs without a direct name
  are kept when they have `low_pc`. `line_row_count` counts non-`end_sequence` rows, matching
  `llvm-dwarfdump --debug-line` data rows. Disasm rows get a
  `file:line:col` comment when the DWARF line changes. Compressed sections are decompressed
  by the built-in inflate in `dwarf/inflate.rs` (legacy `.zdebug_*` and `SHF_COMPRESSED`
  ELFCOMPRESS_ZLIB) and the pinned pure-Rust `ruzstd =0.9.1` decoder
  (`dwarf/zstd.rs`, ELFCOMPRESS_ZSTD as in NDK sysroot libs; `default-features = false` +
  explicit `std` only — adding it required the Cargo.lock update in both crates, and its
  StreamingDecoder is the only decoder API used). `DwarfSections` owns its bytes.
  Split-DWARF `.dwo` siblings are loaded and merged in `session::dwarf_info`
  (`merge_split_dwarf`, via `DW_AT_dwo_name`/`DW_AT_GNU_dwo_name` or conventional sibling
  names); `.dwp` packages are not read. Accuracy vs real binaries is gated in `benchmark.yml` ("DWARF accuracy check"
  step + `.github/scripts/dwarf_compare.py`) and `accuracy.yml` against `llvm-dwarfdump` on
  CI-generated `-g` fixtures and on the `bench-assets` release binary; synthetic unit tests
  are in `dwarf/tests.rs`.
- Accuracy measurement (r2sr vs ground truth) lives in `.github/workflows/accuracy.yml` +
  `.github/scripts/accuracy_compare.py`, driven by the `elf_dump`/`disasm_dump`/`pseudo_dump`/
  `dwarf_check` examples over a CI-generated fixture matrix (arches × opt levels × DWARF
  variants) plus NDK sysroot libs, system libs, rust cdylibs, and optionally libUE4.
  Ground-truth priority: fixture source + ELF/DWARF/ISA specs > LLVM tools
  (llvm-readelf/nm/objdump/dwarfdump/cxxfilt) > capstone > radare2 (`r2-compare.yml` is
  secondary; never copy a radare2 bug). Metrics are gated against
  `.github/baselines/accuracy.json` — the run fails on any regression. Never loosen
  normalizers, thresholds, or comparison logic to pass; reseed the baseline only from a
  bench-less run after a genuine improvement. Operand normalization in the script is
  presentational only (whitespace, annotation comments, immediate markers, numeral radix,
  disassembler alias spellings) and is documented in the script header.
- Known accuracy gaps (measured, not hidden): ARM `pop {..., pc}` epilogues are not
  classified as returns in `arch/extract.rs` (reclassifying them breaks prop folding on
  ARM loops — sum_loop folds to `return 0` — so ARM pseudo-code truncates at such
  epilogues); string-literal references through pointer variables are not folded to
  literals on ARM/MIPS/x86 (only AArch64 prints them); the MIPS lifter does not reorder
  branch delay slots (CFG-level fix pending); `std::_Bind` function-pointer merging in
  the demangler is not reproduced (llvm prints bound args inside the declarator);
  `decltype` pack-expansion (`Forward<...>(fp)` in TMemberFunctionCaller) is not expanded.
  Rust cdylib pseudo-code still has `.byte` fallbacks where scan ranges include
  data-in-text; disassembly there remains ≥99.9%.
- `ZappDocumentsProvider` must honor the caller's `projection` in
  `queryDocument`/`queryChildDocuments`/`querySearchDocuments`/`queryRoots` and write row
  values in the requested column order. Rigid clients (MT Manager) read columns by requested
  position; always returning the default projection order makes them read FLAGS as SIZE and
  every file shows a tiny constant size.
- Distro catalogue is hardcoded in `terminal/Distro.kt` (URL + SHA-256 per ABI per distro) —
  updating a distro version means editing that file. `DistroInstaller` invariants to preserve:
  verify SHA-256 before extracting, reject `..` tar entries, skip `dev/proc/sys`, create
  links only after files, and swap rootfs via staging+backup so a failed install keeps the old one.
- Broad manifest permissions (`MANAGE_EXTERNAL_STORAGE`, `QUERY_ALL_PACKAGES`,
  legacy external storage) are deliberate for a sideloaded RE tool that reads/writes arbitrary
  device files and APKs. Don't narrow them without reworking the `/storage/...` path flows.
- Signing secrets: anti-split/inject default to the bundled `assets/testkey.p12`
  (password `android`, in `ApkSigningHelper`). Passwords created via `KeystoreStore` sit in
  plaintext SharedPreferences (existing debt) — never log passwords or key material.

## File size and structure rules

- Soft limit 500 lines per file: above it, no new logic goes into the file; put it in a new file.
- Hard limit 800 lines: the file must be split by responsibility as soon as it is touched.
- Functions over ~80 lines must be broken into helpers.
- One file, one responsibility. If a name needs "and", split it.
- Rust: `foo/mod.rs` + submodules with `pub use` re-exports. Kotlin: controllers with the
  `fragment + getBinding` pattern.
- Splitting is move-only: never rename JNI, proguard-kept, or TSV-coupled symbols.
- Exceptions: vendored `com.termux.*`, generated files, static data tables.
- Comments minimal, English only, no separator lines. All repo text stays English.
- No local builds in this environment: verify through GitHub CI.

## Project rules (from README — preserve)

- New app code: Kotlin only. Comments: English, minimal, no references/links.
  UI text: English only. Icons: real vector drawables, never emoji.
- Update `README.md` with every new feature.
- Vendored Termux Java and the two Rust crates are the exceptions to "Kotlin only";
  keep new dependencies minimal — the app builds its own stripped ARSCLib jar and hand-rolls
  a JKS parser for a reason.
