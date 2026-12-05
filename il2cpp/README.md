# il2cppdumper

A fast IL2CPP dumper written in Rust. Give it the native IL2CPP binary from a Unity game and its `global-metadata.dat`, and it gives you back readable C# declarations, a C header with the struct layouts, JSON for your disassembler, and stub .NET assemblies you can open in a decompiler.

It's one small CLI binary (under 1 MiB) plus a library crate, `il2cppdumper_core`, that you can embed in your own tools. There's no .NET runtime to install, no Python, and no native dependencies beyond the C runtime. The same source builds for desktop and for Android.

## What you get

A full run writes these files into the output directory:

| File | What it is |
| --- | --- |
| `dump.cs` | Every type, field, method and (optionally) property and attribute, as C# declarations. Field offsets and method addresses are included as comments. |
| `il2cpp.h` | C header with the struct layouts for the game's types. |
| `script.json` | Method and string addresses, signatures and metadata references, for the disassembler scripts. |
| `stringliteral.json` | The string literals found in the metadata, with their addresses. |
| `DummyDll/*.dll` | Stub assemblies that mirror the game's types, fields and method signatures. Handy for browsing in dnSpy, ILSpy and friends. |

The `core/assets/scripts` folder has helper scripts for IDA, Ghidra, Hopper and Binary Ninja.

## Supported inputs

**Binaries:** ELF (32 and 64-bit), Mach-O (32 and 64-bit, including fat binaries), PE, NSO (including LZ4-compressed ones) and WebAssembly.

**Metadata:** `global-metadata.dat` versions 16 through 39, plus 106 to 108, 110 and 111. The 24.x sub-versions are detected automatically. The metadata version is read from the file, so you normally don't have to tell the tool anything.

Libraries that were dumped from memory work too. The tool notices and asks for the base address (see [Troubleshooting](#troubleshooting)).

## Building

You need Rust 1.91 or newer. That's the minimum supported version, and CI checks it on every push. There are no system libraries to install.

```bash
cargo build --release --locked -p il2cppdumper-cli
```

The binary ends up at `target/release/il2cppdumper-cli`.

The release profile is tuned for size: `opt-level = "z"`, thin LTO, one codegen unit, stripped symbols. If you care more about speed than binary size, override the optimization level when you build:

```bash
CARGO_PROFILE_RELEASE_OPT_LEVEL=3 cargo build --release --locked -p il2cppdumper-cli
```

That cuts the time per dump by about a quarter, for a binary that's about 16% bigger. Numbers are in [Performance](#performance).

## Usage

```bash
il2cppdumper-cli --metadata global-metadata.dat --lib libil2cpp.so --out ./dump
```

The three paths can also be given positionally, in any order. The tool tells the metadata file apart from the binary by its magic bytes. With this form the output directory has to exist already (`--out` creates it for you):

```bash
il2cppdumper-cli libil2cpp.so global-metadata.dat ./dump
```

### Options

| Option | Effect |
| --- | --- |
| `--config <path>` | Load options from a JSON file (see below). Flags on the command line are applied on top of it. |
| `--force-version N` | Use this IL2CPP version (for example `24.3`) instead of the one in the metadata. Implies `--force-il2cpp-version`. |
| `--force-il2cpp-version` | Use the configured forced version instead of the metadata version. |
| `--no-dummy-dll` | Skip the `DummyDll` folder. |
| `--no-struct` | Skip `il2cpp.h`, `script.json` and `stringliteral.json`. |
| `--no-token` | Leave the token attributes out of the dummy assemblies. |
| `--no-dump-method` | Leave methods out of `dump.cs`. |
| `--no-dump-field` | Leave fields out of `dump.cs`. |
| `--dump-property` | Include properties in `dump.cs`. |
| `--dump-attribute` | Include custom attributes in `dump.cs`. |
| `--no-dump-field-offset` | Leave field offsets out of `dump.cs`. |
| `--no-dump-method-offset` | Leave method offsets out of `dump.cs`. |
| `--no-dump-type-def-index` | Leave `TypeDefIndex` comments out of `dump.cs`. |
| `--force-dump` | Treat the binary as a dump file even when it isn't detected as one. |
| `--no-redirected-pointer` | Don't reload a dumped ELF after you give it a base address. |
| `--no-require-any-key` | Never wait for a key press at the end. |

### Config file

Every field is optional. Anything you leave out keeps its default.

```json
{
  "dump_property": true,
  "dump_attribute": true,
  "generate_dummy_dll": false,
  "require_any_key": false
}
```

| Field | Default |
| --- | --- |
| `dump_method`, `dump_field` | `true` |
| `dump_property`, `dump_attribute` | `false` |
| `dump_field_offset`, `dump_method_offset`, `dump_type_def_index` | `true` |
| `generate_dummy_dll`, `generate_struct`, `dummy_dll_add_token` | `true` |
| `require_any_key` | `true` |
| `force_il2cpp_version`, `force_dump`, `no_redirected_pointer` | `false` |
| `force_version` | `24.3` (only used when `force_il2cpp_version` is on) |

### Running it from scripts

When stdin is a terminal, the CLI waits for a key press after a successful dump. Pass `--no-require-any-key` (or set `require_any_key` to `false`) in CI and scripts. With piped or closed stdin it never waits.

The exit code is `0` on success, `1` if the dump failed (unreadable or invalid input, or a prompt that got cancelled), and `2` for a bad command line or an unreadable config file. Errors go to stderr.

## Using it as a library

Add the core crate as a dependency (a path dependency works fine from a checkout):

```toml
[dependencies]
il2cppdumper_core = { path = "../il2cppdumper/core" }
```

```rust
use std::sync::atomic::AtomicBool;

use il2cppdumper_core::{run, Config, NullLogger, NullPrompter};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config {
        dump_property: true,
        generate_dummy_dll: false,
        ..Config::default()
    };
    let cancel = AtomicBool::new(false);

    let summary = run(
        "global-metadata.dat",
        "libil2cpp.so",
        "out",
        &config,
        &NullLogger,
        &NullPrompter,
        &cancel,
    )?;

    println!(
        "{} lines of dump.cs, {} assemblies",
        summary.dump_cs_lines, summary.dll_count
    );
    Ok(())
}
```

A few things worth knowing:

- Implement `Logger` to receive progress messages, and `Prompter` to answer the questions the tool sometimes has to ask (manual registration addresses, dump base address, which slice of a fat Mach-O to use). `NullPrompter` cancels every prompt, which is what you want for unattended runs.
- Set the `AtomicBool` from another thread to cancel a run in progress. The flag is checked between stages, and `run` then returns an error carrying `CANCELLED_MESSAGE`.
- The crate is at version 0.1, so expect the API to move a bit before 1.0.

## Android

The workflow in `.github/workflows/android.yml` builds the CLI for all four Android ABIs with the NDK that ships on GitHub's Ubuntu runners (API level 24):

| ABI | Rust target |
| --- | --- |
| `arm64-v8a` | `aarch64-linux-android` |
| `armeabi-v7a` | `armv7-linux-androideabi` |
| `x86_64` | `x86_64-linux-android` |
| `x86` | `i686-linux-android` |

It runs on every push and pull request. A first job checks the workspace on the minimum supported Rust version, and the build matrix only starts once that passes. Each binary is uploaded as an artifact named `il2cppdumper-cli-android-<abi>`.

You can also start it by hand from the Actions tab and pick the optimization level: `z` (smaller, the default) or `3` (faster).

To cross-compile locally, point Cargo at the NDK's linker the same way the workflow does:

```bash
rustup target add aarch64-linux-android
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
cargo build --release --locked -p il2cppdumper-cli --target aarch64-linux-android
```

## Performance

The dumper runs on a single thread, so how fast it is mostly comes down to single-core speed and how much output you ask for.

**Workload.** A large production Unity title: a 76.8 MiB arm64 `libil2cpp.so` and a 15.4 MiB version 31 `global-metadata.dat`. The dump is 881,362 lines of `dump.cs` and 170 assemblies.

**Machine.** Intel Xeon at 2.30 GHz, 1 vCPU, 3.9 GB RAM, Linux 6.18 in a VM, Rust 1.100.0. Input files were in the page cache and output went to tmpfs, so these numbers measure compute rather than disk.

**Method.** One warm-up run, then the median of 7 runs. Run-to-run spread (standard deviation) was about 5 to 9%.

| What you ask for | Flags | `opt-level=z` | `opt-level=3` | Peak memory | Output |
| --- | --- | --- | --- | --- | --- |
| `dump.cs` only | `--no-dummy-dll --no-struct` | 0.83 s | 0.62 s | 222 MiB | 31.5 MB |
| `dump.cs` + DummyDll | `--no-struct` | 1.91 s | 1.46 s | 380 MiB | 56.5 MB |
| `dump.cs` + header and JSON | `--no-dummy-dll` | 3.12 s | 2.27 s | 562 MiB | 205.9 MB |
| Everything (default) | none | 3.77 s | 2.83 s | 562 MiB | 231.0 MB |
| Everything + properties and attributes | `--dump-property --dump-attribute` | 4.06 s | 2.91 s | 562 MiB | 233.5 MB |

Where the time goes in a default run:

| Phase | `opt-level=z` | `opt-level=3` |
| --- | --- | --- |
| Parse metadata | 0.09 s | 0.03 s |
| Load the binary | 0.12 s | 0.09 s |
| Find registrations, init from metadata | 0.19 s | 0.13 s |
| Write `dump.cs` | 0.39 s | 0.31 s |
| Write `il2cpp.h`, `script.json`, `stringliteral.json` | 2.01 s | 1.55 s |
| Write DummyDll | 0.99 s | 0.76 s |

What to take from this:

- **The header and JSON files are the expensive part.** They add up to roughly 175 MB of text on a game this size and make up over half of a default run. If you only need `dump.cs` and the dummy assemblies, `--no-struct` cuts the run time roughly in half.
- **`dump.cs` on its own is quick.** About a million lines per second at `opt-level=z`.
- **`opt-level=3` is worth it if you dump a lot.** It was 1.3 to 1.4 times faster across every configuration. The binary grows from 965 KiB to 1,119 KiB.
- **Writing to a real disk costs a bit extra.** A default run took 4.1 s (`z`) and 3.2 s (`3`) on the VM's virtual disk.
- **Startup is negligible.** `--help` returns in about 2 ms.
- **Peak memory reaches about six times the input size** when everything is enabled. Plan for it if you batch-process several games in parallel.

Clean builds, dependencies included, took 19 s (`z`) and 27 s (`3`) on that single vCPU.

To measure on your own files:

```bash
cargo build --release --locked -p il2cppdumper-cli
for i in 1 2 3 4 5; do
  /usr/bin/time -f "%e s, %M KiB peak" \
    target/release/il2cppdumper-cli \
      --metadata global-metadata.dat --lib libil2cpp.so \
      --out /dev/shm/dump --no-require-any-key > /dev/null
done
```

## Reliability

- **Bad input fails cleanly.** Missing, empty, random, truncated and header-corrupted files all end with exit code 1 and a one-line error. Nothing panics, and each of these cases failed in about a tenth of a second or less.
- **Output is deterministic.** Two runs on the same input produce byte-identical files, and builds at `opt-level=z` and `opt-level=3` produce identical output too.
- **Android is built on every push**, for all four ABIs, and the workspace is checked on the minimum supported Rust version first.

## Troubleshooting

**`Metadata file supplied is not valid metadata`.** The file isn't a stock `global-metadata.dat`. Check that you picked the right file. If you did, the game probably encrypts or obfuscates its metadata, and it has to be decrypted before this tool can read it.

**`Can't use auto mode to process file, try manual mode`.** The automatic search couldn't find the registration tables. The tool then asks for the `CodeRegistration` and `MetadataRegistration` addresses in hex. You can find them with a disassembler.

**`Detected this may be a dump file`.** The ELF looks like it was dumped from memory. Enter the base address it was dumped at, or `0` to carry on as a normal file. `--force-dump` makes the tool treat the binary as a dump even when it isn't detected as one.

**`Forced Il2Cpp version ... differs from metadata version`.** You used `--force-version` with a version that doesn't match the file. If the dump then fails, drop the flag and let the tool read the version from the metadata.

**The run is slow or the output is huge.** `il2cpp.h` and `script.json` can each be well over 80 MB for a large game. Use `--no-struct` if you don't need them.

**It hangs at the end of a script.** Add `--no-require-any-key`.

## Project layout

```
.
├── cli/                          il2cppdumper-cli: argument parsing and stdin prompts
├── core/                         il2cppdumper_core library
│   ├── src/binary/               ELF, Mach-O, PE, NSO and WebAssembly loaders
│   ├── src/metadata/             global-metadata.dat parser
│   ├── src/search/               registration table search
│   ├── src/output/               dump.cs, il2cpp.h, script.json and DummyDll writers
│   ├── assets/                   base dummy assembly and disassembler scripts
│   └── tests/                    integration and regression tests
├── .cargo/config.toml            keeps build-machine paths out of release binaries
└── .github/workflows/android.yml
```

## Contributing

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --locked --workspace
```

Some of the end-to-end tests need real game binaries. Those are too big to commit and not ours to redistribute, so the tests read them from a git-ignored fixtures directory in the repo root (the top of `core/tests/integration.rs` describes the layout). The regression tests skip themselves when their fixtures are missing. The end-to-end tests in `integration.rs` don't, so expect those to fail until you've provided fixtures.

## License

MIT. See the `license` field in `Cargo.toml`.

Only use this on software you own or have permission to analyze.
