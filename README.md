# ZApp

Android app in Kotlin. App icon: the Z logo (GTA VI Vice Neon palette).

## Features

- Dashboard, IL2CPP dumper, anti-split merger, library injector, hex editor
  (with a Hex Gen tool: overflow menu → generates ARMv7/ARM64 return-value,
  NOP, and RET hex patch codes for Int/Long/Float/Double/Bool, copyable to
  the clipboard; opening an APK lists its native libraries, edits to a
  library repack and re-sign the APK on save using the active anti-split
  keystore, then installs it — with an uninstall prompt first when the
  installed copy is signed with a different key),
  RE Studio (ELF browser/disassembler/decompiler with C-like pseudo-code
  for AArch64, ARM32/Thumb, x86-64/x86, and MIPS; DWARF debug info including
  zlib/zstd-compressed and split (`.dwo`) sections; disassembly and pseudo-code
  accuracy measured against LLVM tools in the manual `accuracy` workflow and
  against radare2 in the manual `r2-compare` workflow; the built-in MCP server
  exposes the session to external tools, including raw byte reads at any VA).
- Terminal: proot Linux distros on a non-root phone, Termux terminal
  view/emulator, PTY ported to Rust inside `libTools.so` (no separate
  `libtermux.so`).
  - Distros: Ubuntu 24.04.4, Alpine 3.21/3.20, Debian 13.8, Kali
    2026.3-minimal, Void 20250202. Installer in Settings with download
    progress, SHA-256 check, extract progress; switching keeps the old
    rootfs, explicit delete removes it.
  - Lazy foreground service, max 8 sessions, session notification
    (Open/New/Kill all), extra keys above the keyboard, pinch zoom,
    bracketed paste, JetBrainsMono Nerd Font.
  - Right drawer (`≡` key): Sessions (switch/rename/kill), Tools
    (OpenCode, Claude Code, Google Antigravity, Hermes Agent, Codex —
    install in the current session, open installed tools in a new
    session), Theme (terminal color palettes, Starship prompt presets,
    zsh autosuggestion + syntax highlighting toggle), Files (read-only
    browser for the current session's distro rootfs; guest symlinks
    resolve inside the rootfs, tap a folder to enter it, long-press for
    details with copy-path / `cd` / `ls -l` in the terminal).
  - Install commands run hidden behind an "Installing …" line and clear
    the screen on success.
  - Files app / MT Manager access via one SAF root `ZApp/` with a folder
    per installed distro holding its rootfs.

## Structure

- `MainActivity` — toolbar, hamburger drawer, fragment host.
- `ui/*` — one fragment per drawer section; `ui/settings` also hosts the
  distro installer.
- `terminal/` — terminal fragment/service, distro catalogue/installer,
  AI tools, theme customization, DocumentsProvider.
- `res/layout`, `res/drawable`, `res/values` — layouts, Material vector
  icons, strings/colors/theme.
- Oversized files were split by responsibility into small modules (pure
  refactor, no behavior change); see "File size and structure rules" in
  `AGENTS.md`.

## Rules

- Kotlin only.
- Comments: English, minimal, to the point, no references.
- UI text: English only.
- Icons: real vector icons, never emoji.
- Update this README with every new feature.

## Build

```bash
./gradlew assembleDebug     # debug APK
./gradlew assembleRelease   # release APK (minified)
```

Release signing: create `keystore.properties` in the project root with
`storeFile`, `storePassword`, `keyAlias`, `keyPassword`.

CI: GitHub Actions `build.yml`, manual dispatch only.

## Native engine (Il2Cpp)

The Il2Cpp dumper engine is a Rust workspace inside this project at
`il2cpp/`:

- `core/` — the dumper library (`il2cppdumper_core`).
- `jni/` — JNI bridge crate; builds `libTools.so`, loaded from Kotlin via
  `System.loadLibrary("Tools")` (`com.zapp.app.il2cpp.NativeTools`). The
  terminal PTY also lives here (`termux_pty.rs`).
- `cli/` — standalone command-line frontend for the same core.

Rebuild `libTools.so` (needs Rust + Android NDK r28c):

```bash
cd il2cpp
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=<ndk>/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
cargo build --release --target aarch64-linux-android -p il2cppdumper_jni
cp target/aarch64-linux-android/release/libTools.so \
   ../../app/src/main/jniLibs/arm64-v8a/libTools.so
```
