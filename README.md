# ZApp

Production-ready Android app in Kotlin. App icon: the Z logo (GTA VI Vice Neon palette).

## Structure

- `MainActivity` — toolbar, hamburger drawer, fragment host.
- `ui/home`, `ui/explore`, `ui/profile`, `ui/settings` — one fragment per drawer section.
- `res/layout` — DrawerLayout + NavigationView, one shared section layout.
- `res/drawable` — Material vector icons only. No emoji icons.
- `res/values` — strings, colors (brand palette), theme.

## Rules

- Kotlin only.
- Comments: English, minimal, to the point.
- Icons: real vector icons, never emoji.

## Build

```bash
./gradlew assembleDebug     # debug APK
./gradlew assembleRelease   # release APK (minified)
```

Release signing: create `keystore.properties` in the project root with
`storeFile`, `storePassword`, `keyAlias`, `keyPassword`.

## Native engine (Il2Cpp)

The Il2Cpp dumper engine is a Rust workspace that lives inside this
project at `l2cpp/`:

- `core/` — the dumper library (`il2cppdumper_core`).
- `jni/` — JNI bridge crate; builds `libTools.so`, loaded from Kotlin via
  `System.loadLibrary("Tools")` (`com.zapp.app.il2cpp.NativeTools`).
- `cli/` — standalone command-line frontend for the same core.

Rebuild `libTools.so` (needs Rust + Android NDK r28c):

```bash
cd il2cpp
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=<ndk>/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang \
cargo build --release --target aarch64-linux-android -p il2cppdumper_jni
cp target/aarch64-linux-android/release/libTools.so \
   ../../app/src/main/jniLibs/arm64-v8a/libTools.so
```
