//! Compile-time-ish sync check between Kotlin and Rust (audit #44/D2).
//!
//! Parses the Kotlin `external fun` declarations in
//! `app/src/main/java/com/zapp/app/re/` and `.../il2cpp/` and the Rust
//! `#[no_mangle] fn Java_...` exports in `il2cpp/jni/src/lib.rs` (plus
//! `r2sr/src/jni/mod.rs`, which currently holds no `Java_` exports), and
//! asserts every Kotlin method has a matching Rust export with a
//! compatible JNI signature (name + parameter/return descriptors).
//!
//! This is a plain source-text check — no JVM, no NDK, no built `.so` —
//! so it runs in `cargo test` on any host. If the Kotlin sources or the
//! Rust JNI file cannot be found/read in the current checkout (e.g. the
//! test is run from a source tree without the app module), the test
//! SKIPS with a message instead of failing: a missing tree is not a
//! signature mismatch.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// One Kotlin `external fun` declaration.
#[derive(Debug, Clone)]
struct KotlinFun {
    /// `Java_<pkg>_<class>_<name>` as the JVM expects it.
    jni_name: String,
    /// Raw Kotlin parameter types, in order.
    params: Vec<String>,
    /// Raw Kotlin return type (`Unit` when omitted).
    ret: String,
    /// Package path (`com/zapp/app/re`) of the declaring file, for
    /// resolving unqualified type names to descriptors.
    pkg_slash: String,
    /// Where it was found, for error messages.
    source: String,
}

/// One Rust `fn Java_...` export.
#[derive(Debug, Clone)]
struct RustExport {
    jni_name: String,
    /// JNI descriptors of the parameters after the implicit
    /// `(JNIEnv, JClass/JObject)` receiver pair.
    params: Vec<String>,
    /// JNI descriptor of the return type (`V` when the fn returns `()`).
    ret: String,
    source: String,
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Walk up from the crate root until a directory containing both the
/// Kotlin app module and the il2cpp JNI module is found. (The task text
/// suggests `../../app`, but in this checkout the crate sits at
/// `ZApps/r2sr`, so the app module is at `../app`; walking up handles
/// either layout instead of hard-coding a depth that may be wrong.)
fn workspace_root() -> Option<PathBuf> {
    let manifest = manifest_dir();
    let mut dir = Some(manifest.as_path());
    while let Some(d) = dir {
        if d.join("app/src/main/java/com/zapp/app/re").is_dir()
            && d.join("il2cpp/jni/src/lib.rs").is_file()
        {
            return Some(d.to_path_buf());
        }
        dir = d.parent();
    }
    None
}

/// Kotlin type name (without a trailing `?`) to JNI descriptor.
/// `declared` maps a type name declared in the scanned Kotlin files to
/// its package path (`com/zapp/app/il2cpp`); anything else is assumed to
/// live in the same package as the file that uses it.
fn kotlin_descriptor(ty: &str, pkg_slash: &str, declared: &HashMap<String, String>) -> String {
    let ty = ty.trim().trim_end_matches('?').trim();
    match ty {
        "Long" => "J".to_string(),
        "Int" => "I".to_string(),
        "Boolean" => "Z".to_string(),
        "Byte" => "B".to_string(),
        "Char" => "C".to_string(),
        "Short" => "S".to_string(),
        "Float" => "F".to_string(),
        "Double" => "D".to_string(),
        "Unit" => "V".to_string(),
        "String" => "Ljava/lang/String;".to_string(),
        "ByteArray" => "[B".to_string(),
        "IntArray" => "[I".to_string(),
        "LongArray" => "[J".to_string(),
        "BooleanArray" => "[Z".to_string(),
        "ShortArray" => "[S".to_string(),
        "CharArray" => "[C".to_string(),
        "FloatArray" => "[F".to_string(),
        "DoubleArray" => "[D".to_string(),
        _ => {
            if let Some(inner) = ty.strip_prefix("Array<").and_then(|t| t.strip_suffix('>')) {
                return format!("[{}", kotlin_descriptor(inner, pkg_slash, declared));
            }
            let pkg = declared
                .get(ty)
                .cloned()
                .unwrap_or_else(|| pkg_slash.to_string());
            format!("L{pkg}/{ty};")
        }
    }
}

/// Rust JNI type name to JNI descriptor. `None` means "implicit receiver
/// argument" (`JNIEnv` / `JClass` / `JObject` in the first two slots) or
/// an unrecognized type; `"*"` is the wildcard for any object/array
/// descriptor (Rust declares the parameter as a generic `JObject`, e.g.
/// the `DumpCallback` in `nativeRun`).
fn rust_descriptor(ty: &str) -> Option<String> {
    match ty.trim() {
        "JNIEnv" | "JClass" => None,
        "JObject" => Some("*".to_string()),
        "JString" | "jstring" => Some("Ljava/lang/String;".to_string()),
        "jlong" => Some("J".to_string()),
        "jint" => Some("I".to_string()),
        "jboolean" => Some("Z".to_string()),
        "jbyte" => Some("B".to_string()),
        "jchar" => Some("C".to_string()),
        "jshort" => Some("S".to_string()),
        "jfloat" => Some("F".to_string()),
        "jdouble" => Some("D".to_string()),
        "JByteArray" => Some("[B".to_string()),
        "JIntArray" => Some("[I".to_string()),
        "JLongArray" => Some("[J".to_string()),
        "JBooleanArray" => Some("[Z".to_string()),
        _ => None,
    }
}

/// Split a comma-separated parameter list at top level (commas inside
/// `<...>` generics do not split).
fn split_params(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in list.chars() {
        match c {
            '<' => {
                depth += 1;
                cur.push(c);
            }
            '>' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Index just past the matching close paren of the `(` at `open`.
fn match_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `object`/`class`/`interface` NAME declarations in a Kotlin file, in
/// order of appearance: `(byte_offset, name)`.
fn kotlin_declarations(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for kw in ["object ", "class ", "interface "] {
        let mut start = 0;
        while let Some(pos) = text[start..].find(kw) {
            let abs = start + pos;
            let after = &text[abs + kw.len()..];
            let name: String = after.chars().take_while(|&c| is_ident_char(c)).collect();
            if !name.is_empty() {
                out.push((abs, name));
            }
            start = abs + kw.len();
        }
    }
    out.sort_by_key(|&(off, _)| off);
    out
}

fn kotlin_package(text: &str) -> String {
    text.lines()
        .find_map(|l| {
            let l = l.trim();
            l.strip_prefix("package ")
                .map(|p| p.trim().trim_end_matches(';').to_string())
        })
        .unwrap_or_default()
}

/// Parse all `external fun` declarations in one Kotlin file.
fn parse_kotlin_file(path: &Path, text: &str) -> Vec<KotlinFun> {
    let pkg = kotlin_package(text);
    let pkg_slash = pkg.replace('.', "/");
    let pkg_us = pkg.replace('.', "_");
    let decls = kotlin_declarations(text);
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(pos) = text[start..].find("external fun ") {
        let abs = start + pos;
        let rest = &text[abs + "external fun ".len()..];
        let name: String = rest.chars().take_while(|&c| is_ident_char(c)).collect();
        if name.is_empty() {
            start = abs + 1;
            continue;
        }
        let after_name = &rest[name.len()..];
        let open_rel = match after_name.find('(') {
            Some(o) => o,
            None => {
                start = abs + 1;
                continue;
            }
        };
        let open_abs = abs + "external fun ".len() + name.len() + open_rel;
        let close_abs = match match_paren(text, open_abs) {
            Some(c) => c,
            None => {
                start = abs + 1;
                continue;
            }
        };
        let param_list = &text[open_abs + 1..close_abs - 1];
        let params: Vec<String> = split_params(param_list)
            .iter()
            .filter_map(|p| {
                let p = p.split('=').next().unwrap_or(p);
                let ty = p.split(':').nth(1)?.trim();
                Some(ty.to_string())
            })
            .collect();
        // Return type: `:` + type after the closing paren, else Unit.
        let after = text[close_abs..].trim_start();
        let ret = if let Some(t) = after.strip_prefix(':') {
            let t = t.trim_start();
            let mut end = 0;
            let mut angle = 0i32;
            for (i, c) in t.char_indices() {
                match c {
                    '<' => angle += 1,
                    '>' => angle -= 1,
                    _ if angle == 0 && !(is_ident_char(c) || c == '?' || c == '.') => break,
                    _ => {}
                }
                end = i + c.len_utf8();
            }
            t[..end].trim().to_string()
        } else {
            "Unit".to_string()
        };
        // Enclosing declaration: the nearest object/class/interface before it.
        let enclosing = decls
            .iter()
            .rev()
            .find(|&&(off, _)| off < abs)
            .map(|(_, n)| n.clone())
            .unwrap_or_default();
        out.push(KotlinFun {
            jni_name: format!("Java_{pkg_us}_{enclosing}_{name}"),
            params,
            ret,
            pkg_slash: pkg_slash.clone(),
            source: format!("{}: external fun {name}", path.display()),
        });
        start = close_abs;
    }
    out
}

/// Parse all `fn Java_...` exports in one Rust file.
fn parse_rust_file(path: &Path, text: &str) -> Vec<RustExport> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(pos) = text[start..].find("fn Java_") {
        let abs = start + pos + "fn ".len();
        let rest = &text[abs..];
        let name: String = rest.chars().take_while(|&c| is_ident_char(c)).collect();
        if name.is_empty() || !name.starts_with("Java_") {
            start = abs + 1;
            continue;
        }
        let after_name = &rest[name.len()..];
        let open_rel = match after_name.find('(') {
            Some(o) => o,
            None => {
                start = abs + 1;
                continue;
            }
        };
        let open_abs = abs + name.len() + open_rel;
        let close_abs = match match_paren(text, open_abs) {
            Some(c) => c,
            None => {
                start = abs + 1;
                continue;
            }
        };
        let param_list = &text[open_abs + 1..close_abs - 1];
        let raw_params: Vec<String> = split_params(param_list)
            .iter()
            .filter_map(|p| {
                let p = p.trim().strip_prefix("mut ").unwrap_or(p.trim());
                let ty = p.split(':').nth(1)?.trim();
                Some(ty.to_string())
            })
            .collect();
        // First two params are the implicit (JNIEnv, JClass/JObject)
        // receiver pair; the rest are the real arguments.
        let params: Vec<String> = raw_params
            .iter()
            .skip(2)
            .map(|t| rust_descriptor(t).unwrap_or_else(|| format!("UNKNOWN:{t}")))
            .collect();
        // Return type: `-> Type` after the closing paren, else `V`.
        let after = text[close_abs..].trim_start();
        let ret = if let Some(t) = after.strip_prefix("->") {
            let t = t.trim_start();
            let ty: String = t.chars().take_while(|&c| is_ident_char(c)).collect();
            rust_descriptor(&ty).unwrap_or_else(|| format!("UNKNOWN:{ty}"))
        } else {
            "V".to_string()
        };
        out.push(RustExport {
            jni_name: name,
            params,
            ret,
            source: path.display().to_string(),
        });
        start = close_abs;
    }
    out
}

/// Two descriptors are compatible when equal, or when the Rust side
/// declares a generic `JObject` (`"*"`), which accepts any object/array.
fn descriptors_compatible(rust: &str, kotlin: &str) -> bool {
    rust == kotlin || rust == "*"
}

#[test]
fn jni_signatures_match_kotlin() {
    let Some(root) = workspace_root() else {
        eprintln!(
            "SKIP jni_sync: could not find the ZApps tree (app module + \
             il2cpp/jni/src/lib.rs) above CARGO_MANIFEST_DIR={} — the app \
             module is not present in this checkout, so there is nothing \
             to check against.",
            manifest_dir().display()
        );
        return;
    };
    let kotlin_dirs = [
        root.join("app/src/main/java/com/zapp/app/re"),
        root.join("app/src/main/java/com/zapp/app/il2cpp"),
    ];
    let rust_files = [
        root.join("il2cpp/jni/src/lib.rs"),
        manifest_dir().join("src/jni/mod.rs"),
    ];

    // --- Kotlin side ------------------------------------------------------
    let mut kotlin_src: Vec<(PathBuf, String)> = Vec::new();
    for dir in &kotlin_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "kt") {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    kotlin_src.push((path, text));
                }
            }
        }
    }
    if kotlin_src.is_empty() {
        eprintln!(
            "SKIP jni_sync: no Kotlin sources readable under {:?} — \
             the app module is not present in this checkout, so there is \
             nothing to check against.",
            kotlin_dirs
        );
        return;
    }

    // First pass: every type declared in the scanned Kotlin files, so a
    // parameter typed `DumpCallback` resolves to its real package.
    let mut declared: HashMap<String, String> = HashMap::new();
    for (_, text) in &kotlin_src {
        let pkg_slash = kotlin_package(text).replace('.', "/");
        for (_, name) in kotlin_declarations(text) {
            declared.insert(name, pkg_slash.clone());
        }
    }

    let mut kotlin_funs: Vec<KotlinFun> = Vec::new();
    for (path, text) in &kotlin_src {
        kotlin_funs.extend(parse_kotlin_file(path, text));
    }
    if kotlin_funs.is_empty() {
        panic!(
            "jni_sync: Kotlin sources were readable but no `external fun` \
             declarations were parsed — the parser is out of date, not the \
             Kotlin side. Files scanned: {:?}",
            kotlin_src.iter().map(|(p, _)| p).collect::<Vec<_>>()
        );
    }

    // --- Rust side --------------------------------------------------------
    let mut rust_src: Vec<(PathBuf, String)> = Vec::new();
    for path in &rust_files {
        if let Ok(text) = std::fs::read_to_string(path) {
            rust_src.push((path.clone(), text));
        }
    }
    if rust_src.is_empty() {
        eprintln!(
            "SKIP jni_sync: no Rust JNI sources readable under {:?} — \
             the il2cpp module is not present in this checkout.",
            rust_files
        );
        return;
    }
    let mut rust_exports: Vec<RustExport> = Vec::new();
    for (path, text) in &rust_src {
        rust_exports.extend(parse_rust_file(path, text));
    }
    if rust_exports.is_empty() {
        panic!(
            "jni_sync: Rust JNI sources were readable but no `fn Java_...` \
             exports were parsed — the parser is out of date. Files scanned: {:?}",
            rust_src.iter().map(|(p, _)| p).collect::<Vec<_>>()
        );
    }

    // --- Compare ----------------------------------------------------------
    let rust_by_name: HashMap<&str, &RustExport> = rust_exports
        .iter()
        .map(|e| (e.jni_name.as_str(), e))
        .collect();
    let mut mismatches: Vec<String> = Vec::new();
    for fun in &kotlin_funs {
        let k_params: Vec<String> = fun
            .params
            .iter()
            .map(|t| kotlin_descriptor(t, &fun.pkg_slash, &declared))
            .collect();
        let k_ret = kotlin_descriptor(&fun.ret, &fun.pkg_slash, &declared);
        let Some(rust) = rust_by_name.get(fun.jni_name.as_str()) else {
            mismatches.push(format!(
                "MISSING Rust export for Kotlin {} ({}): expected {}({}){}",
                fun.jni_name,
                fun.source,
                fun.jni_name,
                k_params.join(", "),
                k_ret
            ));
            continue;
        };
        if rust.params.len() != k_params.len() {
            mismatches.push(format!(
                "{}: parameter count differs (Kotlin {} vs Rust {}): {} vs {} [{}]",
                fun.jni_name,
                k_params.len(),
                rust.params.len(),
                k_params.join(", "),
                rust.params.join(", "),
                rust.source
            ));
            continue;
        }
        for (i, (r, k)) in rust.params.iter().zip(k_params.iter()).enumerate() {
            if !descriptors_compatible(r, k) {
                mismatches.push(format!(
                    "{}: parameter {} differs (Kotlin {} vs Rust {}) [{}]",
                    fun.jni_name, i, k, r, rust.source
                ));
            }
        }
        if !descriptors_compatible(&rust.ret, &k_ret) {
            mismatches.push(format!(
                "{}: return type differs (Kotlin {} vs Rust {}) [{}]",
                fun.jni_name, k_ret, rust.ret, rust.source
            ));
        }
    }
    // Reverse direction: a Rust export with no Kotlin declaration is dead
    // JNI surface (or a Kotlin method that was renamed/deleted).
    let kotlin_names: HashSet<&str> = kotlin_funs.iter().map(|f| f.jni_name.as_str()).collect();
    for rust in &rust_exports {
        if !kotlin_names.contains(rust.jni_name.as_str()) {
            mismatches.push(format!(
                "EXTRA Rust export {} with no Kotlin `external fun` [{}]",
                rust.jni_name, rust.source
            ));
        }
    }

    eprintln!(
        "jni_sync: checked {} Kotlin external funs against {} Rust exports",
        kotlin_funs.len(),
        rust_exports.len()
    );
    assert!(
        mismatches.is_empty(),
        "Kotlin/Rust JNI mismatch ({}):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
