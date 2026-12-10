//! JNI bridge between ZApp (Kotlin) and il2cppdumper_core.
//!
//! Loaded with System.loadLibrary("Tools"). All core callbacks (log,
//! prompt) run synchronously on the thread that called nativeRun, which
//! Kotlin always invokes from a background thread, so the Kotlin side may
//! block inside a prompt while it waits for the user's dialog answer.

use il2cppdumper_core::{run, Config, LogLevel, Logger, Prompter};
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};

// PTY subprocess JNI exports.
mod termux_pty;

static CANCEL: AtomicBool = AtomicBool::new(false);

struct KotlinBridge {
    vm: JavaVM,
    callback: GlobalRef,
}

impl KotlinBridge {
    fn new(env: &mut JNIEnv, callback: &JObject) -> Option<Self> {
        let vm = env.get_java_vm().ok()?;
        let callback = env.new_global_ref(callback).ok()?;
        Some(KotlinBridge { vm, callback })
    }

    // Runs `f` with an env for the current thread (already attached, since
    // every callback happens inside the nativeRun call).
    fn with_env<R>(&self, f: impl FnOnce(&mut JNIEnv) -> R) -> Option<R> {
        if let Ok(mut env) = self.vm.get_env() {
            return Some(f(&mut env));
        }
        let mut guard = self.vm.attach_current_thread().ok()?;
        Some(f(&mut guard))
    }

    fn jstr<'local>(env: &mut JNIEnv<'local>, s: &str) -> JObject<'local> {
        match env.new_string(s) {
            Ok(v) => v.into(),
            Err(_) => JObject::null(),
        }
    }

    fn clear_exception(env: &mut JNIEnv) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }
}

impl Logger for KotlinBridge {
    fn log(&self, level: LogLevel, msg: &str) {
        self.with_env(|env| {
            let text = Self::jstr(env, msg);
            let _ = env.call_method(
                self.callback.as_obj(),
                "onLog",
                "(ILjava/lang/String;)V",
                &[JValue::Int(level.as_int()), JValue::Object(&text)],
            );
            Self::clear_exception(env);
        });
    }
}

impl Prompter for KotlinBridge {
    fn prompt_hex(&self, title: &str, message: &str, _default: Option<u64>) -> Option<u64> {
        let text = self.with_env(|env| {
            let j_title = Self::jstr(env, title);
            let j_msg = Self::jstr(env, message);
            let result = env.call_method(
                self.callback.as_obj(),
                "onPromptHex",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&j_title), JValue::Object(&j_msg)],
            );
            let obj = match result {
                Ok(v) => v.l().ok(),
                Err(_) => None,
            };
            Self::clear_exception(env);
            let obj = obj?;
            if obj.is_null() {
                return None;
            }
            let j_string: JString = obj.into();
            env.get_string(&j_string).ok().map(Into::into)
        })??;
        let text: String = text;
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let hex = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        u64::from_str_radix(hex, 16).ok()
    }

    fn prompt_choice(&self, title: &str, message: &str, options: &[String]) -> Option<usize> {
        self.with_env(|env| {
            let j_title = Self::jstr(env, title);
            let j_msg = Self::jstr(env, message);
            let array = env
                .new_object_array(options.len() as i32, "java/lang/String", JObject::null())
                .ok()?;
            for (i, option) in options.iter().enumerate() {
                let value = Self::jstr(env, option);
                env.set_object_array_element(&array, i as i32, value).ok()?;
            }
            let array_obj: JObject = array.into();
            let result = env.call_method(
                self.callback.as_obj(),
                "onPromptChoice",
                "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;)I",
                &[
                    JValue::Object(&j_title),
                    JValue::Object(&j_msg),
                    JValue::Object(&array_obj),
                ],
            );
            Self::clear_exception(env);
            let index = result.ok()?.i().ok()?;
            if index < 0 {
                None
            } else {
                Some(index as usize)
            }
        })?
    }
}

fn to_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn read_jstring(env: &mut JNIEnv, value: &JString) -> String {
    env.get_string(value).map(Into::into).unwrap_or_default()
}

/// Runs one dump. Returns null on success, or an error message string.
/// Kotlin side: NativeTools.nativeRun in package com.zapp.app.il2cpp.
#[no_mangle]
pub extern "system" fn Java_com_zapp_app_il2cpp_NativeTools_nativeRun(
    mut env: JNIEnv,
    _this: JObject,
    metadata: JString,
    lib: JString,
    out_dir: JString,
    config_json: JString,
    callback: JObject,
) -> jstring {
    let metadata_path = read_jstring(&mut env, &metadata);
    let lib_path = read_jstring(&mut env, &lib);
    let output_dir = read_jstring(&mut env, &out_dir);
    let config_text = read_jstring(&mut env, &config_json);

    let config = match Config::from_json(&config_text) {
        Ok(config) => config,
        Err(e) => return to_jstring(&mut env, &format!("Invalid config: {e:#}")),
    };
    let bridge = match KotlinBridge::new(&mut env, &callback) {
        Some(bridge) => bridge,
        None => return to_jstring(&mut env, "Failed to set up the native bridge."),
    };

    CANCEL.store(false, Ordering::Relaxed);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run(
            &metadata_path,
            &lib_path,
            &output_dir,
            &config,
            &bridge,
            &bridge,
            &CANCEL,
        )
    }));
    match outcome {
        Ok(Ok(_summary)) => std::ptr::null_mut(),
        Ok(Err(e)) => to_jstring(&mut env, &format!("{e:#}")),
        Err(_) => to_jstring(&mut env, "The dumper crashed unexpectedly."),
    }
}

/// Asks a running dump to stop at the next checkpoint.
#[no_mangle]
pub extern "system" fn Java_com_zapp_app_il2cpp_NativeTools_nativeCancel(
    _env: JNIEnv,
    _this: JObject,
) {
    CANCEL.store(true, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// r2sr (RE Studio) JNI entrypoints — compiled into the single libTools.so
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeOpen(
    env: JNIEnv,
    cls: JClass,
    path: JString,
) -> jlong {
    r2sr::jni::jni_open(env, cls, path)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeOpenFd(
    env: JNIEnv,
    cls: JClass,
    fd: jint,
) -> jlong {
    r2sr::jni::jni_open_fd(env, cls, fd)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeOpenFdRange(
    env: JNIEnv,
    cls: JClass,
    fd: jint,
    offset: jlong,
    len: jlong,
) -> jlong {
    r2sr::jni::jni_open_fd_range(env, cls, fd, offset, len)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeLastError(
    env: JNIEnv,
    cls: JClass,
) -> jstring {
    r2sr::jni::jni_last_error(env, cls)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeClose(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) {
    r2sr::jni::jni_close(env, cls, handle);
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeGetSummary(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) -> jstring {
    r2sr::jni::jni_get_summary(env, cls, handle)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeQuerySections(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) -> jstring {
    r2sr::jni::jni_query_sections(env, cls, handle)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeQueryStrings(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    query: JString,
    offset: jint,
    limit: jint,
) -> jstring {
    r2sr::jni::jni_query_strings(env, cls, handle, query, offset, limit)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeQueryFunctions(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    query: JString,
    filter: jint,
    offset: jint,
    limit: jint,
) -> jstring {
    r2sr::jni::jni_query_functions(env, cls, handle, query, filter, offset, limit)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeQuerySymbols(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    query: JString,
    filter: jint,
    offset: jint,
    limit: jint,
) -> jstring {
    r2sr::jni::jni_query_symbols(env, cls, handle, query, filter, offset, limit)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeFindXrefsTo(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    r2sr::jni::jni_find_xrefs_to(env, cls, handle, target_va)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeInspectFunction(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    r2sr::jni::jni_inspect_function(env, cls, handle, target_va)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeDisasmWindow(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    start_va: jlong,
    count: jint,
) -> jstring {
    r2sr::jni::jni_disasm_window(env, cls, handle, start_va, count)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeReadBytes(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    va: jlong,
    len: jint,
) -> jstring {
    r2sr::jni::jni_read_bytes(env, cls, handle, va, len)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeReadRelocated(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    va: jlong,
) -> jstring {
    r2sr::jni::jni_read_relocated(env, cls, handle, va)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeOffsetToVa(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    file_offset: jlong,
) -> jlong {
    r2sr::jni::jni_offset_to_va(env, cls, handle, file_offset)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeInspectCfg(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    r2sr::jni::jni_inspect_cfg(env, cls, handle, target_va)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeInspectDataflow(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    r2sr::jni::jni_inspect_dataflow(env, cls, handle, target_va)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeDecompileFunction(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
    flags: jint,
) -> jstring {
    r2sr::jni::jni_decompile_function(env, cls, handle, target_va, flags)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeExportAll(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    fd: jint,
    flags: jint,
    filter_kind: jint,
    range_start: jlong,
    range_end: jlong,
) -> jint {
    r2sr::jni::jni_export_all(
        env,
        cls,
        handle,
        fd,
        flags,
        filter_kind,
        range_start,
        range_end,
    )
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeExportProgress(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) -> jint {
    r2sr::jni::jni_export_progress(env, cls, handle)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeExportCancel(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) {
    r2sr::jni::jni_export_cancel(env, cls, handle);
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeGetDwarfSummary(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
) -> jstring {
    r2sr::jni::jni_get_dwarf_summary(env, cls, handle)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeQueryDwarfFunctions(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    query: JString,
    offset: jint,
    limit: jint,
) -> jstring {
    r2sr::jni::jni_query_dwarf_functions(env, cls, handle, query, offset, limit)
}

#[no_mangle]
pub extern "system" fn Java_com_zapp_app_re_ReEngineNative_nativeLookupDwarfLine(
    env: JNIEnv,
    cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    r2sr::jni::jni_lookup_dwarf_line(env, cls, handle, target_va)
}
