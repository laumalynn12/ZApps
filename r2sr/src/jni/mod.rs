//! JNI handlers for com.zapp.app.re.ReEngineNative.

use crate::analysis::session::AnalysisSession;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

fn set_error(msg: impl Into<String>) {
    if let Ok(mut guard) = LAST_ERROR.lock() {
        *guard = msg.into();
    }
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn with_session<R>(handle: jlong, default: R, f: impl FnOnce(&AnalysisSession) -> R) -> R {
    if handle == 0 {
        return default;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let session = unsafe { &*(handle as *const AnalysisSession) };
        f(session)
    }));
    res.unwrap_or_else(|_| {
        set_error("Native panic while accessing RE session.");
        default
    })
}

pub fn jni_open(mut env: JNIEnv, _cls: JClass, path: JString) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| -> jlong {
        let path_str: String = match env.get_string(&path) {
            Ok(s) => s.into(),
            Err(e) => {
                set_error(format!("Invalid path string: {e}"));
                return 0;
            }
        };
        match AnalysisSession::open(&path_str) {
            Ok(session) => Box::into_raw(Box::new(session)) as jlong,
            Err(e) => {
                set_error(e);
                0
            }
        }
    }));
    res.unwrap_or_else(|_| {
        set_error("Native panic while opening library.");
        0
    })
}

pub fn jni_last_error(mut env: JNIEnv, _cls: JClass) -> jstring {
    let msg = LAST_ERROR.lock().map(|g| g.clone()).unwrap_or_default();
    to_jstring(&mut env, &msg)
}

pub fn jni_close(_env: JNIEnv, _cls: JClass, handle: jlong) {
    if handle != 0 {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            drop(Box::from_raw(handle as *mut AnalysisSession));
        }));
    }
}

pub fn jni_get_summary(mut env: JNIEnv, _cls: JClass, handle: jlong) -> jstring {
    let text = with_session(handle, String::new(), |s| s.summary_tsv());
    to_jstring(&mut env, &text)
}

pub fn jni_query_sections(mut env: JNIEnv, _cls: JClass, handle: jlong) -> jstring {
    let text = with_session(handle, "0\n".to_string(), |s| s.query_sections_tsv());
    to_jstring(&mut env, &text)
}

pub fn jni_query_strings(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    query: JString,
    offset: jint,
    limit: jint,
) -> jstring {
    let q: String = env.get_string(&query).map(Into::into).unwrap_or_default();
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.query_strings_tsv(&q, offset.max(0) as usize, limit.clamp(1, 200) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_query_functions(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    query: JString,
    filter: jint,
    offset: jint,
    limit: jint,
) -> jstring {
    let q: String = env.get_string(&query).map(Into::into).unwrap_or_default();
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.query_functions_tsv(&q, filter, offset.max(0) as usize, limit.clamp(1, 200) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_query_symbols(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    query: JString,
    filter: jint,
    offset: jint,
    limit: jint,
) -> jstring {
    let q: String = env.get_string(&query).map(Into::into).unwrap_or_default();
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.query_symbols_tsv(&q, filter, offset.max(0) as usize, limit.clamp(1, 200) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_find_xrefs_to(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.find_xrefs_to_tsv(target_va as u64)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_inspect_function(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    let text = with_session(handle, String::new(), |s| {
        s.inspect_function_tsv(target_va as u64)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_disasm_window(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    start_va: jlong,
    count: jint,
) -> jstring {
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.disasm_window_tsv(start_va as u64, count.clamp(1, 250) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_offset_to_va(_env: JNIEnv, _cls: JClass, handle: jlong, file_offset: jlong) -> jlong {
    if file_offset < 0 {
        return -1;
    }
    with_session(handle, -1, |s| {
        s.elf
            .offset_to_va(file_offset as u64)
            .map(|v| v as jlong)
            .unwrap_or(-1)
    })
}
