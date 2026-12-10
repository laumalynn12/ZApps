//! JNI handlers for com.zapp.app.re.ReEngineNative with generational handle table and thread-local errors.

use crate::analysis::session::AnalysisSession;
use jni::objects::{JClass, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, RwLock};

struct SessionSlot {
    generation: u32,
    session: Option<Arc<AnalysisSession>>,
}

static SESSION_TABLE: RwLock<Vec<SessionSlot>> = RwLock::new(Vec::new());

/// Process-wide last-error string.
///
/// Deliberately NOT thread-local: Kotlin reads the error from the thread
/// that made the failing call, which may differ from the worker thread
/// that set it (e.g. a background dump thread fails, the UI thread reads
/// the message) — with a thread-local cell that reader got an empty
/// string. Tradeoff: a concurrent caller's error can overwrite this
/// value, so callers must read it immediately after the failing call.
/// The lock is never held across a call into session code, so it cannot
/// deadlock with `SESSION_TABLE`.
static LAST_ERROR: RwLock<String> = RwLock::new(String::new());

fn set_error(msg: impl Into<String>) {
    if let Ok(mut cell) = LAST_ERROR.write() {
        *cell = msg.into();
    }
}

fn encode_handle(idx: usize, generation: u32) -> jlong {
    (((generation as u64) << 32) | ((idx as u64) & 0xFFFF_FFFF)) as jlong
}

fn decode_handle(handle: jlong) -> Option<(usize, u32)> {
    if handle == 0 {
        return None;
    }
    let raw = handle as u64;
    let generation = (raw >> 32) as u32;
    let idx = (raw & 0xFFFF_FFFF) as usize;
    if generation == 0 {
        return None;
    }
    Some((idx, generation))
}

fn insert_session(session: AnalysisSession) -> jlong {
    let arc = Arc::new(session);
    if !arc.is_enriched() {
        let weak = Arc::downgrade(&arc);
        std::thread::spawn(move || {
            if let Some(s) = weak.upgrade() {
                s.run_enrichment();
            }
        });
    }
    let Ok(mut table) = SESSION_TABLE.write() else {
        set_error("Session table lock poisoned.");
        return 0;
    };
    for (idx, slot) in table.iter_mut().enumerate() {
        if slot.session.is_none() {
            slot.generation = slot.generation.wrapping_add(1).max(1);
            slot.session = Some(arc);
            return encode_handle(idx, slot.generation);
        }
    }
    let idx = table.len();
    let generation = 1u32;
    table.push(SessionSlot {
        generation,
        session: Some(arc),
    });
    encode_handle(idx, generation)
}

fn remove_session(handle: jlong) {
    let Some((idx, generation)) = decode_handle(handle) else {
        return;
    };
    if let Ok(mut table) = SESSION_TABLE.write() {
        if let Some(slot) = table.get_mut(idx) {
            if slot.generation == generation {
                slot.session = None;
                slot.generation = slot.generation.wrapping_add(1).max(1);
            }
        }
    }
}

fn get_session(handle: jlong) -> Option<Arc<AnalysisSession>> {
    let (idx, generation) = decode_handle(handle)?;
    let table = SESSION_TABLE.read().ok()?;
    let slot = table.get(idx)?;
    if slot.generation != generation {
        return None;
    }
    slot.session.clone()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => {
            // Kotlin declares every one of these returns as
            // a non-null `String`, so a null on OOM would surface in the
            // caller as an NPE instead of the real failure. Fall back to
            // an empty (still non-null) string; if even that allocation
            // fails, throw OutOfMemoryError so the JVM reports the failure
            // when the native method returns.
            match env.new_string("") {
                Ok(js) => js.into_raw(),
                Err(_) => {
                    let _ =
                        env.throw_new("java/lang/OutOfMemoryError", "failed to allocate jstring");
                    std::ptr::null_mut()
                }
            }
        }
    }
}

fn with_session<R>(handle: jlong, default: R, f: impl FnOnce(&AnalysisSession) -> R) -> R {
    let Some(session) = get_session(handle) else {
        return default;
    };
    let res = catch_unwind(AssertUnwindSafe(|| f(&session)));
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
            Ok(session) => insert_session(session),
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

pub fn jni_open_fd(_env: JNIEnv, _cls: JClass, fd: jint) -> jlong {
    jni_open_fd_range(_env, _cls, fd, 0, -1)
}

pub fn jni_open_fd_range(_env: JNIEnv, _cls: JClass, fd: jint, offset: jlong, len: jlong) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| -> jlong {
        #[cfg(unix)]
        {
            if offset < 0 {
                set_error("Invalid fd mapping offset.");
                return 0;
            }
            let opt_len = if len > 0 { Some(len as u64) } else { None };
            match AnalysisSession::open_fd_range(fd, offset as u64, opt_len) {
                Ok(session) => insert_session(session),
                Err(e) => {
                    set_error(e);
                    0
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (fd, offset, len);
            set_error("open_fd is only supported on Unix/Android.");
            0
        }
    }));
    res.unwrap_or_else(|_| {
        set_error("Native panic while opening library fd.");
        0
    })
}

pub fn jni_last_error(mut env: JNIEnv, _cls: JClass) -> jstring {
    let msg = LAST_ERROR.read().map(|g| g.clone()).unwrap_or_default();
    to_jstring(&mut env, &msg)
}

pub fn jni_close(_env: JNIEnv, _cls: JClass, handle: jlong) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        remove_session(handle);
    }));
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
        s.query_functions_tsv(
            &q,
            filter,
            offset.max(0) as usize,
            limit.clamp(1, 200) as usize,
        )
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
        s.query_symbols_tsv(
            &q,
            filter,
            offset.max(0) as usize,
            limit.clamp(1, 200) as usize,
        )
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

pub fn jni_read_bytes(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    va: jlong,
    len: jint,
) -> jstring {
    let text = with_session(handle, String::new(), |s| {
        s.read_bytes_text(va as u64, len.clamp(1, 4096) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_read_relocated(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    va: jlong,
) -> jstring {
    let text = with_session(handle, String::new(), |s| {
        s.read_relocated_text(va as u64)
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

pub fn jni_inspect_cfg(mut env: JNIEnv, _cls: JClass, handle: jlong, target_va: jlong) -> jstring {
    let out = with_session(handle, String::new(), |s| {
        s.inspect_cfg_tsv(target_va as u64)
    });
    to_jstring(&mut env, &out)
}

pub fn jni_inspect_dataflow(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    let out = with_session(handle, String::new(), |s| {
        s.inspect_dataflow_tsv(target_va as u64)
    });
    to_jstring(&mut env, &out)
}

pub fn jni_decompile_function(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    target_va: jlong,
    flags: jint,
) -> jstring {
    let out = with_session(handle, String::new(), |s| {
        match s.decompile_function(target_va as u64, flags) {
            Ok(code) => code,
            Err(err) => {
                set_error(err);
                String::new()
            }
        }
    });
    to_jstring(&mut env, &out)
}

// The 8-argument signature is fixed by the JNI/Kotlin native declaration.
#[allow(clippy::too_many_arguments)]
pub fn jni_export_all(
    _env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    fd: jint,
    flags: jint,
    filter_kind: jint,
    range_start: jlong,
    range_end: jlong,
) -> jint {
    let Some(session) = get_session(handle) else {
        #[cfg(unix)]
        if fd >= 0 {
            use std::os::fd::FromRawFd;
            unsafe {
                drop(std::fs::File::from_raw_fd(fd));
            }
        }
        set_error("Invalid RE session handle.");
        return -1;
    };
    let res = catch_unwind(AssertUnwindSafe(|| {
        session.export_all_fd(fd, flags, filter_kind, range_start as u64, range_end as u64)
    }));
    res.unwrap_or_else(|_| {
        set_error("Native panic during pseudo-code export.");
        -2
    })
}

pub fn jni_export_progress(_env: JNIEnv, _cls: JClass, handle: jlong) -> jint {
    with_session(handle, 0, |s| {
        s.export_progress().min(i32::MAX as usize) as jint
    })
}

pub fn jni_export_cancel(_env: JNIEnv, _cls: JClass, handle: jlong) {
    with_session(handle, (), |s| s.export_cancel());
}

pub fn jni_get_dwarf_summary(mut env: JNIEnv, _cls: JClass, handle: jlong) -> jstring {
    let text = with_session(handle, String::new(), |s| s.dwarf_summary_tsv());
    to_jstring(&mut env, &text)
}

pub fn jni_query_dwarf_functions(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    query: JString,
    offset: jint,
    limit: jint,
) -> jstring {
    let q: String = env.get_string(&query).map(Into::into).unwrap_or_default();
    let text = with_session(handle, "0\n".to_string(), |s| {
        s.query_dwarf_functions_tsv(&q, offset.max(0) as usize, limit.clamp(1, 200) as usize)
    });
    to_jstring(&mut env, &text)
}

pub fn jni_lookup_dwarf_line(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    target_va: jlong,
) -> jstring {
    let text = with_session(handle, String::new(), |s| {
        s.lookup_dwarf_line_tsv(target_va as u64)
    });
    to_jstring(&mut env, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generational_handle_rejects_invalid_and_stale_handles() {
        assert!(decode_handle(0).is_none());
        assert!(decode_handle(42).is_none()); // generation == 0
        assert!(get_session(0x0001_0000_0000_9999u64 as jlong).is_none());
    }
}
