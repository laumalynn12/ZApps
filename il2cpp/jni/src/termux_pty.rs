//! PTY subprocess JNI, compiled into libTools.so.
//! Fork safety: build all strings and tables before fork().
//! After fork(), the child uses raw libc calls only.
use jni::objects::{JClass, JIntArray, JObjectArray, JString, ReleaseMode};
use jni::sys::jint;
use jni::JNIEnv;
use std::ffi::{c_char, c_int, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

fn throw_runtime_exception(env: &mut JNIEnv, message: &str) -> jint {
    let _ = env.throw_new("java/lang/RuntimeException", message);
    -1
}

fn read_java_cstring(env: &mut JNIEnv, value: &JString, what: &str) -> Result<CString, String> {
    let text: String = env
        .get_string(value)
        .map_err(|_| format!("GetStringUTFChars() failed for {what}"))?
        .into();
    CString::new(text).map_err(|_| format!("{what} contains an interior NUL byte"))
}

fn read_string_array(
    env: &mut JNIEnv,
    array: &JObjectArray,
    what: &str,
) -> Result<Vec<CString>, String> {
    let mut out = Vec::new();
    if array.as_raw().is_null() {
        return Ok(out);
    }
    let len = env
        .get_array_length(array)
        .map_err(|_| format!("GetArrayLength() failed for {what}"))?;
    for i in 0..len {
        let element = env
            .get_object_array_element(array, i)
            .map_err(|_| format!("GetStringUTFChars() failed for {what}"))?;
        let jstring = JString::from(element);
        out.push(read_java_cstring(env, &jstring, what)?);
    }
    Ok(out)
}

fn ptr_table(strings: &[CString]) -> Vec<*const c_char> {
    let mut table: Vec<*const c_char> = strings.iter().map(|s| s.as_ptr()).collect();
    table.push(ptr::null());
    table
}

fn table_or_null(table: &[*const c_char], strings: &[CString]) -> *const *const c_char {
    if strings.is_empty() {
        ptr::null()
    } else {
        table.as_ptr()
    }
}

fn make_winsize(rows: jint, cols: jint, cell_width: jint, cell_height: jint) -> libc::winsize {
    libc::winsize {
        ws_row: rows as libc::c_ushort,
        ws_col: cols as libc::c_ushort,
        ws_xpixel: cols.wrapping_mul(cell_width) as libc::c_ushort,
        ws_ypixel: rows.wrapping_mul(cell_height) as libc::c_ushort,
    }
}

fn apply_pty_termios(fd: c_int) {
    let mut tios: libc::termios = unsafe { std::mem::zeroed() };
    unsafe {
        libc::tcgetattr(fd, &mut tios);
        tios.c_iflag |= libc::IUTF8;
        tios.c_iflag &= !(libc::IXON | libc::IXOFF);
        libc::tcsetattr(fd, libc::TCSANOW, &tios);
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_subprocess(
    cmd: *const c_char,
    cwd: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    chdir_msg: *const c_char,
    exec_msg: *const c_char,
    rows: jint,
    columns: jint,
    cell_width: jint,
    cell_height: jint,
) -> Result<(c_int, c_int), &'static str> {
    // open("/dev/ptmx", O_RDWR | O_CLOEXEC)
    let ptm = libc::open(c"/dev/ptmx".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
    if ptm < 0 {
        return Err("Cannot open /dev/ptmx");
    }

    let mut devname = [0 as c_char; 64];
    if libc::grantpt(ptm) != 0
        || libc::unlockpt(ptm) != 0
        || libc::ptsname_r(ptm, devname.as_mut_ptr(), devname.len()) != 0
    {
        libc::close(ptm);
        return Err("Cannot grantpt()/unlockpt()/ptsname_r() on /dev/ptmx");
    }

    // Enable UTF-8 mode and disable flow control to prevent Ctrl+S from locking up the display.
    apply_pty_termios(ptm);

    // Set initial winsize.
    let sz = make_winsize(rows, columns, cell_width, cell_height);
    libc::ioctl(ptm, libc::TIOCSWINSZ, &sz);

    let pid = libc::fork();
    if pid < 0 {
        libc::close(ptm);
        Err("Fork failed")
    } else if pid > 0 {
        Ok((ptm, pid))
    } else {
        child_after_fork(
            ptm,
            devname.as_ptr(),
            cmd,
            cwd,
            argv,
            envp,
            chdir_msg,
            exec_msg,
        );
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn child_after_fork(
    ptm: c_int,
    devname: *const c_char,
    cmd: *const c_char,
    cwd: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    chdir_msg: *const c_char,
    exec_msg: *const c_char,
) -> ! {
    // Clear signals which the Android java process may have blocked:
    let mut signals_to_unblock = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    libc::sigfillset(signals_to_unblock.as_mut_ptr());
    libc::sigprocmask(
        libc::SIG_UNBLOCK,
        signals_to_unblock.as_ptr(),
        ptr::null_mut(),
    );

    libc::close(ptm);
    libc::setsid();

    let pts = libc::open(devname, libc::O_RDWR);
    if pts < 0 {
        libc::exit(-1);
    }

    libc::dup2(pts, 0);
    libc::dup2(pts, 1);
    libc::dup2(pts, 2);

    // Close every fd > 2 except the directory stream itself.
    let self_dir = libc::opendir(c"/proc/self/fd".as_ptr());
    if !self_dir.is_null() {
        let self_dir_fd = libc::dirfd(self_dir);
        loop {
            let entry = libc::readdir(self_dir);
            if entry.is_null() {
                break;
            }
            let fd = libc::atoi((*entry).d_name.as_ptr());
            if fd > 2 && fd != self_dir_fd {
                libc::close(fd);
            }
        }
        libc::closedir(self_dir);
    }

    libc::clearenv();
    if !envp.is_null() {
        let mut e = envp;
        while !(*e).is_null() {
            libc::putenv(*e as *mut c_char);
            e = e.add(1);
        }
    }

    if libc::chdir(cwd) != 0 {
        libc::perror(chdir_msg);
    }
    libc::execvp(cmd, argv);
    // Show terminal output about failing exec() call:
    libc::perror(exec_msg);
    libc::_exit(1);
}

// Split out so the export can wrap it in catch_unwind.
#[allow(clippy::too_many_arguments)]
fn create_subprocess_inner(
    env: &mut JNIEnv,
    cmd: JString,
    cwd: JString,
    args: JObjectArray,
    env_vars: JObjectArray,
    process_id: JIntArray,
    rows: jint,
    columns: jint,
    cell_width: jint,
    cell_height: jint,
) -> jint {
    if cmd.as_raw().is_null() || cwd.as_raw().is_null() {
        return throw_runtime_exception(env, "cmd and cwd must not be null");
    }

    let argv_strings = match read_string_array(env, &args, "argv") {
        Ok(v) => v,
        Err(msg) => return throw_runtime_exception(env, &msg),
    };
    let envp_strings = match read_string_array(env, &env_vars, "env") {
        Ok(v) => v,
        Err(msg) => return throw_runtime_exception(env, &msg),
    };
    let cmd_cstring = match read_java_cstring(env, &cmd, "cmd") {
        Ok(v) => v,
        Err(msg) => return throw_runtime_exception(env, &msg),
    };
    let cwd_cstring = match read_java_cstring(env, &cwd, "cwd") {
        Ok(v) => v,
        Err(msg) => return throw_runtime_exception(env, &msg),
    };

    let argv_table = ptr_table(&argv_strings);
    let envp_table = ptr_table(&envp_strings);
    let argv = table_or_null(&argv_table, &argv_strings);
    let envp = table_or_null(&envp_table, &envp_strings);

    let chdir_msg = CString::new(format!("chdir(\"{}\")", cwd_cstring.to_string_lossy()))
        .unwrap_or_else(|_| c"chdir()".to_owned());
    let exec_msg = CString::new(format!("exec(\"{}\")", cmd_cstring.to_string_lossy()))
        .unwrap_or_else(|_| c"exec()".to_owned());

    let (ptm, proc_id) = match unsafe {
        create_subprocess(
            cmd_cstring.as_ptr(),
            cwd_cstring.as_ptr(),
            argv,
            envp,
            chdir_msg.as_ptr(),
            exec_msg.as_ptr(),
            rows,
            columns,
            cell_width,
            cell_height,
        )
    } {
        Ok(v) => v,
        Err(msg) => return throw_runtime_exception(env, msg),
    };

    // GetPrimitiveArrayCritical() block (mode 0 = copy back).
    if process_id.as_raw().is_null() {
        return throw_runtime_exception(
            env,
            "JNI call GetPrimitiveArrayCritical(processIdArray, &isCopy) failed",
        );
    }
    match env.get_array_length(&process_id) {
        Ok(len) if len >= 1 => {}
        _ => {
            return throw_runtime_exception(
                env,
                "JNI call GetPrimitiveArrayCritical(processIdArray, &isCopy) failed",
            );
        }
    }
    let elements_result =
        unsafe { env.get_array_elements_critical(&process_id, ReleaseMode::CopyBack) };
    let wrote_pid = elements_result
        .map(|mut elements| {
            // No JNI calls while the critical guard is held.
            elements[0] = proc_id;
        })
        .is_ok();
    if !wrote_pid {
        return throw_runtime_exception(
            env,
            "JNI call GetPrimitiveArrayCritical(processIdArray, &isCopy) failed",
        );
    }

    ptm
}

#[no_mangle]
pub extern "system" fn Java_com_termux_terminal_JNI_createSubprocess(
    mut env: JNIEnv,
    _clazz: JClass,
    cmd: JString,
    cwd: JString,
    args: JObjectArray,
    env_vars: JObjectArray,
    process_id: JIntArray,
    rows: jint,
    columns: jint,
    cell_width: jint,
    cell_height: jint,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| {
        create_subprocess_inner(
            &mut env,
            cmd,
            cwd,
            args,
            env_vars,
            process_id,
            rows,
            columns,
            cell_width,
            cell_height,
        )
    }));
    match result {
        Ok(ptm) => ptm,
        Err(_) => {
            if !env.exception_check().unwrap_or(true) {
                let _ = env.throw_new("java/lang/RuntimeException", "panic in createSubprocess");
            }
            -1
        }
    }
}

// Set the PTY window size.
#[no_mangle]
pub extern "system" fn Java_com_termux_terminal_JNI_setPtyWindowSize(
    mut env: JNIEnv,
    _clazz: JClass,
    fd: jint,
    rows: jint,
    cols: jint,
    cell_width: jint,
    cell_height: jint,
) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let sz = make_winsize(rows, cols, cell_width, cell_height);
        unsafe {
            libc::ioctl(fd, libc::TIOCSWINSZ, &sz);
        }
    }));
    if result.is_err() && !env.exception_check().unwrap_or(true) {
        let _ = env.throw_new("java/lang/RuntimeException", "panic in setPtyWindowSize");
    }
}

// Enable UTF-8 mode on the PTY if not already set.
#[no_mangle]
pub extern "system" fn Java_com_termux_terminal_JNI_setPtyUTF8Mode(
    mut env: JNIEnv,
    _clazz: JClass,
    fd: jint,
) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut tios: libc::termios = unsafe { std::mem::zeroed() };
        unsafe {
            libc::tcgetattr(fd, &mut tios);
            if (tios.c_iflag & libc::IUTF8) == 0 {
                tios.c_iflag |= libc::IUTF8;
                libc::tcsetattr(fd, libc::TCSANOW, &tios);
            }
        }
    }));
    if result.is_err() && !env.exception_check().unwrap_or(true) {
        let _ = env.throw_new("java/lang/RuntimeException", "panic in setPtyUTF8Mode");
    }
}

#[no_mangle]
pub extern "system" fn Java_com_termux_terminal_JNI_waitFor(
    mut env: JNIEnv,
    _clazz: JClass,
    pid: jint,
) -> jint {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut status: c_int = 0;
        unsafe {
            libc::waitpid(pid as libc::pid_t, &mut status, 0);
        }
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            -libc::WTERMSIG(status)
        } else {
            // Unreachable in practice.
            0
        }
    }));
    match result {
        Ok(code) => code,
        Err(_) => {
            if !env.exception_check().unwrap_or(true) {
                let _ = env.throw_new("java/lang/RuntimeException", "panic in waitFor");
            }
            0
        }
    }
}

// Close a file descriptor.
#[no_mangle]
pub extern "system" fn Java_com_termux_terminal_JNI_close(
    mut env: JNIEnv,
    _clazz: JClass,
    file_descriptor: jint,
) {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        libc::close(file_descriptor);
    }));
    if result.is_err() && !env.exception_check().unwrap_or(true) {
        let _ = env.throw_new("java/lang/RuntimeException", "panic in close");
    }
}
