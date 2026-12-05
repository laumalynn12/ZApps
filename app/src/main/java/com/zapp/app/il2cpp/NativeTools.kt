package com.zapp.app.il2cpp

// Callbacks the native dumper uses for log lines and interactive prompts.
// Prompts run on the calling (background) thread and may block until the
// user answers the dialog.
interface DumpCallback {
    fun onLog(level: Int, message: String)
    fun onPromptHex(title: String, message: String): String?
    fun onPromptChoice(title: String, message: String, options: Array<String>): Int
}

// JNI facade for libTools.so, the Rust il2cpp dumper core.
object NativeTools {

    init {
        System.loadLibrary("Tools")
    }

    // Returns null on success, or an error message.
    external fun nativeRun(
        metadata: String,
        lib: String,
        outDir: String,
        configJson: String,
        callback: DumpCallback
    ): String?

    external fun nativeCancel()
}
