package com.zapp.app.re

import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * JNI declarations backed by the single libTools.so native library (r2sr crate).
 * Keep method names and signatures synced with il2cpp/jni/src/lib.rs.
 */
object ReEngineNative {
    init {
        System.loadLibrary("Tools")
    }

    @JvmStatic
    external fun nativeOpen(path: String): Long

    @JvmStatic
    external fun nativeOpenFd(fd: Int): Long

    @JvmStatic
    external fun nativeOpenFdRange(fd: Int, offset: Long, len: Long): Long

    @JvmStatic
    external fun nativeLastError(): String

    @JvmStatic
    external fun nativeClose(handle: Long)

    @JvmStatic
    external fun nativeGetSummary(handle: Long): String

    @JvmStatic
    external fun nativeQuerySections(handle: Long): String

    @JvmStatic
    external fun nativeQueryStrings(handle: Long, query: String, offset: Int, limit: Int): String

    @JvmStatic
    external fun nativeQueryFunctions(handle: Long, query: String, filter: Int, offset: Int, limit: Int): String

    @JvmStatic
    external fun nativeQuerySymbols(handle: Long, query: String, filter: Int, offset: Int, limit: Int): String

    @JvmStatic
    external fun nativeFindXrefsTo(handle: Long, targetVa: Long): String

    @JvmStatic
    external fun nativeInspectFunction(handle: Long, targetVa: Long): String

    @JvmStatic
    external fun nativeDisasmWindow(handle: Long, startVa: Long, count: Int): String

    @JvmStatic
    external fun nativeOffsetToVa(handle: Long, fileOffset: Long): Long

    @JvmStatic
    external fun nativeInspectCfg(handle: Long, targetVa: Long): String

    @JvmStatic
    external fun nativeInspectDataflow(handle: Long, targetVa: Long): String

    @JvmStatic
    external fun nativeGetDwarfSummary(handle: Long): String

    @JvmStatic
    external fun nativeQueryDwarfFunctions(handle: Long, query: String, offset: Int, limit: Int): String

    @JvmStatic
    external fun nativeLookupDwarfLine(handle: Long, targetVa: Long): String

    @JvmStatic
    external fun nativeReadBytes(handle: Long, va: Long, len: Int): String

    @JvmStatic
    external fun nativeReadRelocated(handle: Long, va: Long): String

    @JvmStatic
    external fun nativeDecompileFunction(handle: Long, targetVa: Long, flags: Int): String

    @JvmStatic
    external fun nativeExportAll(
        handle: Long,
        fd: Int,
        flags: Int,
        filterKind: Int,
        rangeStart: Long,
        rangeEnd: Long,
    ): Int

    @JvmStatic
    external fun nativeExportProgress(handle: Long): Int

    @JvmStatic
    external fun nativeExportCancel(handle: Long)
}

/**
 * Thread-safe RAII session wrapper preventing use-after-close across background workers.
 */
class ReSession private constructor(
    val displayName: String,
    val filePath: String,
    private var handle: Long,
) {
    private val lock = ReentrantReadWriteLock()
    @Volatile
    private var closed = false

    val isOpen: Boolean get() = !closed && handle != 0L

    fun getSummary(): LibrarySummary? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseSummary(ReEngineNative.nativeGetSummary(handle))
    }

    fun querySections(): PagedResult<SectionItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseSections(ReEngineNative.nativeQuerySections(handle))
    }

    fun queryStrings(query: String, offset: Int, limit: Int): PagedResult<StringItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseStrings(ReEngineNative.nativeQueryStrings(handle, query, offset, limit))
    }

    fun queryFunctions(query: String, filter: Int, offset: Int, limit: Int): PagedResult<FunctionItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseFunctions(ReEngineNative.nativeQueryFunctions(handle, query, filter, offset, limit))
    }

    fun querySymbols(query: String, filter: Int, offset: Int, limit: Int): PagedResult<SymbolItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseSymbols(ReEngineNative.nativeQuerySymbols(handle, query, filter, offset, limit))
    }

    fun findXrefsTo(targetVa: Long): PagedResult<XrefItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseXrefs(ReEngineNative.nativeFindXrefsTo(handle, targetVa))
    }

    fun inspectFunction(targetVa: Long): FunctionFlowInfo? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseFunctionFlow(ReEngineNative.nativeInspectFunction(handle, targetVa))
    }

    fun disasmWindow(startVa: Long, count: Int): PagedResult<DisasmRow> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseDisasmWindow(ReEngineNative.nativeDisasmWindow(handle, startVa, count))
    }

    fun offsetToVa(fileOffset: Long): Long? = lock.read {
        if (!isOpen) return null
        val va = ReEngineNative.nativeOffsetToVa(handle, fileOffset)
        if (va == -1L) null else va
    }

    fun inspectCfg(targetVa: Long): FunctionCfgInfo? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseFunctionCfg(ReEngineNative.nativeInspectCfg(handle, targetVa))
    }

    fun inspectDataflow(targetVa: Long): FunctionDataflowInfo? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseFunctionDataflow(ReEngineNative.nativeInspectDataflow(handle, targetVa))
    }

    fun getDwarfSummary(): DwarfSummary? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseDwarfSummary(ReEngineNative.nativeGetDwarfSummary(handle))
    }

    fun queryDwarfFunctions(query: String, offset: Int, limit: Int): PagedResult<DwarfFunctionItem> = lock.read {
        if (!isOpen) return PagedResult(0, emptyList())
        ReTsvParser.parseDwarfFunctions(ReEngineNative.nativeQueryDwarfFunctions(handle, query, offset, limit))
    }

    fun lookupDwarfLine(targetVa: Long): DwarfLine? = lock.read {
        if (!isOpen) return null
        ReTsvParser.parseDwarfLine(ReEngineNative.nativeLookupDwarfLine(handle, targetVa))
    }

    /** Raw hex dump text at [va] (already formatted by the native side). */
    fun readBytes(va: Long, len: Int): String = lock.read {
        if (!isOpen) return ""
        ReEngineNative.nativeReadBytes(handle, va, len)
    }

    /** One pointer word at [va] with its relocated value applied. */
    fun readRelocated(va: Long): String = lock.read {
        if (!isOpen) return ""
        ReEngineNative.nativeReadRelocated(handle, va)
    }

    fun decompileFunction(targetVa: Long, flags: Int = 0): Result<String> = lock.read {
        if (!isOpen) return Result.failure(IllegalStateException("Session closed"))
        val code = ReEngineNative.nativeDecompileFunction(handle, targetVa, flags)
        if (code.isEmpty()) {
            val err = ReEngineNative.nativeLastError().ifBlank { "Decompilation failed" }
            Result.failure(IllegalStateException(err))
        } else {
            Result.success(code)
        }
    }

    fun exportAll(
        detachedFd: Int,
        flags: Int,
        filterKind: Int,
        rangeStart: Long = 0L,
        rangeEnd: Long = 0L,
    ): Int = lock.read {
        if (!isOpen) return -1
        ReEngineNative.nativeExportAll(handle, detachedFd, flags, filterKind, rangeStart, rangeEnd)
    }

    fun exportProgress(): Int {
        val h = handle
        if (closed || h == 0L) return 0
        return ReEngineNative.nativeExportProgress(h)
    }

    fun exportCancel() {
        val h = handle
        if (!closed && h != 0L) {
            ReEngineNative.nativeExportCancel(h)
        }
    }

    fun close() {
        lock.write {
            if (!closed && handle != 0L) {
                closed = true
                val h = handle
                handle = 0L
                ReEngineNative.nativeClose(h)
            }
        }
    }

    companion object {
        fun open(displayName: String, filePath: String): Result<ReSession> {
            val h = ReEngineNative.nativeOpen(filePath)
            if (h == 0L) {
                val err = ReEngineNative.nativeLastError().ifBlank { "Unable to parse ELF binary." }
                return Result.failure(IllegalStateException(err))
            }
            return Result.success(ReSession(displayName, filePath, h))
        }

        fun openFd(displayName: String, labelPath: String, fd: Int): Result<ReSession> {
            val h = ReEngineNative.nativeOpenFd(fd)
            if (h == 0L) {
                val err = ReEngineNative.nativeLastError().ifBlank { "Unable to mmap ELF fd." }
                return Result.failure(IllegalStateException(err))
            }
            return Result.success(ReSession(displayName, labelPath, h))
        }

        fun openFdRange(
            displayName: String,
            labelPath: String,
            fd: Int,
            offset: Long,
            len: Long,
        ): Result<ReSession> {
            val h = ReEngineNative.nativeOpenFdRange(fd, offset, len)
            if (h == 0L) {
                val err = ReEngineNative.nativeLastError().ifBlank { "Unable to mmap ELF range." }
                return Result.failure(IllegalStateException(err))
            }
            return Result.success(ReSession(displayName, labelPath, h))
        }
    }
}
