package com.zapp.app.re

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * Streams `.so`/`.elf` files or extracts a single `.so` inside an `.apk` into cache
 * using fixed-size buffers so huge binaries never exhaust app heap before Rust `mmap`.
 */
object ReLibraryLoader {

    private const val BUFFER_BYTES = 64 * 1024

    sealed interface PickInspection {
        data class ReadyElf(val displayName: String, val cachedPath: String) : PickInspection
        data class ApkWithLibs(val apkName: String, val entries: List<ApkSoEntry>) : PickInspection
    }

    data class ApkSoEntry(
        val zipEntryPath: String,
        val displayLabel: String,
        val sizeBytes: Long,
    )

    fun resolveFileName(context: Context, uri: Uri): String {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = cursor.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        return uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "binary.so"
    }

    fun inspectPickedUri(context: Context, uri: Uri): Result<PickInspection> = runCatching {
        val name = resolveFileName(context, uri)
        val header = ByteArray(4)
        val readCount = context.contentResolver.openInputStream(uri)?.use { it.read(header) } ?: 0
        require(readCount == 4) { "File is empty or unreadable." }

        val isElf = header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()

        val isZip = header[0] == 'P'.code.toByte() &&
            header[1] == 'K'.code.toByte()

        if (isElf) {
            val outFile = prepareCacheFile(context, "elf_${System.currentTimeMillis()}.so")
            context.contentResolver.openInputStream(uri)?.use { input ->
                copyStream(input, outFile)
            } ?: error("Cannot open input stream.")
            return@runCatching PickInspection.ReadyElf(name, outFile.absolutePath)
        }

        if (isZip || name.endsWith(".apk", ignoreCase = true) || name.endsWith(".zip", ignoreCase = true)) {
            val entries = ArrayList<ApkSoEntry>()
            context.contentResolver.openInputStream(uri)?.use { raw ->
                ZipInputStream(raw.buffered(BUFFER_BYTES)).use { zis ->
                    var entry = zis.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory && entry.name.endsWith(".so", ignoreCase = true)) {
                            val label = entry.name.removePrefix("lib/")
                            entries.add(ApkSoEntry(entry.name, label, entry.size.coerceAtLeast(0L)))
                        }
                        entry = zis.nextEntry
                    }
                }
            } ?: error("Cannot scan archive.")
            entries.sortWith(compareBy<ApkSoEntry> { !it.zipEntryPath.contains("arm64-v8a") }.thenBy { it.displayLabel })
            require(entries.isNotEmpty()) { "No native .so libraries found inside $name." }
            return@runCatching PickInspection.ApkWithLibs(name, entries)
        }

        error("Unsupported binary format (expected ELF .so or APK archive).")
    }

    fun extractApkEntry(context: Context, uri: Uri, entry: ApkSoEntry): Result<PickInspection.ReadyElf> =
        runCatching {
            val outFile = prepareCacheFile(context, "apk_${System.currentTimeMillis()}.so")
            var found = false
            context.contentResolver.openInputStream(uri)?.use { raw ->
                ZipInputStream(raw.buffered(BUFFER_BYTES)).use { zis ->
                    var ze = zis.nextEntry
                    while (ze != null) {
                        if (ze.name == entry.zipEntryPath) {
                            copyStream(zis, outFile)
                            found = true
                            break
                        }
                        ze = zis.nextEntry
                    }
                }
            } ?: error("Cannot read APK stream.")
            require(found) { "Library ${entry.zipEntryPath} disappeared from archive." }
            PickInspection.ReadyElf(entry.displayLabel, outFile.absolutePath)
        }

    private fun prepareCacheFile(context: Context, fileName: String): File {
        val dir = File(context.cacheDir, "re_studio").apply { mkdirs() }
        // Clean prior extracted binaries so user storage stays clean.
        dir.listFiles()?.forEach { old -> old.delete() }
        return File(dir, fileName)
    }

    private fun copyStream(input: InputStream, dest: File) {
        val buf = ByteArray(BUFFER_BYTES)
        FileOutputStream(dest).use { out ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
            }
        }
    }
}
