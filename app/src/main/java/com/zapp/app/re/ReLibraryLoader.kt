package com.zapp.app.re

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Streams `.so`/`.elf` files or extracts a single `.so` inside an `.apk` into cache.
 * Uses direct `/proc/self/fd` zero-copy mmap for regular `.so` files and random-access `ZipFile`
 * for APKs whenever backed by a seekable file descriptor, with 1 MiB buffered stream fallbacks.
 */
object ReLibraryLoader {

    private const val BUFFER_BYTES = 1024 * 1024

    sealed interface PickInspection {
        data class ReadyElf(
            val displayName: String,
            val cachedPath: String,
            val pfd: ParcelFileDescriptor? = null,
            val mmapOffset: Long = 0L,
            val mmapLen: Long = -1L,
        ) : PickInspection

        data class ApkWithLibs(val apkName: String, val entries: List<ApkSoEntry>) : PickInspection
    }

    data class ApkSoEntry(
        val zipEntryPath: String,
        val displayLabel: String,
        val sizeBytes: Long,
        val zipMethod: Int = -1,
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
        val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "r") }.getOrNull()
        if (pfd != null) {
            val stMode = runCatching { Os.fstat(pfd.fileDescriptor).st_mode }.getOrDefault(0)
            val isReg = OsConstants.S_ISREG(stMode)
            val header = ByteArray(4)
            val readCount = runCatching {
                Os.pread(pfd.fileDescriptor, header, 0, 4, 0L)
            }.getOrElse {
                runCatching { FileInputStream(pfd.fileDescriptor).read(header) }.getOrDefault(0)
            }

            if (readCount == 4) {
                val isElf = isElfMagic(header)
                val isZip = isZipMagic(header)

                if (isElf) {
                    if (isReg) {
                        cleanCacheDir(context)
                        return@runCatching PickInspection.ReadyElf(
                            name,
                            "/proc/self/fd/${pfd.fd}",
                            pfd,
                        )
                    }
                    pfd.use {
                        val outFile = prepareCacheFile(context, "elf_${System.currentTimeMillis()}.so")
                        FileInputStream(it.fileDescriptor).use { input -> copyStream(input, outFile) }
                        return@runCatching PickInspection.ReadyElf(name, outFile.absolutePath, null)
                    }
                }

                if (isZip || name.endsWith(".apk", ignoreCase = true) || name.endsWith(".zip", ignoreCase = true)) {
                    if (isReg) {
                        val fastEntries = runCatching {
                            pfd.use {
                                ZipFile(File("/proc/self/fd/${it.fd}")).use { zf ->
                                    listZipEntries(zf)
                                }
                            }
                        }.getOrNull()
                        if (fastEntries != null) {
                            require(fastEntries.isNotEmpty()) { "No native .so libraries found inside $name." }
                            return@runCatching PickInspection.ApkWithLibs(name, fastEntries)
                        }
                    }
                } else {
                    pfd.close()
                    error("Unsupported binary format (expected ELF .so or APK archive).")
                }
            }
            pfd.close()
        }

        // Stream fallback for non-seekable / cloud DocumentProvider URIs.
        val header = ByteArray(4)
        val readCount = context.contentResolver.openInputStream(uri)?.use { it.read(header) } ?: 0
        require(readCount == 4) { "File is empty or unreadable." }

        if (isElfMagic(header)) {
            val outFile = copyUriToCache(context, uri)
            return@runCatching PickInspection.ReadyElf(name, outFile.absolutePath, null)
        }

        if (isZipMagic(header) || name.endsWith(".apk", ignoreCase = true) || name.endsWith(".zip", ignoreCase = true)) {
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

    fun copyUriToCache(context: Context, uri: Uri): File {
        val outFile = prepareCacheFile(context, "elf_${System.currentTimeMillis()}.so")
        context.contentResolver.openInputStream(uri)?.use { input ->
            copyStream(input, outFile)
        } ?: error("Cannot open input stream.")
        return outFile
    }

    fun extractApkEntry(
        context: Context,
        uri: Uri,
        entry: ApkSoEntry,
        allowZeroCopy: Boolean = true,
    ): Result<PickInspection.ReadyElf> =
        runCatching {
            val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "r") }.getOrNull()
            if (pfd != null) {
                val stMode = runCatching { Os.fstat(pfd.fileDescriptor).st_mode }.getOrDefault(0)
                val isReg = OsConstants.S_ISREG(stMode)
                if (allowZeroCopy && isReg && (entry.zipMethod == ZipEntry.STORED || entry.zipMethod < 0)) {
                    val range = runCatching {
                        findStoredEntryRange(pfd.fileDescriptor, entry.zipEntryPath)
                    }.getOrNull()
                    if (range != null) {
                        cleanCacheDir(context)
                        return@runCatching PickInspection.ReadyElf(
                            displayName = entry.displayLabel,
                            cachedPath = "/proc/self/fd/${pfd.fd}",
                            pfd = pfd,
                            mmapOffset = range.first,
                            mmapLen = range.second,
                        )
                    }
                }
                val outFile = prepareCacheFile(context, "apk_${System.currentTimeMillis()}.so")
                val extractedFast = runCatching {
                    pfd.use {
                        ZipFile(File("/proc/self/fd/${it.fd}")).use { zf ->
                            val ze = zf.getEntry(entry.zipEntryPath)
                                ?: error("Library ${entry.zipEntryPath} disappeared from archive.")
                            zf.getInputStream(ze).use { input -> copyStream(input, outFile) }
                        }
                    }
                    true
                }.getOrDefault(false)
                if (extractedFast) {
                    return@runCatching PickInspection.ReadyElf(entry.displayLabel, outFile.absolutePath, null)
                }
            }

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
            PickInspection.ReadyElf(entry.displayLabel, outFile.absolutePath, null)
        }

    private fun findStoredEntryRange(fd: FileDescriptor, targetPath: String): Pair<Long, Long>? {
        val fileSize = Os.fstat(fd).st_size
        if (fileSize < 22L) return null
        val tailLen = minOf(fileSize, 65_557L).toInt()
        val tail = ByteArray(tailLen)
        if (!preadExact(fd, tail, fileSize - tailLen)) return null

        var eocdPos = -1
        for (i in (tailLen - 22) downTo 0) {
            if (tail[i] == 0x50.toByte() &&
                tail[i + 1] == 0x4B.toByte() &&
                tail[i + 2] == 0x05.toByte() &&
                tail[i + 3] == 0x06.toByte()
            ) {
                val commentLen = leU16(tail, i + 20)
                if (i + 22 + commentLen == tailLen) {
                    eocdPos = i
                    break
                }
            }
        }
        if (eocdPos < 0) return null

        val cdSizeLong = leU32(tail, eocdPos + 12)
        val cdOffset = leU32(tail, eocdPos + 16)
        if (cdSizeLong == 0xFFFF_FFFFL || cdOffset == 0xFFFF_FFFFL) return null
        if (cdSizeLong <= 0L || cdSizeLong > 16L * 1024L * 1024L || cdOffset + cdSizeLong > fileSize) {
            return null
        }

        val cd = ByteArray(cdSizeLong.toInt())
        if (!preadExact(fd, cd, cdOffset)) return null

        var pos = 0
        while (pos + 46 <= cd.size) {
            if (cd[pos] != 0x50.toByte() ||
                cd[pos + 1] != 0x4B.toByte() ||
                cd[pos + 2] != 0x01.toByte() ||
                cd[pos + 3] != 0x02.toByte()
            ) {
                break
            }
            val method = leU16(cd, pos + 10)
            val compSize = leU32(cd, pos + 20)
            val uncompSize = leU32(cd, pos + 24)
            val nameLen = leU16(cd, pos + 28)
            val extraLen = leU16(cd, pos + 30)
            val commentLen = leU16(cd, pos + 32)
            val localHdrOff = leU32(cd, pos + 42)
            val next = pos + 46 + nameLen + extraLen + commentLen
            if (next > cd.size) break

            val entryName = String(cd, pos + 46, nameLen, Charsets.UTF_8)
            if (entryName == targetPath) {
                if (method != ZipEntry.STORED || uncompSize <= 0L || compSize != uncompSize) {
                    return null
                }
                if (localHdrOff + 30L > fileSize) return null
                val lfh = ByteArray(30)
                if (!preadExact(fd, lfh, localHdrOff)) return null
                if (lfh[0] != 0x50.toByte() ||
                    lfh[1] != 0x4B.toByte() ||
                    lfh[2] != 0x03.toByte() ||
                    lfh[3] != 0x04.toByte()
                ) {
                    return null
                }
                val lfhNameLen = leU16(lfh, 26)
                val lfhExtraLen = leU16(lfh, 28)
                val dataOff = localHdrOff + 30L + lfhNameLen + lfhExtraLen
                if (dataOff + uncompSize > fileSize) return null

                val pageSize = runCatching { Os.sysconf(OsConstants._SC_PAGESIZE) }.getOrDefault(4096L)
                if (pageSize <= 0L || (dataOff % pageSize) != 0L) return null

                val magic = ByteArray(4)
                if (!preadExact(fd, magic, dataOff) || !isElfMagic(magic)) return null
                return dataOff to uncompSize
            }
            pos = next
        }
        return null
    }

    private fun preadExact(fd: FileDescriptor, dst: ByteArray, fileOffset: Long): Boolean {
        var total = 0
        while (total < dst.size) {
            val n = Os.pread(fd, dst, total, dst.size - total, fileOffset + total)
            if (n <= 0) return false
            total += n
        }
        return true
    }

    private fun leU16(buf: ByteArray, off: Int): Int =
        (buf[off].toInt() and 0xFF) or ((buf[off + 1].toInt() and 0xFF) shl 8)

    private fun leU32(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xFF)) or
            ((buf[off + 1].toLong() and 0xFF) shl 8) or
            ((buf[off + 2].toLong() and 0xFF) shl 16) or
            ((buf[off + 3].toLong() and 0xFF) shl 24)

    private fun listZipEntries(zf: ZipFile): List<ApkSoEntry> {
        val entries = ArrayList<ApkSoEntry>()
        val e = zf.entries()
        while (e.hasMoreElements()) {
            val ze = e.nextElement()
            if (!ze.isDirectory && ze.name.endsWith(".so", ignoreCase = true)) {
                val label = ze.name.removePrefix("lib/")
                entries.add(ApkSoEntry(ze.name, label, ze.size.coerceAtLeast(0L), ze.method))
            }
        }
        entries.sortWith(compareBy<ApkSoEntry> { !it.zipEntryPath.contains("arm64-v8a") }.thenBy { it.displayLabel })
        return entries
    }

    private fun isElfMagic(header: ByteArray): Boolean =
        header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()

    private fun isZipMagic(header: ByteArray): Boolean =
        header[0] == 'P'.code.toByte() &&
            header[1] == 'K'.code.toByte()

    private fun cleanCacheDir(context: Context) {
        val dir = File(context.cacheDir, "re_studio").apply { mkdirs() }
        dir.listFiles()?.forEach { old -> old.delete() }
    }

    private fun prepareCacheFile(context: Context, fileName: String): File {
        val dir = File(context.cacheDir, "re_studio").apply { mkdirs() }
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
