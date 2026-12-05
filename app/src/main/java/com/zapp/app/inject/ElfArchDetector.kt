package com.zapp.app.inject

import java.io.File

data class ElfInfo(val abi: String, val is64Bit: Boolean)

// Parses ELF binary headers to detect Android ABI and derives System.loadLibrary names.
object ElfArchDetector {

    private const val ELF_DATA_LSB = 1
    private const val EM_386 = 0x0003
    private const val EM_ARM = 0x0028
    private const val EM_X86_64 = 0x003E
    private const val EM_AARCH64 = 0x00B7

    fun detectAbi(file: File): ElfInfo? {
        if (!file.isFile || !file.canRead()) return null
        val header = ByteArray(20)
        val read = file.inputStream().use { it.read(header) }
        if (read < 20) return null
        return detectAbi(header)
    }

    fun detectAbi(header: ByteArray): ElfInfo? {
        if (header.size < 20) return null
        if (header[0] != 0x7F.toByte() ||
            header[1] != 'E'.code.toByte() ||
            header[2] != 'L'.code.toByte() ||
            header[3] != 'F'.code.toByte()
        ) {
            return null
        }
        val dataEncoding = header[5].toInt() and 0xFF
        if (dataEncoding != ELF_DATA_LSB) return null

        val machine = (header[18].toInt() and 0xFF) or ((header[19].toInt() and 0xFF) shl 8)
        return when (machine) {
            EM_AARCH64 -> ElfInfo("arm64-v8a", is64Bit = true)
            EM_ARM -> ElfInfo("armeabi-v7a", is64Bit = false)
            EM_X86_64 -> ElfInfo("x86_64", is64Bit = true)
            EM_386 -> ElfInfo("x86", is64Bit = false)
            else -> null
        }
    }

    // Returns (apkEntryFileName, loadLibraryName), e.g. "libfoo.so" -> ("libfoo.so", "foo").
    fun normalizeLibraryNames(rawName: String): Pair<String, String> {
        val base = rawName.substringAfterLast('/').substringAfterLast('\\').trim()
        require(base.isNotEmpty()) { "Library file name is empty." }

        val soName = if (base.endsWith(".so", ignoreCase = true)) {
            base.substring(0, base.length - 3) + ".so"
        } else {
            "$base.so"
        }
        val entryName = if (soName.startsWith("lib") && soName.length > 6) soName else "lib$soName"
        val stem = entryName.removePrefix("lib").removeSuffix(".so")
        require(stem.isNotEmpty()) { "Invalid library name: $rawName" }
        return entryName to stem
    }
}
