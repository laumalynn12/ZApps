package com.zapp.app.hex

import com.zapp.app.hex.ui.editor.ApkLibScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkLibScannerTest {

    @Test
    fun listsLibEntriesByAbi() {
        val apk = File.createTempFile("fake", ".apk")
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                fun put(name: String, size: Int) {
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(ByteArray(size) { 0x41 })
                    zip.closeEntry()
                }
                put("classes.dex", 16)
                put("lib/arm64-v8a/libil2cpp.so", 64)
                put("lib/arm64-v8a/libunity.so", 32)
                put("lib/armeabi-v7a/libil2cpp.so", 48)
                put("lib/arm64-v8a/readme.txt", 8)
                put("assets/libil2cpp.so", 8)
            }
            val libs = ApkLibScanner.listLibs(apk)
            assertEquals(3, libs.size)
            assertEquals("lib/arm64-v8a/libil2cpp.so", libs[0].path)
            assertEquals("arm64-v8a", libs[0].abi)
            assertEquals(64L, libs[0].size)
            assertEquals("lib/arm64-v8a/libunity.so", libs[1].path)
            assertEquals("lib/armeabi-v7a/libil2cpp.so", libs[2].path)
            assertTrue(libs.all { it.name.endsWith(".so") })
        } finally {
            apk.delete()
        }
    }

    @Test
    fun extractRoundTripsBytes() {
        val apk = File.createTempFile("fake", ".apk")
        val out = File.createTempFile("libout", ".so")
        try {
            val payload = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 1, 2, 3)
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libx.so"))
                zip.write(payload)
                zip.closeEntry()
            }
            ApkLibScanner.extract(apk, "lib/arm64-v8a/libx.so", out)
            assertTrue(payload.contentEquals(out.readBytes()))
        } finally {
            apk.delete()
            out.delete()
        }
    }
}
