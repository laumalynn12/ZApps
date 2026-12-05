package com.zapp.app.inject

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ElfArchDetectorTest {

    private fun elfHeader(machine: Int, dataEncoding: Byte = 1): ByteArray {
        return ByteArray(20).apply {
            this[0] = 0x7F
            this[1] = 'E'.code.toByte()
            this[2] = 'L'.code.toByte()
            this[3] = 'F'.code.toByte()
            this[4] = 2 // 64-bit class (ignored for machine check)
            this[5] = dataEncoding
            this[18] = (machine and 0xFF).toByte()
            this[19] = ((machine ushr 8) and 0xFF).toByte()
        }
    }

    @Test
    fun detectAbi_parsesAllSupportedAndroidMachines() {
        val arm64 = ElfArchDetector.detectAbi(elfHeader(0x00B7))
        assertNotNull(arm64)
        assertEquals("arm64-v8a", arm64!!.abi)
        assertTrue(arm64.is64Bit)

        val arm32 = ElfArchDetector.detectAbi(elfHeader(0x0028))
        assertNotNull(arm32)
        assertEquals("armeabi-v7a", arm32!!.abi)
        assertFalse(arm32.is64Bit)

        val x8664 = ElfArchDetector.detectAbi(elfHeader(0x003E))
        assertNotNull(x8664)
        assertEquals("x86_64", x8664!!.abi)
        assertTrue(x8664.is64Bit)

        val x86 = ElfArchDetector.detectAbi(elfHeader(0x0003))
        assertNotNull(x86)
        assertEquals("x86", x86!!.abi)
        assertFalse(x86.is64Bit)
    }

    @Test
    fun detectAbi_rejectsInvalidOrUnsupportedHeaders() {
        assertNull(ElfArchDetector.detectAbi(ByteArray(10)))
        assertNull(ElfArchDetector.detectAbi(ByteArray(20)))
        assertNull(ElfArchDetector.detectAbi(elfHeader(0x00B7, dataEncoding = 2))) // Big-endian
        assertNull(ElfArchDetector.detectAbi(elfHeader(0x00F3))) // RISC-V
    }

    @Test
    fun normalizeLibraryNames_handlesPrefixedAndUnprefixedSoFiles() {
        assertEquals("libhack.so" to "hack", ElfArchDetector.normalizeLibraryNames("libhack.so"))
        assertEquals("libhack.so" to "hack", ElfArchDetector.normalizeLibraryNames("hack.so"))
        assertEquals("libmod-v2.so" to "mod-v2", ElfArchDetector.normalizeLibraryNames("/tmp/libmod-v2.SO"))
        assertEquals("libcustom.so" to "custom", ElfArchDetector.normalizeLibraryNames("custom"))
    }
}
