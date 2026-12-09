package com.zapp.app.hex

import com.zapp.app.hex.ui.editor.HexGen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HexGenTest {

    @Test
    fun arm64Int1() {
        assertEquals(
            "20 00 80 52 C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.INT, "1", false),
        )
    }

    @Test
    fun arm64BoolTrueFalse() {
        assertEquals(
            "20 00 80 D2 C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.BOOL, "", true),
        )
        assertEquals(
            "00 00 80 D2 C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.BOOL, "", false),
        )
    }

    @Test
    fun arm64Float100() {
        assertEquals(
            "08 59 A8 52 00 01 27 1E C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.FLOAT, "100", false),
        )
    }

    @Test
    fun arm64Double1() {
        assertEquals(
            "08 FE E7 D2 00 01 67 9E C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.DOUBLE, "1.0", false),
        )
    }

    @Test
    fun arm64LongBig() {
        assertEquals(
            "E0 7F 9C D2 60 81 AA F2 40 00 C0 F2 C0 03 5F D6",
            HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.LONG, "9999999999", false),
        )
    }

    @Test
    fun arm64NopRet() {
        assertEquals("1F 20 03 D5", HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.NOP, "", false))
        assertEquals("C0 03 5F D6", HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.RET, "", false))
    }

    @Test
    fun armv7Int1() {
        assertEquals(
            "01 00 00 E3 1E FF 2F E1",
            HexGen.generate(HexGen.Arch.ARMV7, HexGen.Kind.INT, "1", false),
        )
    }

    @Test
    fun armv7Float100() {
        assertEquals(
            "00 00 00 E3 C8 02 44 E3 10 0A 00 EE 1E FF 2F E1",
            HexGen.generate(HexGen.Arch.ARMV7, HexGen.Kind.FLOAT, "100", false),
        )
    }

    @Test
    fun armv7NopRet() {
        assertEquals("00 F0 20 E3", HexGen.generate(HexGen.Arch.ARMV7, HexGen.Kind.NOP, "", false))
        assertEquals("1E FF 2F E1", HexGen.generate(HexGen.Arch.ARMV7, HexGen.Kind.RET, "", false))
    }

    @Test
    fun invalidInputReturnsNull() {
        assertNull(HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.INT, "abc", false))
        assertNull(HexGen.generate(HexGen.Arch.ARM64, HexGen.Kind.FLOAT, "", false))
        assertNull(HexGen.generate(HexGen.Arch.ARMV7, HexGen.Kind.DOUBLE, "x", false))
    }
}
