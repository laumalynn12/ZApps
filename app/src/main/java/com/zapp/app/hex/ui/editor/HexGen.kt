package com.zapp.app.hex.ui.editor

/**
 * Generates return-value / NOP / RET hex patch byte sequences.
 * ARM64 uses MOVZ/MOVK chunking; ARMv7 uses MOVW/MOVT (ARM mode).
 */
object HexGen {

    enum class Arch { ARMV7, ARM64 }
    enum class Kind { INT, LONG, FLOAT, DOUBLE, BOOL, NOP, RET }

    private const val A64_RET = 0xD65F03C0.toInt()
    private const val A64_NOP = 0xD503201F.toInt()
    private const val A32_BXLR = 0xE12FFF1E.toInt()
    private const val A32_NOP = 0xE320F000.toInt()

    fun kindLabels(): List<String> =
        listOf("Int", "Long", "Float", "Double", "Bool", "NOP", "Ret")

    /** Returns the spaced uppercase hex string, or null for invalid input. */
    fun generate(arch: Arch, kind: Kind, valueText: String, boolValue: Boolean): String? {
        val words = try {
            buildWords(arch, kind, valueText.trim(), boolValue)
        } catch (_: Exception) {
            null
        } ?: return null
        val sb = StringBuilder(words.size * 12)
        for (w in words) {
            for (shift in 0..24 step 8) {
                if (sb.isNotEmpty()) sb.append(' ')
                val b = (w ushr shift) and 0xFF
                sb.append(HEX_DIGITS[b ushr 4]).append(HEX_DIGITS[b and 0xF])
            }
        }
        return sb.toString()
    }

    private fun buildWords(arch: Arch, kind: Kind, text: String, boolValue: Boolean): List<Int>? {
        return when (arch) {
            Arch.ARM64 -> buildA64(kind, text, boolValue)
            Arch.ARMV7 -> buildA32(kind, text, boolValue)
        }
    }

    private fun parseDecimalLong(text: String): Long {
        if (text.isEmpty()) throw NumberFormatException("empty")
        return if (text.startsWith("0x", ignoreCase = true) || text.startsWith("-0x", ignoreCase = true)) {
            java.lang.Long.parseUnsignedLong(text.removePrefix("-").removePrefix("0x").removePrefix("0X"), 16) *
                if (text.startsWith("-")) -1 else 1
        } else {
            java.lang.Long.parseLong(text)
        }
    }

    // ---- ARM64 ----

    private fun movChunks32(rd: Int, value: Int): List<Int> {
        val out = ArrayList<Int>(2)
        var started = false
        for (hw in 0..1) {
            val imm = (value ushr (hw * 16)) and 0xFFFF
            if (imm != 0) {
                out.add(((if (!started) 0x52800000 else 0x72800000) or (hw shl 21) or (imm shl 5) or rd))
                started = true
            }
        }
        if (!started) out.add(0x52800000 or rd)
        return out
    }

    private fun movChunks64(rd: Int, value: Long): List<Int> {
        val out = ArrayList<Int>(4)
        var started = false
        for (hw in 0..3) {
            val imm = ((value ushr (hw * 16)) and 0xFFFF).toInt()
            if (imm != 0) {
                out.add(((if (!started) 0xD2800000.toInt() else 0xF2800000.toInt()) or (hw shl 21) or (imm shl 5) or rd))
                started = true
            }
        }
        if (!started) out.add(0xD2800000.toInt() or rd)
        return out
    }

    private fun buildA64(kind: Kind, text: String, boolValue: Boolean): List<Int>? {
        val boolLong: Long = if (boolValue) 1L else 0L
        val out: List<Int> = when (kind) {
            Kind.INT -> movChunks32(0, parseDecimalLong(text).toInt()) + A64_RET
            Kind.LONG -> movChunks64(0, parseDecimalLong(text)) + A64_RET
            Kind.BOOL -> movChunks64(0, boolLong) + A64_RET
            Kind.FLOAT -> {
                val bits = text.toFloat().toBits()
                movChunks32(8, bits) + (0x1E270000 or (8 shl 5)) + A64_RET
            }
            Kind.DOUBLE -> {
                val bits = text.toDouble().toBits()
                movChunks64(8, bits) + (0x9E670000.toInt() or (8 shl 5)) + A64_RET
            }
            Kind.NOP -> listOf(A64_NOP)
            Kind.RET -> listOf(A64_RET)
        }
        return out
    }

    // ---- ARMv7 (ARM mode) ----

    private fun movwMovt(rd: Int, value: Int): List<Int> {
        val low = value and 0xFFFF
        val high = (value ushr 16) and 0xFFFF
        val out = ArrayList<Int>(2)
        out.add(0xE3000000.toInt() or (((low shr 12) and 0xF) shl 16) or (rd shl 12) or (low and 0xFFF))
        if (high != 0) {
            out.add(0xE3400000.toInt() or (((high shr 12) and 0xF) shl 16) or (rd shl 12) or (high and 0xFFF))
        }
        return out
    }

    private fun buildA32(kind: Kind, text: String, boolValue: Boolean): List<Int>? = when (kind) {
        Kind.INT -> movwMovt(0, parseDecimalLong(text).toInt()) + A32_BXLR
        Kind.LONG -> {
            val v = parseDecimalLong(text)
            movwMovt(0, v.toInt()) + movwMovt(1, (v ushr 32).toInt()) + A32_BXLR
        }
        Kind.BOOL -> movwMovt(0, if (boolValue) 1 else 0) + A32_BXLR
        Kind.FLOAT -> {
            val bits = text.toFloat().toBits()
            movwMovt(0, bits) + 0xEE000A10.toInt() + A32_BXLR // vmov s0, r0
        }
        Kind.DOUBLE -> {
            val bits = text.toDouble().toBits()
            movwMovt(0, bits.toInt()) + movwMovt(1, (bits ushr 32).toInt()) +
                0xEC400B10.toInt() + A32_BXLR // vmov d0, r0, r1
        }
        Kind.NOP -> listOf(A32_NOP)
        Kind.RET -> listOf(A32_BXLR)
    }

    private val HEX_DIGITS = "0123456789ABCDEF".toCharArray()
}
