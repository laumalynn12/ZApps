package com.zapp.app.hex.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.Charset

object HexFormat {

    val searchTypes = listOf(
        "Hex Text",
        "ASCII String",
        "Unicode String",
        "UTF-8 String",
        "GBK String",
        "Signed Byte",
        "Unsigned Byte",
        "Signed Short",
        "Unsigned Short",
        "Signed Int",
        "Unsigned Int",
        "Signed Long",
        "Unsigned Long",
        "Float",
        "Double"
    )

    fun byteHex(value: Int): String {
        val digits = "0123456789ABCDEF"
        val sb = StringBuilder(2)
        sb.append(digits[(value shr 4) and 0xF])
        sb.append(digits[value and 0xF])
        return sb.toString()
    }

    fun offsetHex(value: Long, width: Int): String {
        return value.toString(16).uppercase().padStart(width, '0')
    }

    fun hexDump(data: ByteArray): String {
        val sb = StringBuilder()
        var i = 0
        while (i < data.size) {
            if (i > 0) sb.append(' ')
            sb.append(byteHex(data[i].toInt() and 0xFF))
            i++
        }
        return sb.toString()
    }

    fun parseHexText(text: String): ByteArray? {
        val cleaned = text.replace(Regex("\\s"), "").replace("0x", "").replace("0X", "")
        if (cleaned.isEmpty() || cleaned.length % 2 != 0) return null
        val result = ByteArray(cleaned.length / 2)
        var i = 0
        while (i < cleaned.length) {
            val hi = Character.digit(cleaned[i], 16)
            val lo = Character.digit(cleaned[i + 1], 16)
            if (hi < 0 || lo < 0) return null
            result[i / 2] = ((hi shl 4) or lo).toByte()
            i += 2
        }
        return result
    }

    fun parseDecimalText(text: String): ByteArray? {
        val parts = text.trim().split(Regex("[\\s,;]+")).filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        val result = ByteArray(parts.size)
        var i = 0
        while (i < parts.size) {
            val value = parts[i].toIntOrNull() ?: return null
            if (value < 0 || value > 255) return null
            result[i] = value.toByte()
            i++
        }
        return result
    }

    fun parseBinaryText(text: String): ByteArray? {
        val cleaned = text.replace(Regex("\\s"), "")
        if (cleaned.isEmpty() || cleaned.length % 8 != 0) return null
        val result = ByteArray(cleaned.length / 8)
        var i = 0
        while (i < cleaned.length) {
            var value = 0
            var k = 0
            while (k < 8) {
                val c = cleaned[i + k]
                if (c != '0' && c != '1') return null
                value = (value shl 1) or (c - '0')
                k++
            }
            result[i / 8] = value.toByte()
            i += 8
        }
        return result
    }

    fun parseBase64(text: String): ByteArray? {
        return try {
            android.util.Base64.decode(text.trim(), android.util.Base64.DEFAULT)
        } catch (e: Exception) {
            null
        }
    }

    fun asciiBytes(text: String): ByteArray {
        val result = ByteArray(text.length)
        var i = 0
        while (i < text.length) {
            result[i] = (text[i].code and 0xFF).toByte()
            i++
        }
        return result
    }

    fun patternFor(type: String, text: String, bigEndian: Boolean): ByteArray? {
        val order = if (bigEndian) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        return when (type) {
            "Hex Text" -> parseHexText(text)
            "ASCII String" -> asciiBytes(text)
            "Unicode String" -> text.toByteArray(if (bigEndian) Charsets.UTF_16BE else Charsets.UTF_16LE)
            "UTF-8 String" -> text.toByteArray(Charsets.UTF_8)
            "GBK String" -> try {
                text.toByteArray(Charset.forName("GBK"))
            } catch (e: Exception) {
                null
            }
            "Signed Byte", "Unsigned Byte" -> {
                val value = text.trim().toLongOrNull() ?: return null
                byteArrayOf((value and 0xFF).toByte())
            }
            "Signed Short", "Unsigned Short" -> {
                val value = text.trim().toLongOrNull() ?: return null
                ByteBuffer.allocate(2).order(order).putShort((value and 0xFFFF).toShort()).array()
            }
            "Signed Int", "Unsigned Int" -> {
                val value = text.trim().toLongOrNull() ?: return null
                ByteBuffer.allocate(4).order(order).putInt((value and 0xFFFFFFFFL).toInt()).array()
            }
            "Signed Long", "Unsigned Long" -> {
                val value = text.trim().toULongOrNull() ?: return null
                ByteBuffer.allocate(8).order(order).putLong(value.toLong()).array()
            }
            "Float" -> {
                val value = text.trim().toFloatOrNull() ?: return null
                ByteBuffer.allocate(4).order(order).putFloat(value).array()
            }
            "Double" -> {
                val value = text.trim().toDoubleOrNull() ?: return null
                ByteBuffer.allocate(8).order(order).putDouble(value).array()
            }
            else -> null
        }
    }
}
