package com.zapp.app.hex.data

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HexDocumentTest {

    private class MemoryByteSource(initial: ByteArray) : ByteSource {
        var data: ByteArray = initial.copyOf()

        override fun size(): Long = data.size.toLong()

        override fun read(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int): Int {
            if (offset >= data.size) return -1
            val n = minOf(length, data.size - offset.toInt())
            System.arraycopy(data, offset.toInt(), buffer, bufferOffset, n)
            return n
        }

        override fun write(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int) {
            System.arraycopy(buffer, bufferOffset, data, offset.toInt(), length)
        }

        override fun close() = Unit
    }

    private val docs = mutableListOf<HexDocument>()

    @After
    fun tearDown() {
        docs.forEach { it.close() }
        docs.clear()
    }

    private fun doc(bytes: ByteArray, writable: Boolean = true): Pair<MemoryByteSource, HexDocument> {
        val source = MemoryByteSource(bytes)
        val document = HexDocument(source, writable)
        docs += document
        return source to document
    }

    private fun patterned(size: Int) = ByteArray(size) { (it % 251).toByte() }

    @Test
    fun readRangeAcrossPagesAppliesEdits() {
        val (_, document) = doc(patterned(200_000))
        val patch = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        document.setBytes(65_532, patch)

        assertArrayEquals(patch, document.readRange(65_532, patch.size))
        assertEquals(1, document.byteAt(65_532))
        assertTrue(document.isModified(65_537))
    }

    @Test
    fun readRangeBeyondEofPadsZero() {
        val (source, document) = doc(byteArrayOf(9, 8, 7))
        assertArrayEquals(byteArrayOf(8, 7, 0, 0, 0), document.readRange(1, 5))
        assertEquals(3L, source.size())
    }

    @Test
    fun findAcrossChunkBoundary() {
        val bytes = ByteArray(200_000)
        val pattern = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte(), 0x42)
        System.arraycopy(pattern, 0, bytes, 65_534, pattern.size)
        val (_, document) = doc(bytes)

        assertEquals(65_534L, document.find(pattern, 0))
        assertEquals(-1L, document.find(pattern, 65_535))
    }

    @Test
    fun findRespectsFromAndSeesEdits() {
        val (_, document) = doc(ByteArray(1_000))
        document.setBytes(10, byteArrayOf(0x11, 0x22))
        document.setBytes(500, byteArrayOf(0x11, 0x22))

        assertEquals(10L, document.find(byteArrayOf(0x11, 0x22), 0))
        assertEquals(500L, document.find(byteArrayOf(0x11, 0x22), 11))
        assertEquals(-1L, document.find(byteArrayOf(0x33), 0))
        assertEquals(-1L, document.find(ByteArray(0), 0))
    }

    @Test
    fun undoRedoAndSave() {
        val (source, document) = doc(byteArrayOf(1, 2, 3, 4))
        document.setBytes(1, byteArrayOf(9, 9))

        assertArrayEquals(byteArrayOf(1, 9, 9, 4), document.readRange(0, 4))
        assertTrue(document.dirty)

        assertEquals(1L, document.undo())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), document.readRange(0, 4))

        assertEquals(1L, document.redo())
        assertArrayEquals(byteArrayOf(1, 9, 9, 4), document.readRange(0, 4))

        document.save()
        assertArrayEquals(byteArrayOf(1, 9, 9, 4), source.data)
        assertFalse(document.dirty)
        assertFalse(document.canUndo)
    }
}
