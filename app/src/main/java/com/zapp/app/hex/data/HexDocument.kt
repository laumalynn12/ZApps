package com.zapp.app.hex.data

import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

class HexDocument(
    private val source: ByteSource,
    val writable: Boolean
) {

    class Change(
        val offset: Long,
        val oldBytes: ByteArray,
        val newBytes: ByteArray
    )

    val size: Long = source.size()

    var onPageLoaded: (() -> Unit)? = null

    private val pageSize = 65536
    private val cache = object : LinkedHashMap<Long, ByteArray>(128, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, ByteArray>): Boolean {
            return size > 128
        }
    }
    private val loadExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "hex-page-loader").apply { isDaemon = true }
    }
    private val inFlight = HashSet<Long>()
    private val emptyPage = ByteArray(0)

    private val edits = HashMap<Long, Byte>()
    private val undoStack = ArrayDeque<Change>()
    private val redoStack = ArrayDeque<Change>()

    val dirty: Boolean
        get() = edits.isNotEmpty()

    val canUndo: Boolean
        get() = undoStack.isNotEmpty()

    val canRedo: Boolean
        get() = redoStack.isNotEmpty()

    fun isModified(offset: Long): Boolean = edits.containsKey(offset)

    fun byteAt(offset: Long): Int {
        if (offset < 0 || offset >= size) return 0
        val edited = edits[offset]
        if (edited != null) return edited.toInt() and 0xFF
        val pageIndex = offset / pageSize
        val page = page(pageIndex)
        val index = (offset - pageIndex * pageSize).toInt()
        if (index >= page.size) return 0
        return page[index].toInt() and 0xFF
    }

    private fun byteAtBlocking(offset: Long): Int {
        if (offset < 0 || offset >= size) return 0
        val edited = edits[offset]
        if (edited != null) return edited.toInt() and 0xFF
        val pageIndex = offset / pageSize
        val page = pageBlocking(pageIndex) ?: return 0
        val index = (offset - pageIndex * pageSize).toInt()
        if (index >= page.size) return 0
        return page[index].toInt() and 0xFF
    }

    fun readRange(offset: Long, length: Int): ByteArray {
        val result = ByteArray(length)
        var i = 0
        while (i < length) {
            result[i] = byteAtBlocking(offset + i).toByte()
            i++
        }
        return result
    }

    private fun loadPage(index: Long): ByteArray? {
        val buffer = ByteArray(pageSize)
        val count = try {
            source.read(index * pageSize, buffer, 0, pageSize)
        } catch (e: Exception) {
            -1
        }
        if (count < 0) return null
        return if (count == pageSize) buffer else buffer.copyOf(count)
    }

    // Draw path: never blocks on disk. A missing page reads as empty and
    // is loaded on the background thread, which pings onPageLoaded.
    private fun page(index: Long): ByteArray {
        synchronized(cache) {
            cache[index]?.let { return it }
        }
        synchronized(inFlight) {
            if (!inFlight.add(index)) return emptyPage
        }
        try {
            loadExecutor.execute {
                val loaded = loadPage(index)
                synchronized(cache) {
                    if (loaded != null) cache[index] = loaded
                }
                synchronized(inFlight) { inFlight.remove(index) }
                onPageLoaded?.invoke()
            }
        } catch (e: RejectedExecutionException) {
            synchronized(inFlight) { inFlight.remove(index) }
        }
        return emptyPage
    }

    private fun pageBlocking(index: Long): ByteArray? {
        synchronized(cache) {
            cache[index]?.let { return it }
        }
        val loaded = loadPage(index) ?: return null
        synchronized(cache) { cache[index] = loaded }
        return loaded
    }

    fun setBytes(offset: Long, data: ByteArray) {
        if (!writable || data.isEmpty() || offset >= size) return
        val usable = if (offset + data.size > size) data.copyOf((size - offset).toInt()) else data
        val old = readRange(offset, usable.size)
        if (old.contentEquals(usable)) return
        applyBytes(offset, usable)
        undoStack.addLast(Change(offset, old, usable))
        redoStack.clear()
    }

    private fun applyBytes(offset: Long, data: ByteArray) {
        var i = 0
        while (i < data.size) {
            edits[offset + i] = data[i]
            i++
        }
    }

    private fun restoreBytes(offset: Long, data: ByteArray) {
        var i = 0
        while (i < data.size) {
            val pos = offset + i
            val pageIndex = pos / pageSize
            val page = pageBlocking(pageIndex)
            val original = if (page == null) 0 else {
                val index = (pos - pageIndex * pageSize).toInt()
                if (index < page.size) page[index].toInt() and 0xFF else 0
            }
            if ((data[i].toInt() and 0xFF) == original) {
                edits.remove(pos)
            } else {
                edits[pos] = data[i]
            }
            i++
        }
    }

    fun undo(): Long? {
        val change = undoStack.removeLastOrNull() ?: return null
        restoreBytes(change.offset, change.oldBytes)
        redoStack.addLast(change)
        return change.offset
    }

    fun redo(): Long? {
        val change = redoStack.removeLastOrNull() ?: return null
        applyBytes(change.offset, change.newBytes)
        undoStack.addLast(change)
        return change.offset
    }

    fun save() {
        if (edits.isEmpty()) return
        val positions = edits.keys.sorted()
        var i = 0
        while (i < positions.size) {
            var j = i
            while (j + 1 < positions.size && positions[j + 1] == positions[j] + 1) j++
            val length = (positions[j] - positions[i] + 1).toInt()
            val buffer = ByteArray(length)
            var k = 0
            while (k < length) {
                buffer[k] = edits[positions[i] + k] ?: 0
                k++
            }
            source.write(positions[i], buffer, 0, length)
            i = j + 1
        }
        edits.clear()
        undoStack.clear()
        redoStack.clear()
        synchronized(cache) { cache.clear() }
    }

    fun find(pattern: ByteArray, from: Long): Long {
        if (pattern.isEmpty() || size == 0L) return -1
        val chunkSize = 65536
        var base = from
        var tail = ByteArray(0)
        while (base < size) {
            val length = minOf(chunkSize.toLong(), size - base).toInt()
            val chunk = readRange(base, length)
            val data = tail + chunk
            val dataBase = base - tail.size
            var i = 0
            val limit = data.size - pattern.size
            while (i <= limit) {
                var match = true
                var k = 0
                while (k < pattern.size) {
                    if (data[i + k] != pattern[k]) {
                        match = false
                        break
                    }
                    k++
                }
                if (match) return dataBase + i
                i++
            }
            val keep = minOf(pattern.size - 1, data.size)
            tail = data.copyOfRange(data.size - keep, data.size)
            base += length
        }
        return -1
    }

    fun close() {
        loadExecutor.shutdownNow()
        source.close()
    }
}
