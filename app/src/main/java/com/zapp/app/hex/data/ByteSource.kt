package com.zapp.app.hex.data

import android.os.ParcelFileDescriptor
import android.system.Os
import java.io.File
import java.io.RandomAccessFile

interface ByteSource {
    fun size(): Long
    fun read(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int): Int
    fun write(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int)
    fun close()
}

class FileByteSource(file: File) : ByteSource {

    private val raf = RandomAccessFile(file, "rw")

    override fun size(): Long = raf.length()

    override fun read(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int): Int {
        if (offset >= raf.length()) return -1
        raf.seek(offset)
        val count = raf.read(buffer, bufferOffset, length)
        return count
    }

    override fun write(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int) {
        raf.seek(offset)
        raf.write(buffer, bufferOffset, length)
    }

    override fun close() {
        raf.close()
    }
}

class FdByteSource(private val pfd: ParcelFileDescriptor) : ByteSource {

    private val fd = pfd.fileDescriptor

    override fun size(): Long {
        val stat = Os.fstat(fd)
        return stat.st_size
    }

    override fun read(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int): Int {
        var total = 0
        while (total < length) {
            val count = try {
                Os.pread(fd, buffer, bufferOffset + total, length - total, offset + total)
            } catch (e: Exception) {
                -1
            }
            if (count <= 0) break
            total += count
        }
        return if (total == 0) -1 else total
    }

    override fun write(offset: Long, buffer: ByteArray, bufferOffset: Int, length: Int) {
        var total = 0
        while (total < length) {
            val count = Os.pwrite(fd, buffer, bufferOffset + total, length - total, offset + total)
            if (count <= 0) break
            total += count
        }
    }

    override fun close() {
        try {
            Os.close(fd)
        } catch (e: Exception) {
        }
        pfd.close()
    }

}
