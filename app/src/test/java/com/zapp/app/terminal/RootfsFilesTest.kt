package com.zapp.app.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

class RootfsFilesTest {

    private lateinit var rootfs: File

    @Before
    fun setUp() {
        rootfs = Files.createTempDirectory("rootfs").toFile()
        File(rootfs, "etc").mkdirs()
        File(rootfs, "etc/hostname").writeText("ubuntu\n")
        File(rootfs, "usr/bin").mkdirs()
        File(rootfs, "usr/bin/bash").writeText("elf")
        Files.createSymbolicLink(File(rootfs, "bin").toPath(), File("/usr/bin").toPath())
        Files.createSymbolicLink(
            File(rootfs, "etc/link-rel").toPath(),
            File("../usr/bin/bash").toPath(),
        )
        Files.createSymbolicLink(File(rootfs, "broken").toPath(), File("/nope").toPath())
    }

    @Test
    fun listsDirsFirstAndFlagsGuestSymlink() {
        val entries = RootfsFiles.list(rootfs, emptyList())
        assertEquals(listOf("bin", "etc", "usr", "broken"), entries.map { it.name })
        val bin = entries.first()
        assertTrue(bin.isDir)
        assertTrue(bin.isSymlink)
        assertEquals("/usr/bin", bin.linkTarget)
        assertNull(bin.size)
        assertFalse(entries.last().isDir)
        assertEquals("/nope", entries.last().linkTarget)
    }

    @Test
    fun enterSymlinkedDirResolvesInsideRootfs() {
        val bin = RootfsFiles.list(rootfs, emptyList()).first { it.name == "bin" }
        val entered = RootfsFiles.enterDir(rootfs, bin)
        assertEquals(listOf("usr", "bin"), entered)
        val inside = RootfsFiles.list(rootfs, entered!!)
        assertEquals(listOf("bash"), inside.map { it.name })
        assertEquals("/usr/bin/bash", inside.first().guestPath)
        assertNull(RootfsFiles.enterDir(rootfs, inside.first()))
    }

    @Test
    fun relativeSymlinkToFileResolvesAndDotDotStaysInRootfs() {
        val etc = RootfsFiles.list(rootfs, listOf("etc"))
        val link = etc.first { it.name == "link-rel" }
        assertTrue(link.isSymlink)
        assertFalse(link.isDir)
        assertEquals(3L, link.size)
        val rootEntries = RootfsFiles.list(rootfs, listOf("etc", ".."))
        assertEquals(4, rootEntries.size)
        val escaped = RootfsFiles.list(rootfs, listOf("..", "..", "etc"))
        assertEquals(listOf("hostname", "link-rel"), escaped.map { it.name })
    }

    @Test
    fun missingDirListsEmpty() {
        assertTrue(RootfsFiles.list(rootfs, listOf("nope")).isEmpty())
        assertTrue(RootfsFiles.list(File(rootfs, "missing"), emptyList()).isEmpty())
    }

    @Test
    fun formatsSizeAndQuotesShell() {
        assertEquals("3 B", RootfsFiles.formatSize(3))
        assertEquals("1.5 KB", RootfsFiles.formatSize(1536))
        assertEquals("1.0 MB", RootfsFiles.formatSize(1024 * 1024))
        assertEquals("'/a b'", RootfsFiles.shellQuote("/a b"))
        assertEquals("'a'\\''b'", RootfsFiles.shellQuote("a'b"))
        assertEquals("/", RootfsFiles.guestPath(emptyList()))
        assertEquals("/etc/hostname", RootfsFiles.guestPath(listOf("etc", "hostname")))
    }
}
