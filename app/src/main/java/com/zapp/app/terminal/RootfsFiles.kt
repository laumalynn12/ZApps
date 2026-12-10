package com.zapp.app.terminal

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes

// Read-only listing of a distro rootfs on the host filesystem.
// Guest paths are segment lists relative to the rootfs; symlinks resolve
// guest-style inside the rootfs (absolute targets re-root), never to host paths.
object RootfsFiles {

    data class Entry(
        val name: String,
        val segments: List<String>,
        val guestPath: String,
        val isDir: Boolean,
        val isSymlink: Boolean,
        val size: Long?,
        val modified: Long,
        val linkTarget: String?,
    )

    fun list(rootfs: File, segments: List<String>): List<Entry> {
        val (dir, resolved) = resolve(rootfs, segments) ?: return emptyList()
        if (!dir.isDirectory) return emptyList()
        return dir.listFiles().orEmpty().map { child ->
            val isLink = Files.isSymbolicLink(child.toPath())
            val childSegments = resolved + child.name
            val resolvedChild = resolve(rootfs, childSegments)
            val isDir = resolvedChild?.first?.isDirectory == true
            Entry(
                name = child.name,
                segments = childSegments,
                guestPath = guestPath(childSegments),
                isDir = isDir,
                isSymlink = isLink,
                size = when {
                    isDir -> null
                    resolvedChild != null -> resolvedChild.first.length()
                    else -> lstat(child)?.size()
                },
                modified = lstat(child)?.lastModifiedTime()?.toMillis() ?: 0L,
                linkTarget = if (isLink) {
                    runCatching { Files.readSymbolicLink(child.toPath()).toString() }.getOrNull()
                } else {
                    null
                },
            )
        }.sortedWith(compareBy({ !it.isDir }, { it.name.lowercase() }))
    }

    // New resolved segments if the entry is a directory inside the rootfs, else null.
    fun enterDir(rootfs: File, entry: Entry): List<String>? {
        val (file, resolved) = resolve(rootfs, entry.segments) ?: return null
        return resolved.takeIf { file.isDirectory }
    }

    fun guestPath(segments: List<String>): String =
        segments.joinToString(prefix = "/", separator = "/").ifEmpty { "/" }

    fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val units = arrayOf("KB", "MB", "GB", "TB")
        var value = bytes.toDouble()
        var unit = -1
        while (value >= 1024 && unit < units.lastIndex) {
            value /= 1024
            unit++
        }
        return "%.1f %s".format(java.util.Locale.US, value, units[unit])
    }

    // (physical file, resolved guest segments) or null when missing/looping.
    private fun resolve(rootfs: File, segments: List<String>): Pair<File, List<String>>? {
        val root = rootfs.canonicalFile
        if (!root.isDirectory) return null
        var current = root
        val out = mutableListOf<String>()
        val queue = ArrayDeque(segments)
        var links = 0
        var steps = 0
        while (queue.isNotEmpty()) {
            if (++steps > MAX_STEPS) return null
            val part = queue.removeFirst()
            if (part == "..") {
                if (out.isNotEmpty()) {
                    out.removeAt(out.lastIndex)
                    current = current.parentFile ?: root
                }
                continue
            }
            if (part.isEmpty() || part == ".") continue
            val next = File(current, part)
            if (!Files.exists(next.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
            if (Files.isSymbolicLink(next.toPath())) {
                if (++links > MAX_LINKS) return null
                val target = runCatching { Files.readSymbolicLink(next.toPath()) }
                    .getOrNull() ?: return null
                val targetParts = target.toString().split('/')
                    .filter { it.isNotEmpty() && it != "." }
                if (target.isAbsolute) {
                    current = root
                    out.clear()
                } else {
                    current = next.parentFile ?: root
                }
                val rest = queue.toList()
                queue.clear()
                queue.addAll(targetParts)
                queue.addAll(rest)
            } else {
                current = next
                out.add(part)
            }
        }
        return current to out.toList()
    }

    private fun lstat(file: File): BasicFileAttributes? = runCatching {
        Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    }.getOrNull()

    private const val MAX_LINKS = 16
    private const val MAX_STEPS = 512
}
