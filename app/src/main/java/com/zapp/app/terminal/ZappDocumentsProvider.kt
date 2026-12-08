package com.zapp.app.terminal

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsProvider
import android.webkit.MimeTypeMap
import com.zapp.app.R
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes

// One SAF root: ZApp/ holds a folder per installed distro.
class ZappDocumentsProvider : DocumentsProvider() {

    private data class DocRoot(val distro: Distro, val dir: File)

    // level: 0 virtual root, 1 distro folder, 2+ inside a rootfs.
    private class Resolved(
        val root: DocRoot?,
        val documentId: String,
        val parts: List<String>,
        val file: File?,
        val target: File?,
        val displayName: String,
        val level: Int,
    )

    override fun onCreate(): Boolean = true

    override fun queryRoots(projection: Array<String>?): Cursor {
        val cursor = MatrixCursor(projection?.takeIf { it.isNotEmpty() } ?: DEFAULT_ROOT_PROJECTION)
        val values = mapOf<String, Any?>(
            DocumentsContract.Root.COLUMN_ROOT_ID to ROOT_ID,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID to ROOT_ID,
            DocumentsContract.Root.COLUMN_TITLE to (context?.getString(R.string.app_name) ?: "ZApp"),
            DocumentsContract.Root.COLUMN_SUMMARY to "Rootfs",
            DocumentsContract.Root.COLUMN_FLAGS to
                (DocumentsContract.Root.FLAG_SUPPORTS_SEARCH or
                    DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD),
            DocumentsContract.Root.COLUMN_MIME_TYPES to "*/*",
            DocumentsContract.Root.COLUMN_ICON to R.mipmap.ic_launcher,
            DocumentsContract.Root.COLUMN_AVAILABLE_BYTES to (context?.filesDir?.usableSpace ?: 0L),
        )
        val row = cursor.newRow()
        for (column in cursor.columnNames) row.add(column, values[column])
        return cursor
    }

    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        val cursor = documentCursor(projection)
        includeFile(cursor, resolve(documentId))
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        val parent = resolve(parentDocumentId)
        val cursor = documentCursor(projection)
        if (parent.level == 0) {
            for (root in installedRoots()) {
                includeFile(cursor, distroFolder(root))
            }
        } else {
            val root = parent.root ?: throw FileNotFoundException(parentDocumentId)
            val parentDir = parent.target?.takeIf { it.isDirectory }
                ?: throw FileNotFoundException(parentDocumentId)
            val children = parentDir.listFiles().orEmpty()
                .map { child -> child to childTarget(root, child) }
                .sortedWith(
                    compareBy({ it.second?.isDirectory != true }, { it.first.name.lowercase() })
                )
            for ((child, target) in children) {
                includeFile(
                    cursor,
                    Resolved(
                        root, "$parentDocumentId/${child.name}",
                        parent.parts + child.name, child, target, child.name, 2,
                    ),
                )
            }
        }
        context?.let {
            cursor.setNotificationUri(
                it.contentResolver,
                DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentDocumentId),
            )
        }
        return cursor
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        val resolved = resolve(documentId)
        if (resolved.level < 2) throw FileNotFoundException(documentId)
        val target = resolved.target ?: throw FileNotFoundException(documentId)
        if (target.isDirectory) throw FileNotFoundException(documentId)
        if (!target.canWrite()) runCatching { target.setWritable(true, false) }
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.parseMode(mode))
    }

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String,
    ): String {
        val parent = resolve(parentDocumentId)
        if (parent.level == 0) throw FileNotFoundException(parentDocumentId)
        val parentDir = parent.target?.takeIf { it.isDirectory }
            ?: throw FileNotFoundException(parentDocumentId)
        val name = cleanName(displayName)
        var target = File(parentDir, name)
        if (Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            target = uniqueFile(parentDir, name)
        }
        fun create(): Boolean = if (mimeType == DocumentsContract.Document.MIME_TYPE_DIR) {
            target.mkdirs()
        } else {
            target.createNewFile()
        }
        if (!runCatching { create() }.getOrDefault(false)) {
            runCatching { parentDir.setWritable(true, false) }
            if (!runCatching { create() }.getOrDefault(false)) {
                throw FileNotFoundException(displayName)
            }
        }
        notifyChildren(parentDocumentId)
        return "$parentDocumentId/${target.name}"
    }

    override fun deleteDocument(documentId: String) {
        val resolved = resolve(documentId)
        val file = resolved.file
        if (resolved.level < 2 || file == null) throw FileNotFoundException(documentId)
        if (!deleteRecursively(file)) throw FileNotFoundException(documentId)
        notifyChildren(parentIdOf(documentId))
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val resolved = resolve(documentId)
        val file = resolved.file
        if (resolved.level < 2 || file == null) throw FileNotFoundException(documentId)
        val parent = file.parentFile ?: throw FileNotFoundException(documentId)
        val target = File(parent, cleanName(displayName))
        if (target != file && Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IllegalStateException("Already exists: $displayName")
        }
        if (!file.renameTo(target)) {
            runCatching { parent.setWritable(true, false) }
            if (!file.renameTo(target)) throw FileNotFoundException(documentId)
        }
        notifyChildren(parentIdOf(documentId))
        return "${parentIdOf(documentId)}/${target.name}"
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val parent = runCatching { segments(parentDocumentId) }.getOrNull() ?: return false
        val child = runCatching { segments(documentId) }.getOrNull() ?: return false
        if (child.size <= parent.size) return false
        return child.subList(0, parent.size) == parent
    }

    override fun getDocumentType(documentId: String): String = mimeTypeOf(resolve(documentId))

    @Deprecated("Deprecated in Java")
    override fun querySearchDocuments(
        rootId: String,
        query: String,
        projection: Array<String>?,
    ): Cursor {
        if (rootId != ROOT_ID) throw FileNotFoundException(rootId)
        val cursor = documentCursor(projection)
        var count = 0
        for (root in installedRoots()) {
            if (count >= MAX_SEARCH_RESULTS) break
            if (root.distro.name.contains(query, ignoreCase = true)) {
                includeFile(cursor, distroFolder(root))
                count++
            }
            val rootPath = root.dir.canonicalPath
            fun walk(dir: File) {
                if (count >= MAX_SEARCH_RESULTS) return
                for (child in dir.listFiles().orEmpty()) {
                    if (count >= MAX_SEARCH_RESULTS) return
                    val relative = child.path.removePrefix(rootPath + File.separator)
                    if (child.name.contains(query, ignoreCase = true)) {
                        includeFile(
                            cursor,
                            Resolved(
                                root, "$ROOT_ID/${root.distro.id}/$relative",
                                relative.split('/'), child,
                                childTarget(root, child), child.name, 2,
                            ),
                        )
                        count++
                    }
                    if (child.isDirectory && !Files.isSymbolicLink(child.toPath())) {
                        walk(child)
                    }
                }
            }
            walk(root.dir.canonicalFile)
        }
        return cursor
    }

    private fun installedRoots(): List<DocRoot> {
        val ctx = context ?: return emptyList()
        return DistroCatalogue.all
            .filter { ProotConfig.isInstalled(ctx, it) }
            .map { DocRoot(it, ProotConfig.rootfsDir(ctx, it)) }
    }

    private fun distroFolder(root: DocRoot): Resolved {
        val dir = root.dir.canonicalFile
        // Version only when two installed distros share a name.
        val duplicate = installedRoots().count { it.distro.name == root.distro.name } > 1
        val name = if (duplicate) {
            "${root.distro.name} ${root.distro.version}"
        } else {
            root.distro.name
        }
        return Resolved(
            root, "$ROOT_ID/${root.distro.id}", emptyList(),
            dir, dir, name, 1,
        )
    }

    // Ids: root, root/<distro-id>, root/<distro-id>/<path...>
    private fun segments(documentId: String): List<String> {
        val parts = documentId.split('/')
        if (parts.firstOrNull() != ROOT_ID) throw FileNotFoundException(documentId)
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) {
            throw FileNotFoundException(documentId)
        }
        if (parts.size >= 2 && installedRoots().none { it.distro.id == parts[1] }) {
            throw FileNotFoundException(documentId)
        }
        return parts
    }

    private fun resolve(documentId: String): Resolved {
        val parts = segments(documentId)
        if (parts.size == 1) {
            return Resolved(
                null, documentId, emptyList(), null, null,
                context?.getString(R.string.app_name) ?: "ZApp", 0,
            )
        }
        val root = installedRoots().first { it.distro.id == parts[1] }
        if (parts.size == 2) return distroFolder(root)
        val relative = parts.drop(2)
        val file = walk(root, relative, followFinal = false)
            ?: throw FileNotFoundException(documentId)
        val target = walk(root, relative, followFinal = true)
        return Resolved(root, documentId, relative, file, target, file.name, 2)
    }

    // Links resolve inside the rootfs, never to host paths.
    private fun walk(root: DocRoot, parts: List<String>, followFinal: Boolean): File? {
        val rootDir = root.dir.canonicalFile
        var current = rootDir
        val queue = ArrayDeque(parts)
        var links = 0
        var steps = 0
        while (queue.isNotEmpty()) {
            if (++steps > MAX_WALK_STEPS) return null
            val part = queue.removeFirst()
            if (part == "..") {
                if (current != rootDir) current = current.parentFile ?: rootDir
                continue
            }
            if (part.isEmpty() || part == ".") continue
            val next = File(current, part)
            if (!Files.exists(next.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
            val isFinal = queue.isEmpty()
            if (Files.isSymbolicLink(next.toPath()) && (!isFinal || followFinal)) {
                if (++links > MAX_LINKS) return null
                val target = runCatching { Files.readSymbolicLink(next.toPath()) }
                    .getOrNull() ?: return null
                val targetParts = target.toString().split('/')
                    .filter { it.isNotEmpty() && it != "." }
                current = if (target.isAbsolute) rootDir else current
                val rest = queue.toList()
                queue.clear()
                queue.addAll(targetParts)
                queue.addAll(rest)
            } else {
                current = next
            }
        }
        return current
    }

    private fun childTarget(root: DocRoot, child: File): File? {
        if (!Files.isSymbolicLink(child.toPath())) return child
        val rootPath = root.dir.canonicalPath
        if (!child.path.startsWith(rootPath + File.separator)) return null
        val parts = child.path.removePrefix(rootPath + File.separator).split('/')
        return walk(root, parts, followFinal = true)
    }

    private fun parentIdOf(documentId: String): String =
        documentId.substringBeforeLast('/', documentId)

    private fun includeFile(cursor: MatrixCursor, resolved: Resolved) {
        val isDir = resolved.level < 2 || resolved.target?.isDirectory == true
        val flags = when {
            resolved.level == 0 -> 0
            resolved.level == 1 -> DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE
            isDir -> DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE or
                DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
            resolved.target != null -> DocumentsContract.Document.FLAG_SUPPORTS_WRITE or
                DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
            else -> DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
        }
        val modified = resolved.file?.let { file ->
            runCatching {
                Files.getLastModifiedTime(file.toPath(), LinkOption.NOFOLLOW_LINKS).toMillis()
            }.getOrDefault(0L)
        } ?: 0L
        // Unresolved (broken) links report their own lstat size, not 0.
        val size: Long? = when {
            isDir -> null
            resolved.target != null -> resolved.target.length()
            resolved.file != null -> runCatching {
                Files.readAttributes(
                    resolved.file.toPath(),
                    BasicFileAttributes::class.java,
                    LinkOption.NOFOLLOW_LINKS,
                ).size()
            }.getOrDefault(0L)
            else -> 0L
        }
        val values = mapOf<String, Any?>(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID to resolved.documentId,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME to resolved.displayName,
            DocumentsContract.Document.COLUMN_MIME_TYPE to mimeTypeOf(resolved),
            DocumentsContract.Document.COLUMN_FLAGS to flags,
            DocumentsContract.Document.COLUMN_SIZE to size,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED to modified,
        )
        // Honor the caller's projection: write values in the requested column order.
        // Clients that read by position (e.g. MT Manager) otherwise get wrong-column data.
        val row = cursor.newRow()
        for (column in cursor.columnNames) row.add(column, values[column])
    }

    private fun documentCursor(projection: Array<String>?): MatrixCursor =
        MatrixCursor(projection?.takeIf { it.isNotEmpty() } ?: DEFAULT_DOCUMENT_PROJECTION)

    private fun mimeTypeOf(resolved: Resolved): String {
        if (resolved.level < 2 || resolved.target?.isDirectory == true) {
            return DocumentsContract.Document.MIME_TYPE_DIR
        }
        val extension = resolved.file?.extension?.lowercase().orEmpty()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: "application/octet-stream"
    }

    private fun cleanName(displayName: String): String {
        val name = displayName.substringAfterLast('/').trim()
        if (name.isEmpty() || name == "." || name == "..") {
            throw IllegalArgumentException("Bad name: $displayName")
        }
        return name
    }

    private fun uniqueFile(parent: File, name: String): File {
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val extension = if (dot > 0) name.substring(dot) else ""
        var index = 1
        while (true) {
            val candidate = File(parent, "$base ($index)$extension")
            if (!Files.exists(candidate.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                return candidate
            }
            index++
        }
    }

    private fun deleteRecursively(file: File): Boolean {
        if (file.isDirectory && !Files.isSymbolicLink(file.toPath())) {
            file.listFiles().orEmpty().forEach { deleteRecursively(it) }
        }
        if (file.delete()) return true
        runCatching {
            file.setWritable(true, false)
            file.parentFile?.setWritable(true, false)
        }
        return file.delete()
    }

    private fun notifyChildren(parentDocumentId: String) {
        context?.contentResolver?.notifyChange(
            DocumentsContract.buildChildDocumentsUri(AUTHORITY, parentDocumentId),
            null,
        )
    }

    companion object {
        const val AUTHORITY = "com.zapp.app.documents"
        private const val ROOT_ID = "root"
        private const val MAX_SEARCH_RESULTS = 100
        private const val MAX_LINKS = 40
        private const val MAX_WALK_STEPS = 512

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            DocumentsContract.Root.COLUMN_ROOT_ID,
            DocumentsContract.Root.COLUMN_DOCUMENT_ID,
            DocumentsContract.Root.COLUMN_TITLE,
            DocumentsContract.Root.COLUMN_SUMMARY,
            DocumentsContract.Root.COLUMN_FLAGS,
            DocumentsContract.Root.COLUMN_MIME_TYPES,
            DocumentsContract.Root.COLUMN_ICON,
            DocumentsContract.Root.COLUMN_AVAILABLE_BYTES,
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_FLAGS,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,
        )
    }
}
