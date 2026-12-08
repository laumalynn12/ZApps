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

class ZappDocumentsProvider : DocumentsProvider() {

    private data class DocRoot(
        val id: String,
        val title: String,
        val summary: String,
        val dir: File,
    )

    private class Resolved(
        val root: DocRoot,
        val documentId: String,
        val parts: List<String>,
        val file: File,
        val target: File?,
    )

    override fun onCreate(): Boolean {
        context?.let { ProotConfig.ensureHomeDir(it) }
        return true
    }

    override fun queryRoots(projection: Array<String>?): Cursor {
        val cursor = MatrixCursor(DEFAULT_ROOT_PROJECTION)
        for (root in roots()) {
            cursor.newRow().apply {
                add(DocumentsContract.Root.COLUMN_ROOT_ID, root.id)
                add(DocumentsContract.Root.COLUMN_DOCUMENT_ID, root.id)
                add(DocumentsContract.Root.COLUMN_TITLE, root.title)
                add(DocumentsContract.Root.COLUMN_SUMMARY, root.summary)
                add(
                    DocumentsContract.Root.COLUMN_FLAGS,
                    DocumentsContract.Root.FLAG_SUPPORTS_CREATE or
                        DocumentsContract.Root.FLAG_SUPPORTS_SEARCH or
                        DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD,
                )
                add(DocumentsContract.Root.COLUMN_MIME_TYPES, "*/*")
                add(DocumentsContract.Root.COLUMN_ICON, R.mipmap.ic_launcher)
                add(DocumentsContract.Root.COLUMN_AVAILABLE_BYTES, root.dir.usableSpace)
            }
        }
        return cursor
    }

    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        val resolved = resolve(documentId)
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        includeFile(cursor, resolved)
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        val parent = resolve(parentDocumentId)
        val parentDir = parent.target?.takeIf { it.isDirectory }
            ?: throw FileNotFoundException(parentDocumentId)
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        val children = parentDir.listFiles().orEmpty()
            .map { child -> child to childTarget(parent.root, child) }
            .sortedWith(
                compareBy({ it.second?.isDirectory != true }, { it.first.name.lowercase() })
            )
        for ((child, target) in children) {
            val childId = "$parentDocumentId/${child.name}"
            includeFile(
                cursor,
                Resolved(parent.root, childId, parent.parts + child.name, child, target),
            )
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
        val target = resolve(documentId).target ?: throw FileNotFoundException(documentId)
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
        if (resolved.parts.isEmpty()) throw FileNotFoundException(documentId)
        if (!deleteRecursively(resolved.file)) throw FileNotFoundException(documentId)
        notifyChildren(parentIdOf(documentId))
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val resolved = resolve(documentId)
        if (resolved.parts.isEmpty()) throw FileNotFoundException(documentId)
        val parent = resolved.file.parentFile ?: throw FileNotFoundException(documentId)
        val target = File(parent, cleanName(displayName))
        if (target != resolved.file &&
            Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)
        ) {
            throw IllegalStateException("Already exists: $displayName")
        }
        if (!resolved.file.renameTo(target)) {
            runCatching { parent.setWritable(true, false) }
            if (!resolved.file.renameTo(target)) throw FileNotFoundException(documentId)
        }
        notifyChildren(parentIdOf(documentId))
        return "${parentIdOf(documentId)}/${target.name}"
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val parent = runCatching { parse(parentDocumentId) }.getOrNull() ?: return false
        val child = runCatching { parse(documentId) }.getOrNull() ?: return false
        if (parent.first.id != child.first.id) return false
        if (child.second.size <= parent.second.size) return false
        return child.second.subList(0, parent.second.size) == parent.second
    }

    override fun getDocumentType(documentId: String): String = mimeTypeOf(resolve(documentId))

    @Deprecated("Deprecated in Java")
    override fun querySearchDocuments(
        rootId: String,
        query: String,
        projection: Array<String>?,
    ): Cursor {
        val root = rootForId(rootId) ?: throw FileNotFoundException(rootId)
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        val rootPath = root.dir.canonicalPath
        var count = 0
        fun walk(dir: File) {
            if (count >= MAX_SEARCH_RESULTS) return
            for (child in dir.listFiles().orEmpty()) {
                if (count >= MAX_SEARCH_RESULTS) return
                val relative = child.path.removePrefix(rootPath + File.separator)
                val childId = "${root.id}/$relative"
                if (child.name.contains(query, ignoreCase = true)) {
                    includeFile(
                        cursor,
                        Resolved(
                            root, childId, relative.split('/'), child,
                            childTarget(root, child),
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
        return cursor
    }

    private fun roots(): List<DocRoot> {
        val ctx = context ?: throw IllegalStateException("No context")
        ProotConfig.migrateSharedHomeToActiveDistro(ctx)
        val roots = mutableListOf(homeRoot())
        for (distro in DistroCatalogue.all) {
            if (ProotConfig.isInstalled(ctx, distro)) roots += distroRoot(distro)
        }
        return roots
    }

    private fun homeRoot(): DocRoot {
        val ctx = context ?: throw IllegalStateException("No context")
        return DocRoot(
            HOME_ROOT_ID, "ZApp Home", "Terminal home",
            ProotConfig.ensureHomeDir(ctx),
        )
    }

    private fun distroRoot(distro: Distro): DocRoot {
        val ctx = context ?: throw IllegalStateException("No context")
        return DocRoot(
            "$DISTRO_ROOT_PREFIX${distro.id}",
            "${distro.name} ${distro.version}",
            "Rootfs",
            ProotConfig.rootfsDir(ctx, distro),
        )
    }

    private fun rootForId(rootId: String): DocRoot? {
        val ctx = context ?: return null
        ProotConfig.migrateSharedHomeToActiveDistro(ctx)
        if (rootId == HOME_ROOT_ID) return homeRoot()
        if (!rootId.startsWith(DISTRO_ROOT_PREFIX)) return null
        val distro = DistroCatalogue.byId(rootId.removePrefix(DISTRO_ROOT_PREFIX))
            ?: return null
        if (!ProotConfig.isInstalled(ctx, distro)) return null
        return distroRoot(distro)
    }

    private fun parse(documentId: String): Pair<DocRoot, List<String>> {
        val rootId = documentId.substringBefore('/')
        val root = rootForId(rootId) ?: throw FileNotFoundException(documentId)
        if (documentId == rootId) return root to emptyList()
        val parts = documentId.removePrefix("$rootId/").split('/')
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) {
            throw FileNotFoundException(documentId)
        }
        return root to parts
    }

    private fun resolve(documentId: String): Resolved {
        val (root, parts) = parse(documentId)
        if (parts.isEmpty()) {
            val dir = root.dir.canonicalFile
            return Resolved(root, documentId, parts, dir, dir)
        }
        val file = walk(root, parts, followFinal = false)
            ?: throw FileNotFoundException(documentId)
        val target = walk(root, parts, followFinal = true)
        return Resolved(root, documentId, parts, file, target)
    }

    // Links resolve inside the root, never to host paths.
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
        val isRoot = resolved.parts.isEmpty()
        val isDir = resolved.target?.isDirectory == true
        val flags = when {
            isDir -> DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE or
                if (isRoot) 0 else {
                    DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                        DocumentsContract.Document.FLAG_SUPPORTS_RENAME
                }
            resolved.target != null -> DocumentsContract.Document.FLAG_SUPPORTS_WRITE or
                DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
            else -> DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
        }
        val modified = runCatching {
            Files.getLastModifiedTime(resolved.file.toPath(), LinkOption.NOFOLLOW_LINKS)
                .toMillis()
        }.getOrDefault(0L)
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, resolved.documentId)
            add(
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                if (isRoot) resolved.root.title else resolved.file.name,
            )
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, mimeTypeOf(resolved))
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(
                DocumentsContract.Document.COLUMN_SIZE,
                when {
                    isDir -> null
                    resolved.target != null -> resolved.target.length()
                    else -> 0L
                },
            )
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, modified)
        }
    }

    private fun mimeTypeOf(resolved: Resolved): String {
        if (resolved.target?.isDirectory == true) {
            return DocumentsContract.Document.MIME_TYPE_DIR
        }
        val extension = resolved.file.extension.lowercase()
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
        private const val HOME_ROOT_ID = "home"
        private const val DISTRO_ROOT_PREFIX = "distro:"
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
