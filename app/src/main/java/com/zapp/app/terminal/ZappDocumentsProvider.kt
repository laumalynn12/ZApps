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

    override fun onCreate(): Boolean {
        homeDir().mkdirs()
        return true
    }

    override fun queryRoots(projection: Array<String>?): Cursor {
        val home = homeDir().apply { mkdirs() }
        val cursor = MatrixCursor(DEFAULT_ROOT_PROJECTION)
        cursor.newRow().apply {
            add(DocumentsContract.Root.COLUMN_ROOT_ID, ROOT_ID)
            add(DocumentsContract.Root.COLUMN_DOCUMENT_ID, ROOT_ID)
            add(DocumentsContract.Root.COLUMN_TITLE, "ZApp Home")
            add(DocumentsContract.Root.COLUMN_SUMMARY, "Terminal home")
            add(
                DocumentsContract.Root.COLUMN_FLAGS,
                DocumentsContract.Root.FLAG_SUPPORTS_CREATE or
                    DocumentsContract.Root.FLAG_SUPPORTS_SEARCH or
                    DocumentsContract.Root.FLAG_SUPPORTS_IS_CHILD,
            )
            add(DocumentsContract.Root.COLUMN_MIME_TYPES, "*/*")
            add(DocumentsContract.Root.COLUMN_ICON, R.mipmap.ic_launcher)
            add(DocumentsContract.Root.COLUMN_AVAILABLE_BYTES, home.usableSpace)
        }
        return cursor
    }

    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        includeFile(cursor, documentId, resolve(documentId))
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        val parent = resolve(parentDocumentId)
        if (!parent.isDirectory) throw FileNotFoundException(parentDocumentId)
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        val children = parent.listFiles().orEmpty()
            .filter { isInsideHome(it) }
            .sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase() }))
        for (child in children) {
            includeFile(cursor, documentIdFor(child), child)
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
        val file = resolve(documentId)
        if (file.isDirectory) throw FileNotFoundException(documentId)
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.parseMode(mode))
    }

    override fun createDocument(
        parentDocumentId: String,
        mimeType: String,
        displayName: String,
    ): String {
        val parent = resolve(parentDocumentId)
        if (!parent.isDirectory) throw FileNotFoundException(parentDocumentId)
        val name = cleanName(displayName)
        var target = File(parent, name)
        if (Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            target = uniqueFile(parent, name)
        }
        val ok = if (mimeType == DocumentsContract.Document.MIME_TYPE_DIR) {
            target.mkdirs()
        } else {
            target.createNewFile()
        }
        if (!ok) throw FileNotFoundException(displayName)
        notifyChildren(parentDocumentId)
        return documentIdFor(target)
    }

    override fun deleteDocument(documentId: String) {
        if (documentId == ROOT_ID) throw FileNotFoundException(documentId)
        val file = resolve(documentId)
        if (!deleteRecursively(file)) throw FileNotFoundException(documentId)
        notifyChildren(parentIdOf(documentId))
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        if (documentId == ROOT_ID) throw FileNotFoundException(documentId)
        val file = resolve(documentId)
        val parent = file.parentFile ?: throw FileNotFoundException(documentId)
        val target = File(parent, cleanName(displayName))
        if (target != file &&
            Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)
        ) {
            throw IllegalStateException("Already exists: $displayName")
        }
        if (!file.renameTo(target)) throw FileNotFoundException(documentId)
        notifyChildren(parentIdOf(documentId))
        return documentIdFor(target)
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val parent = runCatching { resolve(parentDocumentId).canonicalFile }.getOrNull()
            ?: return false
        val child = runCatching { resolve(documentId).canonicalFile }.getOrNull()
            ?: return false
        return child != parent && child.path.startsWith(parent.path + File.separator)
    }

    override fun getDocumentType(documentId: String): String = mimeTypeOf(resolve(documentId))

    @Deprecated("Deprecated in Java")
    override fun querySearchDocuments(
        rootId: String,
        query: String,
        projection: Array<String>?,
    ): Cursor {
        if (rootId != ROOT_ID) throw FileNotFoundException(rootId)
        val cursor = MatrixCursor(DEFAULT_DOCUMENT_PROJECTION)
        var count = 0
        fun walk(dir: File) {
            if (count >= MAX_SEARCH_RESULTS) return
            for (child in dir.listFiles().orEmpty()) {
                if (count >= MAX_SEARCH_RESULTS) return
                if (!isInsideHome(child)) continue
                if (child.name.contains(query, ignoreCase = true)) {
                    includeFile(cursor, documentIdFor(child), child)
                    count++
                }
                if (child.isDirectory && !Files.isSymbolicLink(child.toPath())) {
                    walk(child)
                }
            }
        }
        walk(homeDir())
        return cursor
    }

    private fun homeDir(): File {
        val ctx = context ?: throw IllegalStateException("No context")
        return ProotConfig.homeDir(ctx)
    }

    private fun resolve(documentId: String): File {
        val home = homeDir().apply { mkdirs() }
        if (documentId == ROOT_ID) return home
        if (!documentId.startsWith("$ROOT_ID/")) throw FileNotFoundException(documentId)
        val relative = documentId.removePrefix("$ROOT_ID/")
        if (relative.isEmpty()) throw FileNotFoundException(documentId)
        val file = File(home, relative)
        if (!isInsideHome(file)) throw FileNotFoundException(documentId)
        if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw FileNotFoundException(documentId)
        }
        return file
    }

    private fun isInsideHome(file: File): Boolean {
        val homePath = homeDir().canonicalPath
        val path = runCatching { file.canonicalPath }.getOrNull() ?: return false
        return path == homePath || path.startsWith(homePath + File.separator)
    }

    private fun documentIdFor(file: File): String {
        val homePath = homeDir().canonicalPath
        val path = file.canonicalPath
        if (path == homePath) return ROOT_ID
        val relative = path.removePrefix(homePath + File.separator)
        return "$ROOT_ID/$relative"
    }

    private fun parentIdOf(documentId: String): String =
        documentId.substringBeforeLast('/', ROOT_ID)

    private fun includeFile(cursor: MatrixCursor, documentId: String, file: File) {
        val isRoot = documentId == ROOT_ID
        val flags = when {
            file.isDirectory -> DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE or
                if (isRoot) 0 else {
                    DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                        DocumentsContract.Document.FLAG_SUPPORTS_RENAME
                }
            else -> DocumentsContract.Document.FLAG_SUPPORTS_WRITE or
                DocumentsContract.Document.FLAG_SUPPORTS_DELETE or
                DocumentsContract.Document.FLAG_SUPPORTS_RENAME
        }
        cursor.newRow().apply {
            add(DocumentsContract.Document.COLUMN_DOCUMENT_ID, documentId)
            add(
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                if (isRoot) "home" else file.name,
            )
            add(DocumentsContract.Document.COLUMN_MIME_TYPE, mimeTypeOf(file))
            add(DocumentsContract.Document.COLUMN_FLAGS, flags)
            add(
                DocumentsContract.Document.COLUMN_SIZE,
                if (file.isDirectory) null else file.length(),
            )
            add(DocumentsContract.Document.COLUMN_LAST_MODIFIED, file.lastModified())
        }
    }

    private fun mimeTypeOf(file: File): String {
        if (file.isDirectory) return DocumentsContract.Document.MIME_TYPE_DIR
        val extension = file.extension.lowercase()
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
        private const val ROOT_ID = "home"
        private const val MAX_SEARCH_RESULTS = 100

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
