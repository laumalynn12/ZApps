package com.zapp.app.hex.ui.editor

import android.content.Context
import com.reandroid.apk.APKLogger
import com.reandroid.apk.ApkModule
import com.reandroid.archive.ByteInputSource
import com.zapp.app.antisplit.ApkSigningHelper
import java.io.File
import java.io.IOException
import java.util.zip.ZipFile

/** Lists and extracts native library entries (ABI folders under lib/) inside an APK. */
object ApkLibScanner {

    data class LibEntry(val path: String, val abi: String, val name: String, val size: Long)

    fun listLibs(apk: File): List<LibEntry> {
        val out = ArrayList<LibEntry>()
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val path = entry.name
                if (!path.startsWith("lib/") || !path.endsWith(".so")) continue
                val parts = path.split('/')
                if (parts.size != 3) continue
                out.add(LibEntry(path, parts[1], parts[2], entry.size))
            }
        }
        return out.sortedWith(compareBy({ it.abi }, { it.name }))
    }

    fun extract(apk: File, entryPath: String, out: File) {
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry(entryPath)
                ?: throw IOException("Library not found in APK: $entryPath")
            zip.getInputStream(entry).use { input ->
                out.outputStream().use { output -> input.copyTo(output) }
            }
        }
    }
}

/** Replaces one lib entry inside an APK with patched bytes, then re-signs. */
object ApkRepacker {

    fun repackReplaceLib(
        context: Context,
        sourceApk: File,
        entryPath: String,
        patchedSo: File,
        outputApk: File,
        keystoreId: String,
        onLog: (String) -> Unit,
    ): String? {
        val workDir = File(context.cacheDir, "hex_repack_${System.currentTimeMillis()}").apply { mkdirs() }
        val unsignedFile = File(workDir, "unsigned.apk")
        try {
            var packageName: String? = null
            val module = ApkModule.loadApkFile(
                object : APKLogger {
                    override fun logMessage(msg: String?) {
                        if (!msg.isNullOrBlank()) onLog(msg)
                    }

                    override fun logError(msg: String?, tr: Throwable?) {
                        val detail = listOfNotNull(msg, tr?.message).joinToString(": ")
                        if (detail.isNotBlank()) onLog(detail)
                    }

                    override fun logVerbose(msg: String?) = Unit
                },
                sourceApk,
            )
            try {
                val manifest = if (module.hasAndroidManifest()) module.androidManifest else null
                packageName = manifest?.packageName
                onLog("Replacing $entryPath ...")
                val soBytes = patchedSo.readBytes()
                module.zipEntryMap.add(ByteInputSource(soBytes, entryPath))
                module.removeDir("META-INF")
                module.setExtractNativeLibs(manifest?.isExtractNativeLibs)
                onLog("Repackaging APK...")
                module.writeApk(unsignedFile)
            } finally {
                module.close()
            }

            outputApk.parentFile?.mkdirs()
            ApkSigningHelper.signApk(
                context = context,
                unsignedFile = unsignedFile,
                outputFile = outputApk,
                keystoreId = keystoreId,
                createdBy = "ZApp Hex Editor",
                onLog = onLog,
            )
            return packageName
        } finally {
            workDir.deleteRecursively()
        }
    }
}
