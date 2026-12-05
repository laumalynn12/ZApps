package com.zapp.app.antisplit

import android.content.Context
import android.os.Environment
import com.android.apksig.ApkSigner
import com.reandroid.apk.APKLogger
import com.reandroid.apk.ApkBundle
import com.reandroid.apk.ApkModule
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile

interface AntiSplitCallback {
    fun onLog(level: Int, message: String)
}

data class SplitEntryInfo(val name: String, val sizeBytes: Long)

// Merges split APK archives (.apks/.apkm/.xapk) into a standalone APK and signs it.
object AntiSplitEngine {

    const val LEVEL_INFO = 0
    const val LEVEL_WARN = 1
    const val LEVEL_ERROR = 2
    const val LEVEL_DONE = 3
    const val LEVEL_OUT = 4

    fun listApkEntries(archiveFile: File): List<SplitEntryInfo> {
        val sizes = HashMap<String, Long>()
        ZipFile(archiveFile).use { zip ->
            val enumeration = zip.entries()
            while (enumeration.hasMoreElements()) {
                val entry = enumeration.nextElement()
                if (!entry.isDirectory && entry.name.endsWith(".apk", ignoreCase = true)) {
                    sizes[entry.name] = entry.size.coerceAtLeast(0L)
                }
            }
        }
        return SplitSelector.sortEntries(sizes.keys.toList()).map { SplitEntryInfo(it, sizes[it] ?: 0L) }
    }

    fun merge(
        context: Context,
        archiveFile: File,
        selectedEntries: Set<String>,
        outputFile: File,
        options: AntiSplitConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ) {
        val workDir = File(context.cacheDir, "antisplit_${System.currentTimeMillis()}")
        val extractDir = File(workDir, "splits")
        extractDir.mkdirs()

        try {
            checkCancelled(cancel)
            callback.onLog(
                LEVEL_INFO,
                "Source: ${archiveFile.name} (${SplitSelector.formatSize(archiveFile.length())})"
            )
            callback.onLog(LEVEL_INFO, "Extracting ${selectedEntries.size} split module(s)...")
            extractSelectedEntries(archiveFile, selectedEntries, extractDir, options, cancel, callback)

            checkCancelled(cancel)
            callback.onLog(LEVEL_INFO, "Loading APK modules...")
            val unsignedFile = File(workDir, "merged_unsigned.apk")

            ApkBundle().use { bundle ->
                bundle.setAPKLogger(object : APKLogger {
                    override fun logMessage(msg: String?) {
                        if (!msg.isNullOrBlank()) callback.onLog(LEVEL_INFO, msg)
                    }

                    override fun logError(msg: String?, tr: Throwable?) {
                        val detail = listOfNotNull(msg, tr?.message).joinToString(": ")
                        if (detail.isNotBlank()) callback.onLog(LEVEL_ERROR, detail)
                    }

                    override fun logVerbose(msg: String?) {
                        // Keep console output concise.
                    }
                })
                bundle.loadApkDirectory(extractDir, true)
                checkCancelled(cancel)

                logPackageSummary(bundle, callback)
                callback.onLog(LEVEL_INFO, "Merging ${bundle.countModules()} module(s)...")
                val merged = bundle.mergeModules(false)
                try {
                    applyPackagingOptions(merged, options, callback)
                    checkCancelled(cancel)

                    merged.refreshTable()
                    merged.refreshManifest()
                    if (merged.hasTableBlock()) {
                        merged.validateResourcesDir()
                    }
                    checkCancelled(cancel)

                    callback.onLog(LEVEL_INFO, "Writing merged APK...")
                    merged.writeApk(unsignedFile)
                } finally {
                    merged.close()
                }
            }

            checkCancelled(cancel)
            outputFile.parentFile?.mkdirs()
            if (!options.signApk) {
                callback.onLog(LEVEL_WARN, "Signing disabled; saving unsigned APK.")
                unsignedFile.copyTo(outputFile, overwrite = true)
            } else {
                signMergedApk(context, unsignedFile, outputFile, options, callback)
            }

            callback.onLog(
                LEVEL_INFO,
                "Output size: ${SplitSelector.formatSize(outputFile.length())}"
            )
            callback.onLog(LEVEL_OUT, "Out: ${outputFile.absolutePath}")
            callback.onLog(LEVEL_DONE, "Task Completed!")
        } finally {
            workDir.deleteRecursively()
        }
    }

    // Sequential ZipFile reads avoid FileChannel race conditions across threads.
    private fun extractSelectedEntries(
        archiveFile: File,
        selectedEntries: Set<String>,
        extractDir: File,
        options: AntiSplitConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ) {
        val usedNames = HashSet<String>()
        val extractCanon = extractDir.canonicalFile
        var extractedCount = 0

        ZipFile(archiveFile).use { zip ->
            val enumeration = zip.entries()
            while (enumeration.hasMoreElements()) {
                checkCancelled(cancel)
                val entry = enumeration.nextElement()
                if (entry.isDirectory) continue

                val name = entry.name
                if (name in selectedEntries) {
                    val fileName = uniqueFlatName(name.substringAfterLast('/'), usedNames)
                    val target = File(extractDir, fileName).canonicalFile
                    if (!target.path.startsWith(extractCanon.path + File.separator)) {
                        throw IOException("Blocked unsafe archive entry: $name")
                    }
                    zip.getInputStream(entry).use { input ->
                        FileOutputStream(target).use { output -> input.copyTo(output) }
                    }
                    extractedCount++
                    callback.onLog(LEVEL_INFO, "Extracted: $name")
                } else if (options.copyObb && name.endsWith(".obb", ignoreCase = true)) {
                    copyObbEntry(zip, entry, callback)
                }
            }
        }

        if (extractedCount == 0) {
            throw IOException("No matching APK modules selected.")
        }
    }

    private fun copyObbEntry(
        zip: ZipFile,
        entry: java.util.zip.ZipEntry,
        callback: AntiSplitCallback
    ) {
        val marker = "Android/obb/"
        val idx = entry.name.indexOf(marker, ignoreCase = true)
        val rel = if (idx >= 0) entry.name.substring(idx + marker.length) else entry.name.substringAfterLast('/')
        val obbRoot = File(Environment.getExternalStorageDirectory(), "Android/obb").canonicalFile
        val target = File(obbRoot, rel).canonicalFile
        if (!target.path.startsWith(obbRoot.path + File.separator)) return
        target.parentFile?.mkdirs()
        zip.getInputStream(entry).use { input ->
            FileOutputStream(target).use { output -> input.copyTo(output) }
        }
        callback.onLog(LEVEL_INFO, "Copied OBB: $rel")
    }

    private fun logPackageSummary(bundle: ApkBundle, callback: AntiSplitCallback) {
        val base = bundle.baseModule ?: return
        if (!base.hasAndroidManifest()) return
        val manifest = base.androidManifest
        val pkg = manifest.packageName ?: "unknown"
        val verName = manifest.versionName ?: "?"
        val verCode = manifest.versionCode ?: 0
        callback.onLog(LEVEL_INFO, "Package: $pkg v$verName ($verCode)")
    }

    private fun applyPackagingOptions(
        merged: ApkModule,
        options: AntiSplitConfig.Options,
        callback: AntiSplitCallback
    ) {
        if (options.cleanMeta) {
            merged.removeDir("META-INF")
        }
        if (!merged.hasAndroidManifest()) return
        val manifest = merged.androidManifest
        when (options.nativeLibsMode) {
            AntiSplitConfig.NativeLibsMode.ORIGINAL -> {
                merged.setExtractNativeLibs(manifest.isExtractNativeLibs)
            }
            AntiSplitConfig.NativeLibsMode.UNCOMPRESSED -> {
                merged.setExtractNativeLibs(false)
                callback.onLog(LEVEL_INFO, "Native libs: uncompressed (extractNativeLibs=false)")
            }
            AntiSplitConfig.NativeLibsMode.COMPRESSED -> {
                merged.setExtractNativeLibs(true)
                callback.onLog(LEVEL_INFO, "Native libs: compressed (extractNativeLibs=true)")
            }
        }
    }

    private fun uniqueFlatName(baseName: String, used: MutableSet<String>): String {
        if (used.add(baseName)) return baseName
        val stem = baseName.removeSuffix(".apk")
        var idx = 2
        while (true) {
            val candidate = "${stem}_$idx.apk"
            if (used.add(candidate)) return candidate
            idx++
        }
    }

    private fun signMergedApk(
        context: Context,
        unsignedFile: File,
        outputFile: File,
        options: AntiSplitConfig.Options,
        callback: AntiSplitCallback
    ) {
        val (privateKey, certs) = loadSigningCredentials(context, options)
        callback.onLog(LEVEL_INFO, "Signing APK (v1 + v2 + v3)...")

        val signerConfig = ApkSigner.SignerConfig.Builder("CERT", privateKey, certs).build()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedFile)
            .setOutputApk(outputFile)
            .setCreatedBy("ZApp AntiSplit")
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }

    private fun loadSigningCredentials(
        context: Context,
        options: AntiSplitConfig.Options
    ): Pair<PrivateKey, List<X509Certificate>> {
        if (options.keySource == AntiSplitConfig.KeySource.BUILTIN) {
            context.assets.open("testkey.p12").use { stream ->
                val ks = KeyStore.getInstance("PKCS12")
                val pass = "android".toCharArray()
                ks.load(stream, pass)
                return extractKeyAndCerts(ks, "testkey", pass)
            }
        }

        val path = options.customKeystorePath.trim()
        if (path.isEmpty()) throw IOException("Custom keystore path is empty.")
        val ksFile = File(path)
        if (!ksFile.canRead()) throw IOException("Cannot read keystore: $path")

        val storePass = options.customKeystorePass.toCharArray()
        val keyPass = if (options.customKeyPass.isEmpty()) storePass else options.customKeyPass.toCharArray()
        val rawBytes = ksFile.readBytes()
        if (JksLoader.isJks(rawBytes)) {
            return JksLoader.load(rawBytes, options.customKeyAlias, storePass, keyPass)
        }

        val ks = loadAnyKeystore(rawBytes, storePass)
        val alias = options.customKeyAlias.trim().ifEmpty {
            if (ks.aliases().hasMoreElements()) ks.aliases().nextElement()
            else throw IOException("Keystore contains no key aliases.")
        }
        return extractKeyAndCerts(ks, alias, keyPass)
    }

    private fun loadAnyKeystore(bytes: ByteArray, password: CharArray): KeyStore {
        val types = listOf("PKCS12", "BKS", "JKS")
        var lastError: Exception? = null
        for (type in types) {
            try {
                val ks = KeyStore.getInstance(type)
                bytes.inputStream().use { ks.load(it, password) }
                return ks
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw IOException("Failed to open keystore (${lastError?.message})")
    }

    private fun extractKeyAndCerts(
        ks: KeyStore,
        alias: String,
        keyPass: CharArray
    ): Pair<PrivateKey, List<X509Certificate>> {
        val key = ks.getKey(alias, keyPass) as? PrivateKey
            ?: throw IOException("Private key not found for alias: $alias")
        val chain = ks.getCertificateChain(alias)
            ?.mapNotNull { it as? X509Certificate }
            ?.takeIf { it.isNotEmpty() }
            ?: listOf(
                ks.getCertificate(alias) as? X509Certificate
                    ?: throw IOException("Certificate not found for alias: $alias")
            )
        return key to chain
    }

    private fun checkCancelled(cancel: AtomicBoolean) {
        if (cancel.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("Task cancelled.")
        }
    }
}
