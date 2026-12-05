package com.zapp.app.antisplit

import android.content.Context
import com.android.apksig.ApkSigner
import com.reandroid.apk.APKLogger
import com.reandroid.apk.ApkBundle
import com.reandroid.apk.ApkModule
import com.reandroid.archive.ArchiveFile
import com.reandroid.archive.ByteInputSource
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile

interface AntiSplitCallback {
    fun onLog(level: Int, message: String)
}

// Merges split APK archives (.apks/.apkm/.xapk) into a standalone APK and signs it.
object AntiSplitEngine {

    const val LEVEL_INFO = 0
    const val LEVEL_WARN = 1
    const val LEVEL_ERROR = 2
    const val LEVEL_DONE = 3
    const val LEVEL_OUT = 4

    fun listApkEntries(archiveFile: File): List<String> {
        val entries = ArrayList<String>()
        ZipFile(archiveFile).use { zip ->
            val enumeration = zip.entries()
            while (enumeration.hasMoreElements()) {
                val entry = enumeration.nextElement()
                if (!entry.isDirectory && entry.name.endsWith(".apk", ignoreCase = true)) {
                    entries.add(entry.name)
                }
            }
        }
        return SplitSelector.sortEntries(entries)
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
            callback.onLog(LEVEL_INFO, "Extracting ${selectedEntries.size} split(s) (${options.threads} threads)...")
            extractSelectedSplits(archiveFile, selectedEntries, extractDir, options, cancel, callback)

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
                        // Keep console log concise; skip verbose chatter.
                    }
                })
                bundle.loadApkDirectory(extractDir, true)
                checkCancelled(cancel)

                callback.onLog(LEVEL_INFO, "Merging ${bundle.countModules()} module(s)...")
                val merged = bundle.mergeModules(false)
                try {
                    applyCustomizations(merged, options, callback)
                    checkCancelled(cancel)

                    merged.refreshTable()
                    merged.refreshManifest()
                    if (!options.keepBrokenResources && merged.hasTableBlock()) {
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
            if (options.signatureMode == AntiSplitConfig.SignatureMode.NONE) {
                callback.onLog(LEVEL_WARN, "Signing skipped (Don't sign).")
                unsignedFile.copyTo(outputFile, overwrite = true)
            } else {
                signMergedApk(context, unsignedFile, outputFile, options, callback)
            }

            callback.onLog(LEVEL_OUT, "Out: ${outputFile.absolutePath}")
            callback.onLog(LEVEL_DONE, "Task Completed!")
        } finally {
            workDir.deleteRecursively()
        }
    }

    private fun extractSelectedSplits(
        archiveFile: File,
        selectedEntries: Set<String>,
        extractDir: File,
        options: AntiSplitConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ) {
        ArchiveFile(archiveFile).use { archive ->
            val sources = archive.inputSources.filter { it.name in selectedEntries }
            if (sources.isEmpty()) {
                throw IOException("No matching APK modules selected.")
            }

            val targets = ArrayList<Pair<com.reandroid.archive.InputSource, File>>(sources.size)
            val usedNames = HashSet<String>()
            val extractCanon = extractDir.canonicalFile

            for (source in sources) {
                val relativePath = if (options.keepFolderStructure) {
                    source.name.trimStart('/')
                } else {
                    uniqueFlatName(source.name.substringAfterLast('/'), usedNames)
                }
                val target = File(extractDir, relativePath).canonicalFile
                if (!target.path.startsWith(extractCanon.path + File.separator)) {
                    throw IOException("Blocked unsafe archive entry: ${source.name}")
                }
                targets.add(source to target)
            }

            val threadCount = options.threads.coerceIn(1, targets.size)
            if (threadCount <= 1) {
                for ((source, target) in targets) {
                    checkCancelled(cancel)
                    copyEntry(source, target, callback)
                }
                return
            }

            val pool = Executors.newFixedThreadPool(threadCount)
            try {
                val tasks = targets.map { (source, target) ->
                    Callable {
                        checkCancelled(cancel)
                        copyEntry(source, target, callback)
                    }
                }
                for (future in pool.invokeAll(tasks)) {
                    future.get()
                }
            } finally {
                pool.shutdownNow()
            }
        }
    }

    private fun copyEntry(
        source: com.reandroid.archive.InputSource,
        target: File,
        callback: AntiSplitCallback
    ) {
        target.parentFile?.mkdirs()
        source.openStream().use { input ->
            FileOutputStream(target).use { output ->
                input.copyTo(output)
            }
        }
        callback.onLog(LEVEL_INFO, "Extracted: ${source.name}")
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

    private fun applyCustomizations(
        merged: ApkModule,
        options: AntiSplitConfig.Options,
        callback: AntiSplitCallback
    ) {
        if (!merged.hasAndroidManifest()) return
        val manifest = merged.androidManifest

        if (options.setApkDebuggable) {
            manifest.setDebuggable(true)
            callback.onLog(LEVEL_INFO, "Set android:debuggable=true")
        }

        if (options.removeProperty) {
            val app = manifest.applicationElement
            if (app != null) {
                val props = ArrayList<ResXmlElement>()
                val iterator = app.getElements { it.equalsName("property") }
                while (iterator.hasNext()) {
                    props.add(iterator.next())
                }
                for (prop in props) {
                    prop.removeSelf()
                }
                if (props.isNotEmpty()) {
                    callback.onLog(LEVEL_INFO, "Removed ${props.size} <property> element(s)")
                }
            }
        }

        if (options.addNetworkSecurityConfig) {
            injectNetworkSecurityConfig(merged, callback)
        }
    }

    private fun injectNetworkSecurityConfig(merged: ApkModule, callback: AntiSplitCallback) {
        if (!merged.hasTableBlock()) {
            callback.onLog(LEVEL_WARN, "Skipped network security config: missing resources.arsc")
            return
        }
        val pkg = merged.tableBlock.pickOne() ?: return
        val xmlPath = "res/xml/network_security_config.xml"
        val entry = pkg.getOrCreate("", "xml", "network_security_config")
        entry.setValueAsString(xmlPath)

        val doc = ResXmlDocument()
        val root = doc.documentElement
        root.name = "network-security-config"
        val baseConfig = root.newElement("base-config")
        baseConfig.newAttribute("cleartextTrafficPermitted", 0).setValueAsBoolean(true)
        val trustAnchors = baseConfig.newElement("trust-anchors")
        trustAnchors.newElement("certificates").newAttribute("src", 0).setValueAsString("system")
        trustAnchors.newElement("certificates").newAttribute("src", 0).setValueAsString("user")
        doc.refresh()

        merged.zipEntryMap.add(ByteInputSource(doc.bytes, xmlPath))
        val app = merged.androidManifest.orCreateApplicationElement
        val attr = app.getOrCreateAndroidAttribute(
            "networkSecurityConfig",
            android.R.attr.networkSecurityConfig
        )
        attr.valueType = ValueType.REFERENCE
        attr.data = entry.resourceId
        callback.onLog(LEVEL_INFO, "Added networkSecurityConfig (system + user CAs)")
    }

    private fun signMergedApk(
        context: Context,
        unsignedFile: File,
        outputFile: File,
        options: AntiSplitConfig.Options,
        callback: AntiSplitCallback
    ) {
        var v1 = options.signV1
        var v2 = options.signV2
        val v3 = options.signV3
        val v4 = options.signV4
        if (!v1 && !v2 && !v3 && !v4) {
            v2 = true
            callback.onLog(LEVEL_WARN, "No signature scheme checked; defaulting to v2.")
        }
        if (v4 && !v2 && !v3) {
            v2 = true
            callback.onLog(LEVEL_WARN, "Signature v4 requires v2 or v3; enabling v2.")
        }

        val (privateKey, certs) = loadSigningCredentials(context, options)
        callback.onLog(
            LEVEL_INFO,
            "Signing APK (v1=$v1, v2=$v2, v3=$v3, v4=$v4)..."
        )

        val signerConfig = ApkSigner.SignerConfig.Builder("CERT", privateKey, certs).build()
        val builder = ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedFile)
            .setOutputApk(outputFile)
            .setCreatedBy("ZApp AntiSplit")
            .setV1SigningEnabled(v1)
            .setV2SigningEnabled(v2)
            .setV3SigningEnabled(v3)

        if (v4) {
            val idsigFile = File(outputFile.parentFile, "${outputFile.name}.idsig")
            builder.setV4SigningEnabled(true)
                .setV4ErrorReportingEnabled(true)
                .setV4SignatureOutputFile(idsigFile)
        }
        builder.build().sign()
    }

    private fun loadSigningCredentials(
        context: Context,
        options: AntiSplitConfig.Options
    ): Pair<PrivateKey, List<X509Certificate>> {
        if (options.signatureMode == AntiSplitConfig.SignatureMode.TESTKEY) {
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
        val ks = loadAnyKeystore(ksFile, storePass)
        val alias = options.customKeyAlias.trim().ifEmpty {
            if (ks.aliases().hasMoreElements()) ks.aliases().nextElement()
            else throw IOException("Keystore contains no key aliases.")
        }
        val keyPass = if (options.customKeyPass.isEmpty()) storePass else options.customKeyPass.toCharArray()
        return extractKeyAndCerts(ks, alias, keyPass)
    }

    private fun loadAnyKeystore(file: File, password: CharArray): KeyStore {
        val types = listOf("PKCS12", "JKS", "BKS")
        var lastError: Exception? = null
        for (type in types) {
            try {
                val ks = KeyStore.getInstance(type)
                FileInputStream(file).use { ks.load(it, password) }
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
