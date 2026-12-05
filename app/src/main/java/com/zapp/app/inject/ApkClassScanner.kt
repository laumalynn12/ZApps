package com.zapp.app.inject

import android.content.Context
import android.net.Uri
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class EntryClassCandidate(
    val className: String,
    val badge: String,
    val rank: Int
)

data class ApkScanResult(
    val packageName: String?,
    val entries: List<EntryClassCandidate>
)

// Lightweight manifest + DEX class scanner; avoids unpacking resources/assets or decoding opcodes.
object ApkClassScanner {

    private const val ATTR_ANDROID_NAME = 0x01010003
    private val DEX_NAME_REGEX = Regex("^classes\\d*\\.dex$")
    private val BUNDLE_PARAMS = listOf("Landroid/os/Bundle;")

    private val NOISE_PREFIXES = arrayOf(
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lkotlinx/",
        "Ldalvik/",
        "Lsun/",
        "Landroidx/",
        "Landroid/support/",
        "Landroid/arch/",
        "Lcom/android/",
        "Lcom/google/android/",
        "Lcom/google/gson/",
        "Lorg/apache/",
        "Lorg/jetbrains/"
    )

    @Volatile
    private var cachedKey: String? = null

    @Volatile
    private var cachedResult: ApkScanResult? = null

    fun scanFromUriOrPath(
        context: Context,
        typedPath: String,
        uri: Uri?,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): ApkScanResult {
        if (typedPath.isNotEmpty()) {
            val file = File(typedPath)
            if (file.isFile && file.canRead()) {
                val key = "file:${file.absolutePath}:${file.length()}:${file.lastModified()}"
                cachedResult?.takeIf { cachedKey == key }?.let { return it }
                val scanned = scanApkFile(file, cancel)
                if (!cancel.get()) {
                    cachedKey = key
                    cachedResult = scanned
                }
                return scanned
            }
        }

        val safeUri = uri ?: throw IllegalArgumentException("Please select a target APK first.")
        val key = "uri:$safeUri"
        cachedResult?.takeIf { cachedKey == key }?.let { return it }

        val scanned = context.contentResolver.openInputStream(safeUri)?.use { stream ->
            scanApkStream(stream, cancel)
        } ?: throw IllegalStateException("Unable to open target APK.")

        if (!cancel.get()) {
            cachedKey = key
            cachedResult = scanned
        }
        return scanned
    }

    fun scanApkFile(apkFile: File, cancel: AtomicBoolean = AtomicBoolean(false)): ApkScanResult {
        var manifestBytes: ByteArray? = null
        val dexEntries = ArrayList<Pair<String, ByteArray>>()

        ZipFile(apkFile).use { zip ->
            val manifestEntry = zip.getEntry("AndroidManifest.xml")
            if (manifestEntry != null) {
                zip.getInputStream(manifestEntry).use { manifestBytes = it.readBytes() }
            }

            val enumEntries = zip.entries()
            while (enumEntries.hasMoreElements()) {
                checkCancelled(cancel)
                val entry = enumEntries.nextElement()
                if (!entry.isDirectory && DEX_NAME_REGEX.matches(entry.name)) {
                    zip.getInputStream(entry).use { input ->
                        dexEntries.add(entry.name to input.readBytes())
                    }
                }
            }
        }

        dexEntries.sortBy { it.first }
        return buildResult(manifestBytes, dexEntries.map { it.second }, cancel)
    }

    fun scanApkStream(input: InputStream, cancel: AtomicBoolean = AtomicBoolean(false)): ApkScanResult {
        var manifestBytes: ByteArray? = null
        val dexEntries = ArrayList<Pair<String, ByteArray>>()

        ZipInputStream(BufferedInputStream(input, 64 * 1024)).use { zin ->
            while (true) {
                checkCancelled(cancel)
                val entry = zin.nextEntry ?: break
                val name = entry.name
                if (!entry.isDirectory) {
                    when {
                        name == "AndroidManifest.xml" -> manifestBytes = readZipEntryBytes(zin)
                        DEX_NAME_REGEX.matches(name) -> dexEntries.add(name to readZipEntryBytes(zin))
                    }
                }
                zin.closeEntry()
            }
        }

        dexEntries.sortBy { it.first }
        return buildResult(manifestBytes, dexEntries.map { it.second }, cancel)
    }

    fun filterEntries(
        entries: List<EntryClassCandidate>,
        query: String,
        maxResults: Int = 250
    ): Pair<List<EntryClassCandidate>, Int> {
        val needle = query.trim().lowercase()
        val matched = if (needle.isEmpty()) {
            entries
        } else {
            entries.filter {
                it.className.lowercase().contains(needle) ||
                    it.badge.lowercase().contains(needle)
            }
        }
        val clipped = if (matched.size > maxResults) matched.subList(0, maxResults) else matched
        return clipped to matched.size
    }

    internal fun buildResult(
        manifestBytes: ByteArray?,
        dexBuffers: List<ByteArray>,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): ApkScanResult {
        val seen = HashSet<String>(512)
        val out = ArrayList<EntryClassCandidate>(256)
        var packageName: String? = null

        if (manifestBytes != null) {
            try {
                val manifest = AndroidManifestBlock.load(ByteArrayInputStream(manifestBytes))
                packageName = manifest.packageName?.takeIf { it.isNotBlank() }

                manifest.mainActivityClassName?.takeIf { it.isNotBlank() }?.let { raw ->
                    val name = resolveFqcn(raw, packageName)
                    if (seen.add(name)) {
                        out.add(EntryClassCandidate(name, "MainActivity", rank = 0))
                    }
                }

                manifest.applicationClassName?.takeIf { it.isNotBlank() }?.let { raw ->
                    val name = resolveFqcn(raw, packageName)
                    if (seen.add(name)) {
                        out.add(EntryClassCandidate(name, "Application", rank = 1))
                    }
                }

                val activities = manifest.getActivities(true)
                while (activities.hasNext()) {
                    checkCancelled(cancel)
                    val el = activities.next()
                    val attr = el.searchAttributeByResourceId(ATTR_ANDROID_NAME) ?: continue
                    val raw = attr.valueAsString?.takeIf { it.isNotBlank() } ?: continue
                    val name = resolveFqcn(raw, packageName)
                    if (seen.add(name)) {
                        out.add(EntryClassCandidate(name, "Activity", rank = 2))
                    }
                }
            } catch (_: Exception) {
                // Continue with DEX scan if manifest is obfuscated or malformed.
            }
        }

        val appPrefix = packageName?.let { "$it." }
        for (dexBytes in dexBuffers) {
            checkCancelled(cancel)
            scanDexBytes(dexBytes, appPrefix, seen, out, cancel)
        }

        out.sortWith(compareBy<EntryClassCandidate> { it.rank }.thenBy { it.className })
        return ApkScanResult(packageName = packageName, entries = out)
    }

    private fun scanDexBytes(
        dexBytes: ByteArray,
        appPrefix: String?,
        seen: MutableSet<String>,
        out: MutableList<EntryClassCandidate>,
        cancel: AtomicBoolean
    ) {
        val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
        var count = 0
        for (cls in dex.classes) {
            if ((++count and 0xFF) == 0) checkCancelled(cancel)
            val desc = cls.type
            if (isNoiseDescriptor(desc)) continue
            val fqcn = descriptorToFqcn(desc)
            if (fqcn in seen) continue
            if (!hasOnCreateSignature(cls)) continue

            seen.add(fqcn)
            val isAppOwned = appPrefix != null && fqcn.startsWith(appPrefix)
            out.add(
                EntryClassCandidate(
                    className = fqcn,
                    badge = if (isAppOwned) "App onCreate" else "DEX onCreate",
                    rank = if (isAppOwned) 3 else 4
                )
            )
        }
    }

    private fun hasOnCreateSignature(cls: ClassDef): Boolean {
        for (method in cls.virtualMethods) {
            if (method.name == "onCreate" && method.returnType == "V") {
                val params = method.parameterTypes
                if (params.isEmpty() || params == BUNDLE_PARAMS) return true
            }
        }
        return false
    }

    private fun isNoiseDescriptor(desc: String): Boolean {
        for (prefix in NOISE_PREFIXES) {
            if (desc.startsWith(prefix)) return true
        }
        return false
    }

    private fun descriptorToFqcn(desc: String): String {
        return desc.removePrefix("L").removeSuffix(";").replace('/', '.')
    }

    private fun resolveFqcn(raw: String, packageName: String?): String {
        val trimmed = raw.trim()
        return when {
            trimmed.startsWith("L") && trimmed.endsWith(";") -> descriptorToFqcn(trimmed)
            trimmed.startsWith(".") && !packageName.isNullOrBlank() -> "$packageName$trimmed"
            '.' !in trimmed && !packageName.isNullOrBlank() -> "$packageName.$trimmed"
            else -> trimmed
        }
    }

    private fun readZipEntryBytes(zin: ZipInputStream): ByteArray {
        val out = ByteArrayOutputStream(32 * 1024)
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = zin.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun checkCancelled(cancel: AtomicBoolean) {
        if (cancel.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("Scan cancelled.")
        }
    }
}
