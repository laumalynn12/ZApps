package com.zapp.app.antisplit

import java.io.File
import java.util.Locale

// Pure helpers for split APK selection, formatting, and output naming.
object SplitSelector {

    private val KNOWN_ABIS = listOf("arm64_v8a", "armeabi_v7a", "armeabi", "x86_64", "x86")
    private val KNOWN_DENSITIES = listOf("ldpi", "mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "tvdpi", "anydpi", "nodpi")
    private val BUNDLE_EXTENSIONS = listOf(".apks", ".apkm", ".xapk", ".zip", ".apk")

    fun defaultSelectedSplits(
        entries: List<String>,
        supportedAbis: List<String>,
        localeLanguage: String
    ): Set<String> {
        val selected = LinkedHashSet<String>()
        val normalizedAbis = supportedAbis.map { it.lowercase().replace('-', '_') }
        val abiEntries = entries.filter { isAbiSplit(it) }
        val chosenAbiEntry = normalizedAbis.firstNotNullOfOrNull { abi ->
            abiEntries.firstOrNull { entryTag(it) == abi }
        }
        val lang = localeLanguage.lowercase()

        for (entry in entries) {
            val fileName = entry.substringAfterLast('/').lowercase()
            when {
                fileName == "base.apk" -> selected.add(entry)
                isAbiSplit(entry) -> {
                    if (chosenAbiEntry == null || entry == chosenAbiEntry) selected.add(entry)
                }
                isDensitySplit(entry) -> selected.add(entry)
                isConfigSplit(entry) -> {
                    val tag = entryTag(entry)
                    if (tag == lang || tag == "en" || !looksLikeLocaleTag(tag)) {
                        selected.add(entry)
                    }
                }
                else -> selected.add(entry)
            }
        }
        return if (selected.isEmpty()) entries.toSet() else selected
    }

    fun sortEntries(entries: List<String>): List<String> =
        entries.sortedWith(compareBy<String> {
            val base = it.substringAfterLast('/').lowercase()
            when {
                base == "base.apk" -> 0
                isAbiSplit(it) -> 1
                else -> 2
            }
        }.thenBy { it.lowercase() })

    fun buildOutputFileName(inputName: String): String {
        val stem = stripArchiveExtension(inputName).ifBlank { "antisplit" }
        return "${stem}_merged.apk"
    }

    fun buildOverwriteOutputFile(
        outDir: File,
        inputName: String,
        actionTag: String,
        signApk: Boolean,
        keystoreId: String,
        keystoreName: String?
    ): File {
        val stem = stripArchiveExtension(inputName).ifBlank { "output" }
        val ksTag = resolveKeystoreTag(signApk, keystoreId, keystoreName)
        val fileName = if (ksTag.isEmpty()) {
            "${stem}_${actionTag}.apk"
        } else {
            "${stem}_${actionTag}_${ksTag}.apk"
        }
        return File(outDir, fileName)
    }

    fun resolveKeystoreTag(
        signApk: Boolean,
        keystoreId: String,
        keystoreName: String?
    ): String {
        if (!signApk) return "unsigned"
        if (keystoreId.isEmpty()) return ""
        val raw = keystoreName?.takeIf { it.isNotBlank() } ?: keystoreId.take(8)
        val sanitized = raw.replace(Regex("[^A-Za-z0-9_-]+"), "_").trim('_')
        return sanitized.ifEmpty { keystoreId.take(8) }
    }

    private fun stripArchiveExtension(inputName: String): String {
        val lower = inputName.lowercase()
        val ext = BUNDLE_EXTENSIONS.firstOrNull { lower.endsWith(it) }
            ?: if (lower.endsWith(".apk")) ".apk" else null
        return if (ext != null) inputName.dropLast(ext.length) else inputName
    }

    fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        return String.format(Locale.US, "%.2f MB", mb)
    }

    private fun entryTag(entry: String): String {
        val fileName = entry.substringAfterLast('/').lowercase().removeSuffix(".apk")
        return when {
            fileName.startsWith("split_config.") -> fileName.removePrefix("split_config.")
            fileName.startsWith("config.") -> fileName.removePrefix("config.")
            else -> fileName.substringAfterLast('.')
        }
    }

    private fun isConfigSplit(entry: String): Boolean {
        val fileName = entry.substringAfterLast('/').lowercase()
        return fileName.startsWith("split_config.") || fileName.startsWith("config.")
    }

    private fun isAbiSplit(entry: String): Boolean = entryTag(entry) in KNOWN_ABIS

    private fun isDensitySplit(entry: String): Boolean = entryTag(entry) in KNOWN_DENSITIES

    private fun looksLikeLocaleTag(tag: String): Boolean =
        tag.length == 2 || (tag.length in 4..6 && (tag.contains('_') || tag.contains('-')))
}
