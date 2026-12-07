package com.zapp.app.antisplit

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File

data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val versionName: String,
    val isSystem: Boolean,
    val files: List<File>,
    val totalBytes: Long
) {
    val splitCount: Int get() = files.size - 1
}

// Loads installed apps; call off the main thread.
object InstalledApps {

    fun load(context: Context): List<InstalledAppItem> {
        val pm = context.packageManager
        val packages = pm.getInstalledPackages(0)
        val ownPackage = context.packageName
        val out = ArrayList<InstalledAppItem>(packages.size)
        for (pkg in packages) {
            val info = pkg.applicationInfo ?: continue
            if (info.packageName == ownPackage) continue
            val basePath = info.sourceDir ?: continue
            val base = File(basePath)
            if (!base.canRead()) continue
            val label = runCatching { info.loadLabel(pm).toString() }
                .getOrDefault(info.packageName)
                .ifBlank { info.packageName }
            val splits = info.splitSourceDirs
                ?.map { File(it) }
                ?.filter { it.canRead() }
                ?: emptyList()
            val files = listOf(base) + splits
            val total = files.sumOf { runCatching { it.length() }.getOrDefault(0L) }
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            out.add(
                InstalledAppItem(
                    label = label,
                    packageName = info.packageName,
                    versionName = pkg.versionName.orEmpty(),
                    isSystem = isSystem,
                    files = files,
                    totalBytes = total
                )
            )
            if (Thread.currentThread().isInterrupted) break
        }
        out.sortWith(compareBy({ it.label.lowercase() }, { it.packageName }))
        return out
    }
}
