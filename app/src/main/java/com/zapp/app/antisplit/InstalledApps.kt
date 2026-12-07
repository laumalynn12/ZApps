package com.zapp.app.antisplit

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import java.io.File

data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val versionName: String,
    val isSystem: Boolean,
    val files: List<File>,
    val totalBytes: Long,
    val icon: Bitmap?
) {
    val splitCount: Int get() = files.size - 1
}

// Loads installed apps off the main thread. Result is cached for this
// process; it reloads only after the app process restarts.
object InstalledApps {

    @Volatile
    private var cachedItems: List<InstalledAppItem>? = null

    fun load(context: Context): List<InstalledAppItem> {
        cachedItems?.let { return it }
        return synchronized(this) {
            cachedItems?.let { return it }
            val loaded = loadAll(context)
            if (!Thread.currentThread().isInterrupted) {
                cachedItems = loaded
            }
            loaded
        }
    }

    private fun loadAll(context: Context): List<InstalledAppItem> {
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
                    totalBytes = total,
                    icon = loadIcon(pm, info)
                )
            )
            if (Thread.currentThread().isInterrupted) break
        }
        out.sortWith(compareBy({ it.label.lowercase() }, { it.packageName }))
        return out
    }

    private fun loadIcon(pm: PackageManager, info: ApplicationInfo): Bitmap? {
        val drawable = runCatching { info.loadIcon(pm) }.getOrNull() ?: return null
        val size = 96
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, size, size)
        drawable.draw(canvas)
        return bitmap
    }
}
