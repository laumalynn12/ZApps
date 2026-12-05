package com.zapp.app.inject

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.reandroid.apk.ApkModule
import com.reandroid.app.AndroidManifest
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.archive.ByteInputSource
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_INFO
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_WARN
import com.zapp.app.antisplit.SplitSelector
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

data class ModMenuEntryPoint(
    val classDescriptor: String,
    val hasStart: Boolean,
    val hasStartWithoutPermission: Boolean
)

data class ModMenuBundle(
    val entryPoint: ModMenuEntryPoint,
    val services: List<String>,
    val wantsOverlayPermission: Boolean,
    val wantsInternetPermission: Boolean,
    val dexFiles: List<ByteArray>,
    val abiLibs: Map<String, List<Pair<String, ByteArray>>>,
    val assets: Map<String, ByteArray>
)

// Handles LGL-style Mod Menu APK inspection, ABI-matched .so copy, DEX append, and Manifest updates.
object ModMenuApkInjector {

    private const val ATTR_ANDROID_NAME = 0x01010003
    private const val ATTR_ANDROID_ENABLED = 0x0101000e
    private const val ATTR_ANDROID_STOP_WITH_TASK = 0x0101036a
    private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val PERM_INTERNET = "android.permission.INTERNET"

    private val DEX_NAME_REGEX = Regex("^classes(\\d*)\\.dex$")
    private val CONTEXT_PARAM = listOf("Landroid/content/Context;")

    fun injectIntoModule(
        targetModule: ApkModule,
        modApkFile: File,
        targetDescriptor: String,
        targetAbis: Set<String>,
        existingDexEntries: List<Pair<String, ByteArray>>,
        options: InjectConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ): Pair<String, String> {
        val bundle = inspectModMenuApk(modApkFile, cancel)
        val entryDesc = bundle.entryPoint.classDescriptor
        val launchMethod = resolveLaunchMethod(bundle.entryPoint, options.modMenuMode, callback)

        callback.onLog(LEVEL_INFO, "Detected Mod Menu entry: $entryDesc->$launchMethod(Context)")

        val chosenAbis = selectMatchingAbis(targetAbis, bundle.abiLibs.keys)
        if (chosenAbis.isEmpty()) {
            throw IOException(
                "ABI mismatch: target APK supports $targetAbis, Mod Menu APK only contains ${bundle.abiLibs.keys}."
            )
        }

        val zipMap = targetModule.zipEntryMap
        for (abi in chosenAbis) {
            for ((soName, soBytes) in bundle.abiLibs[abi].orEmpty()) {
                val entryPath = "lib/$abi/$soName"
                zipMap.add(ByteInputSource(soBytes, entryPath))
                callback.onLog(
                    LEVEL_INFO,
                    "Added Mod Menu lib: $entryPath (${SplitSelector.formatSize(soBytes.size.toLong())})"
                )
            }
        }

        var copiedAssets = 0
        val existingAliases = zipMap.listInputSources().mapNotNullTo(HashSet()) { it.alias }
        for ((assetPath, assetBytes) in bundle.assets) {
            if (assetPath !in existingAliases) {
                zipMap.add(ByteInputSource(assetBytes, assetPath))
                copiedAssets++
            }
        }
        if (copiedAssets > 0) {
            callback.onLog(LEVEL_INFO, "Copied $copiedAssets asset file(s) from Mod Menu APK.")
        }

        val existingDescriptors = collectExistingClassDescriptors(existingDexEntries, cancel)
        var nextDexIdx = highestDexIndex(existingDexEntries.map { it.first }) + 1
        var addedClassCount = 0

        for (modDexBytes in bundle.dexFiles) {
            checkCancelled(cancel)
            val filtered = filterModMenuDexClasses(modDexBytes, existingDescriptors) ?: continue
            val (dexName, newDexBytes, count) = formatDexOutput(nextDexIdx++, filtered)
            val source = ByteInputSource(newDexBytes, dexName).apply { method = ZipEntry.DEFLATED }
            zipMap.add(source)
            addedClassCount += count
            callback.onLog(LEVEL_INFO, "Added $count Mod Menu class(es) as $dexName.")
        }
        if (addedClassCount == 0) {
            callback.onLog(LEVEL_WARN, "All Mod Menu classes already existed in target DEX.")
        }

        if (options.modMenuMode == ModMenuLaunchMode.START_OVERLAY) {
            patchTargetManifestForOverlay(targetModule, bundle, callback)
        } else if (options.targetMode == TargetEntryMode.APPLICATION) {
            callback.onLog(
                LEVEL_WARN,
                "StartWithoutPermission expects an Activity context; Application.onCreate may fail."
            )
        }

        return entryDesc to launchMethod
    }

    fun inspectModMenuApk(modApkFile: File, cancel: AtomicBoolean = AtomicBoolean(false)): ModMenuBundle {
        var manifestBytes: ByteArray? = null
        val rawDex = ArrayList<Pair<String, ByteArray>>()
        val abiLibs = LinkedHashMap<String, MutableList<Pair<String, ByteArray>>>()
        val assets = LinkedHashMap<String, ByteArray>()

        ZipFile(modApkFile).use { zip ->
            val enumEntries = zip.entries()
            while (enumEntries.hasMoreElements()) {
                checkCancelled(cancel)
                val entry = enumEntries.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name
                when {
                    name == "AndroidManifest.xml" -> {
                        zip.getInputStream(entry).use { manifestBytes = it.readBytes() }
                    }
                    DEX_NAME_REGEX.matches(name) -> {
                        zip.getInputStream(entry).use { rawDex.add(name to it.readBytes()) }
                    }
                    name.startsWith("lib/") && name.endsWith(".so", ignoreCase = true) -> {
                        val parts = name.split('/')
                        if (parts.size == 3) {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            abiLibs.getOrPut(parts[1]) { ArrayList() }.add(parts[2] to bytes)
                        }
                    }
                    name.startsWith("assets/") -> {
                        assets[name] = zip.getInputStream(entry).use { it.readBytes() }
                    }
                }
            }
        }

        if (rawDex.isEmpty()) throw IOException("Mod Menu APK contains no classes*.dex.")
        if (abiLibs.isEmpty()) throw IOException("Mod Menu APK contains no native .so libraries in lib/<abi>/.")

        rawDex.sortBy { dexOrderKey(it.first) }
        val dexBuffers = rawDex.map { it.second }

        val entryPoint = findModMenuEntryPoint(dexBuffers, cancel)
            ?: throw IOException(
                "Could not find static Start(Context) or StartWithoutPermission(Context) in Mod Menu APK."
            )

        val manifestInfo = parseModMenuManifest(manifestBytes, dexBuffers)
        return ModMenuBundle(
            entryPoint = entryPoint,
            services = manifestInfo.services,
            wantsOverlayPermission = manifestInfo.wantsOverlay,
            wantsInternetPermission = manifestInfo.wantsInternet,
            dexFiles = dexBuffers,
            abiLibs = abiLibs,
            assets = assets
        )
    }

    internal fun findModMenuEntryPoint(
        dexBuffers: List<ByteArray>,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): ModMenuEntryPoint? {
        val candidates = ArrayList<ModMenuEntryPoint>()
        for (dexBytes in dexBuffers) {
            checkCancelled(cancel)
            val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
            for (cls in dex.classes) {
                var hasStart = false
                var hasNoPerm = false
                for (m in cls.directMethods) {
                    if (!AccessFlags.STATIC.isSet(m.accessFlags)) continue
                    if (m.returnType != "V" || m.parameterTypes != CONTEXT_PARAM) continue
                    if (m.name == "Start") hasStart = true
                    if (m.name == "StartWithoutPermission") hasNoPerm = true
                }
                if (hasStart || hasNoPerm) {
                    candidates.add(ModMenuEntryPoint(cls.type, hasStart, hasNoPerm))
                }
            }
        }
        return candidates.firstOrNull { it.classDescriptor.endsWith("/Main;") }
            ?: candidates.firstOrNull()
    }

    internal fun selectMatchingAbis(targetAbis: Set<String>, modAbis: Set<String>): List<String> {
        if (modAbis.isEmpty()) return emptyList()
        if (targetAbis.isEmpty()) return modAbis.sorted()
        return targetAbis.intersect(modAbis).sorted()
    }

    internal fun highestDexIndex(dexNames: Collection<String>): Int {
        var maxIdx = 1
        for (name in dexNames) {
            val match = DEX_NAME_REGEX.matchEntire(name) ?: continue
            val numStr = match.groupValues[1]
            val idx = if (numStr.isEmpty()) 1 else (numStr.toIntOrNull() ?: 1)
            if (idx > maxIdx) maxIdx = idx
        }
        return maxIdx
    }

    private fun formatDexOutput(index: Int, dex: ImmutableDexFile): Triple<String, ByteArray, Int> {
        val name = if (index <= 1) "classes.dex" else "classes$index.dex"
        val store = MemoryDataStore()
        DexPool.writeTo(store, dex)
        return Triple(name, store.data, dex.classes.size)
    }

    private fun resolveLaunchMethod(
        entry: ModMenuEntryPoint,
        mode: ModMenuLaunchMode,
        callback: AntiSplitCallback
    ): String {
        return when (mode) {
            ModMenuLaunchMode.START_OVERLAY -> {
                when {
                    entry.hasStart -> "Start"
                    entry.hasStartWithoutPermission -> {
                        callback.onLog(LEVEL_WARN, "Start(Context) not found; falling back to StartWithoutPermission.")
                        "StartWithoutPermission"
                    }
                    else -> throw IOException("Mod Menu entry class lacks Start(Context).")
                }
            }
            ModMenuLaunchMode.START_WITHOUT_PERMISSION -> {
                when {
                    entry.hasStartWithoutPermission -> "StartWithoutPermission"
                    entry.hasStart -> {
                        callback.onLog(LEVEL_WARN, "StartWithoutPermission not found; falling back to Start.")
                        "Start"
                    }
                    else -> throw IOException("Mod Menu entry class lacks StartWithoutPermission(Context).")
                }
            }
        }
    }

    private fun patchTargetManifestForOverlay(
        module: ApkModule,
        bundle: ModMenuBundle,
        callback: AntiSplitCallback
    ) {
        if (!module.hasAndroidManifest()) {
            callback.onLog(LEVEL_WARN, "Target APK has no AndroidManifest.xml; overlay manifest edits skipped.")
            return
        }
        val manifest = module.androidManifest
        if (bundle.wantsOverlayPermission || bundle.entryPoint.hasStart) {
            manifest.addUsesPermission(PERM_OVERLAY)
            callback.onLog(LEVEL_INFO, "Manifest permission ensured: $PERM_OVERLAY")
        }
        if (bundle.wantsInternetPermission) {
            manifest.addUsesPermission(PERM_INTERNET)
            callback.onLog(LEVEL_INFO, "Manifest permission ensured: $PERM_INTERNET")
        }

        val servicesToAdd = bundle.services.ifEmpty {
            listOf(bundle.entryPoint.classDescriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
                .substringBeforeLast('.') + ".Launcher")
        }
        for (serviceFqcn in servicesToAdd) {
            val el = manifest.getOrCreateNamedElement(
                AndroidManifest.PATH_APPLICATION.element(AndroidManifest.TAG_service),
                serviceFqcn
            )
            el.getOrCreateAndroidAttribute("enabled", ATTR_ANDROID_ENABLED).setValueAsBoolean(true)
            el.getOrCreateAndroidAttribute(AndroidManifest.NAME_exported, AndroidManifest.ID_exported)
                .setValueAsBoolean(false)
            el.getOrCreateAndroidAttribute("stopWithTask", ATTR_ANDROID_STOP_WITH_TASK)
                .setValueAsBoolean(true)
            callback.onLog(LEVEL_INFO, "Manifest service ensured: $serviceFqcn")
        }
        module.refreshManifest()
    }

    private data class ModManifestInfo(
        val services: List<String>,
        val wantsOverlay: Boolean,
        val wantsInternet: Boolean
    )

    private fun parseModMenuManifest(manifestBytes: ByteArray?, dexBuffers: List<ByteArray>): ModManifestInfo {
        val services = ArrayList<String>()
        var wantsOverlay = true
        var wantsInternet = false

        if (manifestBytes != null) {
            try {
                val manifest = AndroidManifestBlock.load(ByteArrayInputStream(manifestBytes))
                val pkg = manifest.packageName
                val perms = manifest.usesPermissions.toSet()
                wantsOverlay = PERM_OVERLAY in perms
                wantsInternet = PERM_INTERNET in perms

                for (el in manifest.listApplicationElementsByTag(AndroidManifest.TAG_service)) {
                    val raw = el.searchAttributeByResourceId(ATTR_ANDROID_NAME)?.valueAsString
                        ?.takeIf { it.isNotBlank() } ?: continue
                    val fqcn = when {
                        raw.startsWith(".") && !pkg.isNullOrBlank() -> "$pkg$raw"
                        '.' !in raw && !pkg.isNullOrBlank() -> "$pkg.$raw"
                        else -> raw
                    }
                    if (fqcn !in services) services.add(fqcn)
                }
            } catch (_: Exception) {
                // Fallback to DEX service discovery below.
            }
        }

        if (services.isEmpty()) {
            for (dexBytes in dexBuffers) {
                val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
                for (cls in dex.classes) {
                    if (cls.superclass == "Landroid/app/Service;") {
                        services.add(cls.type.removePrefix("L").removeSuffix(";").replace('/', '.'))
                    }
                }
            }
        }
        return ModManifestInfo(services, wantsOverlay, wantsInternet)
    }

    private fun collectExistingClassDescriptors(
        dexEntries: List<Pair<String, ByteArray>>,
        cancel: AtomicBoolean
    ): MutableSet<String> {
        val descriptors = HashSet<String>(1024)
        for ((_, bytes) in dexEntries) {
            checkCancelled(cancel)
            val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(bytes))
            for (cls in dex.classes) {
                descriptors.add(cls.type)
            }
        }
        return descriptors
    }

    internal fun filterModMenuDexClasses(
        modDexBytes: ByteArray,
        existingDescriptors: MutableSet<String>
    ): ImmutableDexFile? {
        val modDex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(modDexBytes))
        val keep = modDex.classes.filter { cls ->
            existingDescriptors.add(cls.type)
        }
        if (keep.isEmpty()) return null
        return ImmutableDexFile(modDex.opcodes, keep)
    }

    private fun dexOrderKey(name: String): Int {
        val m = DEX_NAME_REGEX.matchEntire(name) ?: return Int.MAX_VALUE
        val s = m.groupValues[1]
        return if (s.isEmpty()) 1 else (s.toIntOrNull() ?: Int.MAX_VALUE)
    }

    private fun checkCancelled(cancel: AtomicBoolean) {
        if (cancel.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("Task cancelled.")
        }
    }
}
