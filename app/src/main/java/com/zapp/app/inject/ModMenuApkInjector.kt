package com.zapp.app.inject

import android.content.Context
import android.net.Uri
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.reandroid.apk.ApkModule
import com.reandroid.app.AndroidManifest
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import com.reandroid.archive.ByteInputSource
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_INFO
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_WARN
import com.zapp.app.antisplit.SplitSelector
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

data class ModMenuEntryMethod(
    val classDescriptor: String,
    val methodName: String,
    val paramDescriptor: String,
    val badge: String,
    val rank: Int
) {
    val displaySpec: String
        get() {
            val fqcn = classDescriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
            val argShort = paramDescriptor.removePrefix("L").removeSuffix(";").substringAfterLast('/')
            return "$fqcn#$methodName($argShort)"
        }
}

data class ModMenuBundle(
    val methods: List<ModMenuEntryMethod>,
    val permissions: List<String>,
    val services: List<ResXmlElement>,
    val receivers: List<ResXmlElement>,
    val metaData: List<ResXmlElement>,
    val modPackageName: String?,
    val dexFiles: List<ByteArray>,
    val abiLibs: Map<String, List<Pair<String, ByteArray>>>,
    val assets: Map<String, ByteArray>
)

data class ModMenuInjectionPlan(
    val entryClassDescriptor: String,
    val methodName: String,
    val paramDescriptor: String,
    val usesLoaderRemap: Boolean
)

// Handles universal Mod Menu APK (LGL, R3DNETWORK, custom forks) inspection, DEX merge, and Manifest sync.
object ModMenuApkInjector {

    private const val ATTR_ANDROID_NAME = 0x01010003
    private const val PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val CTX_DESC = "Landroid/content/Context;"
    private const val ACT_DESC = "Landroid/app/Activity;"

    private val DEX_NAME_REGEX = Regex("^classes(\\d*)\\.dex$")
    private val NOISE_PREFIXES = arrayOf(
        "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Ldalvik/", "Lsun/",
        "Landroidx/", "Landroid/support/", "Lcom/android/vending/", "Lorg/jetbrains/"
    )

    fun scanEntryMethodCandidates(
        context: Context,
        typedPath: String,
        uri: Uri?,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): List<ModMenuEntryMethod> {
        var manifestBytes: ByteArray? = null
        val dexEntries = ArrayList<Pair<String, ByteArray>>()

        val direct = typedPath.takeIf { it.isNotEmpty() }?.let { File(it) }?.takeIf { it.isFile && it.canRead() }
        if (direct != null) {
            ZipFile(direct).use { zip ->
                zip.getEntry("AndroidManifest.xml")?.let { e ->
                    manifestBytes = zip.getInputStream(e).use { it.readBytes() }
                }
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    checkCancelled(cancel)
                    val entry = entries.nextElement()
                    if (!entry.isDirectory && DEX_NAME_REGEX.matches(entry.name)) {
                        dexEntries.add(entry.name to zip.getInputStream(entry).use { it.readBytes() })
                    }
                }
            }
        } else {
            val safeUri = uri ?: throw IllegalArgumentException("Select a Mod Menu APK first.")
            context.contentResolver.openInputStream(safeUri)?.use { raw ->
                readManifestAndDexFromStream(raw, dexEntries, cancel)?.let { manifestBytes = it }
            } ?: throw IllegalStateException("Unable to open Mod Menu APK.")
        }

        dexEntries.sortBy { dexOrderKey(it.first) }
        val modPkg = parseManifestPackage(manifestBytes)
        return scanStaticEntryMethods(dexEntries.map { it.second }, modPkg, cancel)
    }

    fun injectIntoModule(
        targetModule: ApkModule,
        modApkFile: File,
        targetAbis: Set<String>,
        existingDexEntries: List<Pair<String, ByteArray>>,
        options: InjectConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ): ModMenuInjectionPlan {
        val bundle = inspectModMenuApk(modApkFile, cancel)
        val chosenEntry = resolveEntryMethod(bundle, options, callback)
        val usesRemap = chosenEntry.classDescriptor.endsWith("/Loader;") ||
            bundle.abiLibs.values.flatten().any { it.first.equals("libLoader.so", ignoreCase = true) }

        callback.onLog(LEVEL_INFO, "Mod Menu hook target: ${chosenEntry.displaySpec}")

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

        val isNoPermMode = options.modMenuMode == ModMenuLaunchMode.START_WITHOUT_PERMISSION ||
            chosenEntry.methodName == "StartWithoutPermission"

        val entryFqcn = chosenEntry.classDescriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
        val serviceDescriptors = if (isNoPermMode) {
            emptyList()
        } else {
            bundle.services.mapNotNull { el ->
                val raw = el.searchAttributeByResourceId(ATTR_ANDROID_NAME)?.valueAsString
                    ?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                DexOnCreateInjector.normalizeClassDescriptor(resolveFqcn(raw, bundle.modPackageName))
            }
        }

        val existingDescriptors = collectExistingClassDescriptors(existingDexEntries, cancel)
        var nextDexIdx = highestDexIndex(existingDexEntries.map { it.first }) + 1
        var addedClassCount = 0

        for (modDexBytes in bundle.dexFiles) {
            checkCancelled(cancel)
            val filtered = filterModMenuDexClasses(modDexBytes, existingDescriptors) ?: continue
            val (dexName, rawNewDexBytes, count) = formatDexOutput(nextDexIdx++, filtered)
            var patchedDexBytes = rawNewDexBytes
            for (svcDesc in serviceDescriptors) {
                val guard = DexOnCreateInjector.injectClassInitGuard(
                    dexBytes = patchedDexBytes,
                    targetDescriptor = svcDesc,
                    classFqcnToInit = entryFqcn
                ) ?: continue
                patchedDexBytes = guard.modifiedDexBytes
                if (!guard.alreadyPresent) {
                    callback.onLog(
                        LEVEL_INFO,
                        "Added Class.forName(\"$entryFqcn\") guard to $svcDesc->onCreate."
                    )
                }
            }
            val source = ByteInputSource(patchedDexBytes, dexName).apply { method = ZipEntry.DEFLATED }
            zipMap.add(source)
            addedClassCount += count
            callback.onLog(LEVEL_INFO, "Added $count Mod Menu class(es) as $dexName.")
        }
        if (addedClassCount == 0) {
            callback.onLog(LEVEL_WARN, "All Mod Menu classes already existed in target DEX.")
        }

        if (isNoPermMode && options.targetMode == TargetEntryMode.APPLICATION) {
            callback.onLog(
                LEVEL_WARN,
                "StartWithoutPermission expects an Activity context; Application.onCreate may fail."
            )
        }
        patchTargetManifest(targetModule, bundle, skipOverlay = isNoPermMode, callback = callback)

        return ModMenuInjectionPlan(
            entryClassDescriptor = chosenEntry.classDescriptor,
            methodName = chosenEntry.methodName,
            paramDescriptor = chosenEntry.paramDescriptor,
            usesLoaderRemap = usesRemap && chosenEntry.classDescriptor.endsWith("/Loader;")
        )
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

        val parsedManifest = parseModManifest(manifestBytes)
        val methods = scanStaticEntryMethods(dexBuffers, parsedManifest.packageName, cancel)

        return ModMenuBundle(
            methods = methods,
            permissions = parsedManifest.permissions,
            services = parsedManifest.services,
            receivers = parsedManifest.receivers,
            metaData = parsedManifest.metaData,
            modPackageName = parsedManifest.packageName,
            dexFiles = dexBuffers,
            abiLibs = abiLibs,
            assets = assets
        )
    }

    internal fun scanStaticEntryMethods(
        dexBuffers: List<ByteArray>,
        modPackageName: String? = null,
        cancel: AtomicBoolean = AtomicBoolean(false)
    ): List<ModMenuEntryMethod> {
        val found = ArrayList<ModMenuEntryMethod>()
        val appPrefix = modPackageName?.let { "L${it.replace('.', '/')}/" }

        for (dexBytes in dexBuffers) {
            checkCancelled(cancel)
            val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
            for (cls in dex.classes) {
                val type = cls.type
                if (NOISE_PREFIXES.any { type.startsWith(it) }) continue
                for (m in cls.directMethods) {
                    if (!AccessFlags.STATIC.isSet(m.accessFlags)) continue
                    if (m.returnType != "V") continue
                    val params = m.parameterTypes
                    if (params.size != 1) continue
                    val paramDesc = params[0].toString()
                    if (paramDesc != CTX_DESC && paramDesc != ACT_DESC) continue

                    val (rank, badge) = classifyCandidate(type, m.name, paramDesc, appPrefix)
                    found.add(ModMenuEntryMethod(type, m.name, paramDesc, badge, rank))
                }
            }
        }

        found.sortWith(
            compareBy<ModMenuEntryMethod> { it.rank }
                .thenBy { it.classDescriptor }
                .thenBy { it.methodName }
        )
        return found
    }

    private fun classifyCandidate(
        classDesc: String,
        methodName: String,
        paramDesc: String,
        appPrefix: String?
    ): Pair<Int, String> {
        val simpleClass = classDesc.removeSuffix(";").substringAfterLast('/')
        return when {
            simpleClass == "Loader" && methodName == "Start" -> 0 to "Loader Remap"
            simpleClass == "Main" && methodName == "Start" -> 1 to "Main Start"
            methodName == "Start" -> 2 to "Start"
            methodName == "StartWithoutPermission" -> 3 to "No Overlay"
            appPrefix != null && classDesc.startsWith(appPrefix) -> {
                val arg = if (paramDesc == ACT_DESC) "Activity" else "Context"
                4 to "App Static ($arg)"
            }
            else -> {
                val arg = if (paramDesc == ACT_DESC) "Activity" else "Context"
                5 to "Static ($arg)"
            }
        }
    }

    internal fun parseCustomEntrySpec(rawSpec: String): Triple<String, String, String>? {
        val trimmed = rawSpec.trim()
        if (trimmed.isEmpty()) return null
        val hashIdx = trimmed.indexOf('#')
        if (hashIdx <= 0) return null
        val classPart = trimmed.substring(0, hashIdx).trim()
        val tail = trimmed.substring(hashIdx + 1).trim()
        val parenIdx = tail.indexOf('(')
        val methodName = (if (parenIdx >= 0) tail.substring(0, parenIdx) else tail).trim()
        if (methodName.isEmpty()) return null
        val paramDesc = if (parenIdx >= 0 && tail.contains("Activity")) ACT_DESC else CTX_DESC
        val classDesc = DexOnCreateInjector.normalizeClassDescriptor(classPart)
        return Triple(classDesc, methodName, paramDesc)
    }

    private fun resolveEntryMethod(
        bundle: ModMenuBundle,
        options: InjectConfig.Options,
        callback: AntiSplitCallback
    ): ModMenuEntryMethod {
        val all = bundle.methods
        if (options.modMenuMode == ModMenuLaunchMode.CUSTOM) {
            val parsed = parseCustomEntrySpec(options.customModEntry)
                ?: throw IOException(
                    "Invalid Custom Mod Entry format. Use Class#Method (e.g. com.mod.Loader#Init) or pick via Scan APK."
                )
            val matched = all.firstOrNull {
                it.classDescriptor == parsed.first &&
                    it.methodName == parsed.second &&
                    it.paramDescriptor == parsed.third
            } ?: ModMenuEntryMethod(parsed.first, parsed.second, parsed.third, "Custom", 0)
            return matched
        }

        if (all.isEmpty()) {
            throw IOException(
                "No static (Context) or (Activity) entry method found in Mod Menu APK (possibly minified without keep rules)."
            )
        }

        return when (options.modMenuMode) {
            ModMenuLaunchMode.AUTO_START -> {
                all.firstOrNull { it.classDescriptor.endsWith("/Loader;") && it.methodName == "Start" }
                    ?: all.firstOrNull { it.classDescriptor.endsWith("/Main;") && it.methodName == "Start" }
                    ?: all.firstOrNull { it.methodName == "Start" }
                    ?: all.first()
            }
            ModMenuLaunchMode.MAIN_START -> {
                all.firstOrNull { it.classDescriptor.endsWith("/Main;") && it.methodName == "Start" }
                    ?: all.firstOrNull { it.methodName == "Start" && !it.classDescriptor.endsWith("/Loader;") }
                    ?: all.firstOrNull { it.methodName == "Start" }
                    ?: all.first()
            }
            ModMenuLaunchMode.START_WITHOUT_PERMISSION -> {
                all.firstOrNull { it.methodName == "StartWithoutPermission" }
                    ?: run {
                        val fallback = all.firstOrNull { it.methodName == "Start" } ?: all.first()
                        callback.onLog(
                            LEVEL_WARN,
                            "StartWithoutPermission not found; falling back to ${fallback.displaySpec}."
                        )
                        fallback
                    }
            }
            ModMenuLaunchMode.CUSTOM -> all.first()
        }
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

    private fun patchTargetManifest(
        module: ApkModule,
        bundle: ModMenuBundle,
        skipOverlay: Boolean,
        callback: AntiSplitCallback
    ) {
        if (!module.hasAndroidManifest()) {
            callback.onLog(LEVEL_WARN, "Target APK has no AndroidManifest.xml; manifest sync skipped.")
            return
        }
        val targetManifest = module.androidManifest
        val existingPerms = targetManifest.usesPermissions.toHashSet()
        for (perm in bundle.permissions) {
            if (skipOverlay && perm == PERM_OVERLAY) continue
            if (perm !in existingPerms) {
                targetManifest.addUsesPermission(perm)
                existingPerms.add(perm)
                callback.onLog(LEVEL_INFO, "Manifest permission added: $perm")
            }
        }
        if (!skipOverlay && bundle.permissions.isEmpty()) {
            targetManifest.addUsesPermission(PERM_OVERLAY)
        }

        val modPkg = bundle.modPackageName
        val copyServiceList = if (skipOverlay) emptyList() else bundle.services
        copyComponents(
            targetManifest = targetManifest,
            tag = AndroidManifest.TAG_service,
            sources = copyServiceList,
            modPackageName = modPkg,
            defaultExportedFalse = true,
            callback = callback
        )
        copyComponents(
            targetManifest = targetManifest,
            tag = AndroidManifest.TAG_receiver,
            sources = bundle.receivers,
            modPackageName = modPkg,
            defaultExportedFalse = true,
            callback = callback
        )
        copyScalarMetaData(targetManifest, bundle.metaData, callback)
        module.refreshManifest()
    }

    private fun copyComponents(
        targetManifest: AndroidManifestBlock,
        tag: String,
        sources: List<ResXmlElement>,
        modPackageName: String?,
        defaultExportedFalse: Boolean,
        callback: AntiSplitCallback
    ) {
        for (src in sources) {
            val rawName = src.searchAttributeByResourceId(ATTR_ANDROID_NAME)?.valueAsString
                ?.takeIf { it.isNotBlank() } ?: continue
            val fqcn = resolveFqcn(rawName, modPackageName)
            val dst = targetManifest.getOrCreateNamedElement(
                AndroidManifest.PATH_APPLICATION.element(tag),
                fqcn
            )
            copyScalarAttributes(src, dst)
            if (defaultExportedFalse && dst.searchAttributeByResourceId(AndroidManifest.ID_exported) == null) {
                dst.getOrCreateAndroidAttribute(AndroidManifest.NAME_exported, AndroidManifest.ID_exported)
                    .setValueAsBoolean(false)
            }
            callback.onLog(LEVEL_INFO, "Manifest <$tag> synced: $fqcn")
        }
    }

    private fun copyScalarMetaData(
        targetManifest: AndroidManifestBlock,
        metaList: List<ResXmlElement>,
        callback: AntiSplitCallback
    ) {
        for (src in metaList) {
            val rawName = src.searchAttributeByResourceId(ATTR_ANDROID_NAME)?.valueAsString
                ?.takeIf { it.isNotBlank() } ?: continue
            if (rawName.startsWith("com.android.vending.") || rawName.startsWith("com.android.stamp.")) continue
            val valAttr = src.searchAttributeByResourceId(AndroidManifest.ID_value) ?: continue
            if (!isScalarValueType(valAttr.valueType)) continue

            val dst = targetManifest.getOrCreateNamedElement(
                AndroidManifest.PATH_APPLICATION_META_DATA,
                rawName
            )
            copyScalarAttributes(src, dst)
            callback.onLog(LEVEL_INFO, "Manifest <meta-data> synced: $rawName")
        }
    }

    private fun copyScalarAttributes(src: ResXmlElement, dst: ResXmlElement) {
        val attrs = src.attributes
        while (attrs.hasNext()) {
            val srcAttr = attrs.next()
            if (srcAttr.nameId == ATTR_ANDROID_NAME) continue
            val vt = srcAttr.valueType
            if (!isScalarValueType(vt)) continue
            val attrName = srcAttr.name?.takeIf { it.isNotBlank() } ?: continue
            val dstAttr = if (srcAttr.nameId != 0) {
                dst.getOrCreateAndroidAttribute(attrName, srcAttr.nameId)
            } else {
                dst.getOrCreateAttribute(attrName, 0)
            }
            when (vt) {
                ValueType.STRING -> dstAttr.setValueAsString(srcAttr.valueAsString)
                ValueType.BOOLEAN -> dstAttr.setValueAsBoolean(srcAttr.valueAsBoolean)
                ValueType.DEC, ValueType.HEX -> {
                    dstAttr.setValueType(vt)
                    dstAttr.setData(srcAttr.data)
                }
                else -> Unit
            }
        }
    }

    private fun isScalarValueType(vt: ValueType?): Boolean {
        return vt == ValueType.STRING ||
            vt == ValueType.BOOLEAN ||
            vt == ValueType.DEC ||
            vt == ValueType.HEX
    }

    private data class ParsedModManifest(
        val packageName: String?,
        val permissions: List<String>,
        val services: List<ResXmlElement>,
        val receivers: List<ResXmlElement>,
        val metaData: List<ResXmlElement>
    )

    private fun parseModManifest(manifestBytes: ByteArray?): ParsedModManifest {
        if (manifestBytes == null) {
            return ParsedModManifest(null, listOf(PERM_OVERLAY), emptyList(), emptyList(), emptyList())
        }
        return try {
            val manifest = AndroidManifestBlock.load(ByteArrayInputStream(manifestBytes))
            ParsedModManifest(
                packageName = manifest.packageName?.takeIf { it.isNotBlank() },
                permissions = manifest.usesPermissions.filter { it.isNotBlank() },
                services = manifest.listApplicationElementsByTag(AndroidManifest.TAG_service),
                receivers = manifest.listApplicationElementsByTag(AndroidManifest.TAG_receiver),
                metaData = manifest.listApplicationElementsByTag(AndroidManifest.TAG_meta_data)
            )
        } catch (_: Exception) {
            ParsedModManifest(null, listOf(PERM_OVERLAY), emptyList(), emptyList(), emptyList())
        }
    }

    private fun parseManifestPackage(manifestBytes: ByteArray?): String? {
        if (manifestBytes == null) return null
        return try {
            AndroidManifestBlock.load(ByteArrayInputStream(manifestBytes)).packageName?.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    private fun readManifestAndDexFromStream(
        raw: InputStream,
        dexOut: MutableList<Pair<String, ByteArray>>,
        cancel: AtomicBoolean
    ): ByteArray? {
        var manifestBytes: ByteArray? = null
        ZipInputStream(BufferedInputStream(raw, 64 * 1024)).use { zin ->
            while (true) {
                checkCancelled(cancel)
                val entry = zin.nextEntry ?: break
                if (!entry.isDirectory) {
                    val name = entry.name
                    when {
                        name == "AndroidManifest.xml" -> manifestBytes = readZipBytes(zin)
                        DEX_NAME_REGEX.matches(name) -> dexOut.add(name to readZipBytes(zin))
                    }
                }
                zin.closeEntry()
            }
        }
        return manifestBytes
    }

    private fun readZipBytes(zin: ZipInputStream): ByteArray {
        val out = ByteArrayOutputStream(32 * 1024)
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = zin.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun resolveFqcn(raw: String, packageName: String?): String {
        val trimmed = raw.trim()
        return when {
            trimmed.startsWith(".") && !packageName.isNullOrBlank() -> "$packageName$trimmed"
            '.' !in trimmed && !packageName.isNullOrBlank() -> "$packageName.$trimmed"
            else -> trimmed
        }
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
