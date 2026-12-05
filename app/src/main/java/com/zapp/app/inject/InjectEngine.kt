package com.zapp.app.inject

import android.content.Context
import com.reandroid.apk.APKLogger
import com.reandroid.apk.ApkModule
import com.reandroid.archive.ByteInputSource
import com.reandroid.archive.InputSource
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_DONE
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_INFO
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_OUT
import com.zapp.app.antisplit.AntiSplitEngine.LEVEL_WARN
import com.zapp.app.antisplit.ApkSigningHelper
import com.zapp.app.antisplit.SplitSelector
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipEntry

data class InjectResult(
    val outputFile: File,
    val packageName: String?,
    val abi: String,
    val libName: String,
    val targetClassDescriptor: String
)

// Injects a native .so library into an APK and adds System.loadLibrary("<lib>") into target onCreate.
object InjectEngine {

    private val DEX_NAME_REGEX = Regex("^classes\\d*\\.dex$")

    fun inject(
        context: Context,
        apkFile: File,
        soFile: File,
        soDisplayName: String,
        outputFile: File,
        options: InjectConfig.Options,
        cancel: AtomicBoolean,
        callback: AntiSplitCallback
    ): InjectResult {
        checkCancelled(cancel)
        val elfInfo = ElfArchDetector.detectAbi(soFile)
            ?: throw IOException("Unsupported or invalid ELF .so binary: $soDisplayName")
        val (entrySoName, libName) = ElfArchDetector.normalizeLibraryNames(soDisplayName)
        callback.onLog(LEVEL_INFO, "Detected ELF ABI: ${elfInfo.abi} (System.loadLibrary(\"$libName\"))")

        val workDir = File(context.cacheDir, "inject_work_${System.currentTimeMillis()}").apply {
            mkdirs()
        }
        val unsignedFile = File(workDir, "injected_unsigned.apk")

        try {
            val module = ApkModule.loadApkFile(
                object : APKLogger {
                    override fun logMessage(msg: String?) {
                        if (!msg.isNullOrBlank()) callback.onLog(LEVEL_INFO, msg)
                    }

                    override fun logError(msg: String?, tr: Throwable?) {
                        val detail = listOfNotNull(msg, tr?.message).joinToString(": ")
                        if (detail.isNotBlank()) callback.onLog(LEVEL_WARN, detail)
                    }

                    override fun logVerbose(msg: String?) {
                        // Keep console concise.
                    }
                },
                apkFile
            )

            var packageName: String? = null
            val targetDescriptor: String
            try {
                checkCancelled(cancel)
                val manifest = if (module.hasAndroidManifest()) module.androidManifest else null
                packageName = manifest?.packageName
                val verName = manifest?.versionName ?: "?"
                callback.onLog(LEVEL_INFO, "Target APK: ${packageName ?: "unknown"} v$verName")

                targetDescriptor = resolveTargetDescriptor(module, options)
                callback.onLog(LEVEL_INFO, "Target class: $targetDescriptor (${options.timing.name})")

                checkExistingAbis(module, elfInfo.abi, callback)
                addNativeLibrary(module, elfInfo.abi, entrySoName, soFile, callback)
                checkCancelled(cancel)

                patchDexOnCreate(module, targetDescriptor, libName, options.timing, callback)
                checkCancelled(cancel)

                module.removeDir("META-INF")
                val origExtract = manifest?.isExtractNativeLibs
                module.setExtractNativeLibs(origExtract)

                callback.onLog(LEVEL_INFO, "Repackaging APK...")
                module.writeApk(unsignedFile)
            } finally {
                module.close()
            }

            checkCancelled(cancel)
            outputFile.parentFile?.mkdirs()
            if (!options.signApk) {
                callback.onLog(LEVEL_WARN, "Signing disabled; saving unsigned APK.")
                unsignedFile.copyTo(outputFile, overwrite = true)
            } else {
                ApkSigningHelper.signApk(
                    context = context,
                    unsignedFile = unsignedFile,
                    outputFile = outputFile,
                    keystoreId = options.activeKeystoreId,
                    createdBy = "ZApp Inject Lib",
                    onLog = { msg -> callback.onLog(LEVEL_INFO, msg) }
                )
            }

            callback.onLog(LEVEL_INFO, "Output size: ${SplitSelector.formatSize(outputFile.length())}")
            callback.onLog(LEVEL_OUT, "Out: ${outputFile.absolutePath}")
            callback.onLog(LEVEL_DONE, "Task Completed!")
            return InjectResult(
                outputFile = outputFile,
                packageName = packageName,
                abi = elfInfo.abi,
                libName = libName,
                targetClassDescriptor = targetDescriptor
            )
        } finally {
            workDir.deleteRecursively()
        }
    }

    private fun resolveTargetDescriptor(module: ApkModule, options: InjectConfig.Options): String {
        val manifest = if (module.hasAndroidManifest()) module.androidManifest else null
        val pkg = manifest?.packageName

        return when (options.targetMode) {
            TargetEntryMode.MAIN_ACTIVITY -> {
                val raw = manifest?.mainActivityClassName?.takeIf { it.isNotBlank() }
                    ?: throw IOException(
                        "MainActivity not declared in AndroidManifest. Choose Application or Custom Class in Settings."
                    )
                DexOnCreateInjector.normalizeClassDescriptor(raw, pkg)
            }
            TargetEntryMode.APPLICATION -> {
                val raw = manifest?.applicationClassName?.takeIf { it.isNotBlank() }
                    ?: throw IOException(
                        "Custom Application class not declared in AndroidManifest. Use MainActivity or Custom Class."
                    )
                DexOnCreateInjector.normalizeClassDescriptor(raw, pkg)
            }
            TargetEntryMode.CUSTOM -> {
                val raw = options.customClass.trim()
                if (raw.isEmpty()) {
                    throw IOException("Custom target class is blank. Configure it in Settings.")
                }
                DexOnCreateInjector.normalizeClassDescriptor(raw, pkg)
            }
        }
    }

    private fun checkExistingAbis(module: ApkModule, newAbi: String, callback: AntiSplitCallback) {
        val zipMap = module.zipEntryMap
        val existingAbis = HashSet<String>()
        for (source in zipMap.listInputSources()) {
            val alias = source.alias ?: continue
            if (alias.startsWith("lib/") && alias.count { it == '/' } >= 2) {
                existingAbis.add(alias.substringAfter("lib/").substringBefore('/'))
            }
        }
        if (existingAbis.isNotEmpty() && newAbi !in existingAbis) {
            callback.onLog(
                LEVEL_WARN,
                "APK native libs only contain $existingAbis; adding lib/$newAbi/ separately may not load on mismatched devices."
            )
        }
    }

    private fun addNativeLibrary(
        module: ApkModule,
        abi: String,
        entrySoName: String,
        soFile: File,
        callback: AntiSplitCallback
    ) {
        val path = "lib/$abi/$entrySoName"
        val soBytes = soFile.readBytes()
        val source = ByteInputSource(soBytes, path)
        module.zipEntryMap.add(source)
        callback.onLog(LEVEL_INFO, "Added native lib: $path (${SplitSelector.formatSize(soBytes.size.toLong())})")
    }

    private fun patchDexOnCreate(
        module: ApkModule,
        targetDescriptor: String,
        libName: String,
        timing: InjectTiming,
        callback: AntiSplitCallback
    ) {
        val zipMap = module.zipEntryMap
        val dexSources = zipMap.listInputSources()
            .filter { src ->
                val alias = src.alias ?: return@filter false
                DEX_NAME_REGEX.matches(alias)
            }
            .sortedBy { it.alias }

        if (dexSources.isEmpty()) {
            throw IOException("No classes*.dex found inside APK.")
        }

        for (dexSource in dexSources) {
            val dexName = dexSource.alias!!
            val originalBytes = readInputSourceBytes(dexSource)
            val result = DexOnCreateInjector.injectIntoDexBytes(
                dexBytes = originalBytes,
                targetDescriptor = targetDescriptor,
                libName = libName,
                timing = timing
            ) ?: continue

            when {
                result.alreadyPresent -> {
                    callback.onLog(LEVEL_INFO, "Load call for \"$libName\" already present in $dexName.")
                }
                result.createdOnCreate -> {
                    val patched = ByteInputSource(result.modifiedDexBytes, dexName)
                    patched.method = ZipEntry.DEFLATED
                    zipMap.add(patched)
                    callback.onLog(
                        LEVEL_INFO,
                        "Synthesized onCreate in $dexName with System.loadLibrary(\"$libName\")."
                    )
                }
                else -> {
                    val patched = ByteInputSource(result.modifiedDexBytes, dexName)
                    patched.method = ZipEntry.DEFLATED
                    zipMap.add(patched)
                    callback.onLog(
                        LEVEL_INFO,
                        "Injected System.loadLibrary(\"$libName\") into $dexName (v${result.usedRegister})."
                    )
                }
            }
            return
        }

        throw IOException("Target class not found in any classes*.dex: $targetDescriptor")
    }

    private fun readInputSourceBytes(source: InputSource): ByteArray {
        val out = ByteArrayOutputStream()
        source.openStream().use { input -> input.copyTo(out) }
        return out.toByteArray()
    }

    private fun checkCancelled(cancel: AtomicBoolean) {
        if (cancel.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("Task cancelled.")
        }
    }
}
