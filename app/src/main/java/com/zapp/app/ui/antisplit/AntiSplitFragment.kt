package com.zapp.app.ui.antisplit

import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitConfig
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.KeystoreStore
import com.zapp.app.antisplit.SplitEntryInfo
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.databinding.DialogAntisplitSettingsBinding
import com.zapp.app.databinding.DialogAntisplitSplitsBinding
import com.zapp.app.databinding.FragmentAntisplitBinding
import com.zapp.app.ui.common.PreparedLocalFile
import com.zapp.app.ui.common.ToolUiHelper
import com.zapp.app.ui.home.RecentActivity
import java.io.File
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

// AntiSplit screen: merges .apks/.apkm/.xapk bundles into a standalone APK with realtime logs.
class AntiSplitFragment : Fragment() {

    private var binding: FragmentAntisplitBinding? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val cancelFlag = AtomicBoolean(false)

    @Volatile
    private var running = false
    private var pickedUri: Uri? = null
    private var pickedName: String? = null
    private var lastAppliedHeight = -1

    private val bundlePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onBundlePicked(uri)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentAntisplitBinding.inflate(inflater, container, false)
        binding = viewBinding

        viewBinding.antiSplitRoot.addOnLayoutChangeListener { root, _, _, _, _, _, _, _, _ ->
            if (root.height > 0 && root.height != lastAppliedHeight) {
                lastAppliedHeight = root.height
                ToolUiHelper.applyProportionalSpacing(
                    this,
                    viewBinding.rowInput,
                    viewBinding.panelConsole,
                    root.height
                )
            }
        }
        viewBinding.btnPickFile.setOnClickListener { bundlePicker.launch(arrayOf("*/*")) }
        viewBinding.btnSettings.setOnClickListener { showSettingsDialog() }
        viewBinding.btnMerge.setOnClickListener { onMergeClicked() }
        return viewBinding.root
    }

    override fun onDestroyView() {
        cancelFlag.set(true)
        worker.shutdownNow()
        super.onDestroyView()
        binding = null
    }

    private fun onBundlePicked(uri: Uri) {
        val viewBinding = binding ?: return
        val name = ToolUiHelper.queryDisplayName(requireContext(), uri)
            ?: "bundle_${System.currentTimeMillis()}.apks"
        val realPath = ToolUiHelper.resolveRealPath(uri)
        pickedUri = uri
        pickedName = name
        viewBinding.etInputPath.setText(realPath ?: name)
    }

    private fun onMergeClicked() {
        if (running) {
            cancelFlag.set(true)
            appendLog(AntiSplitEngine.LEVEL_WARN, "Cancelling...")
            return
        }
        val viewBinding = binding ?: return
        val typed = viewBinding.etInputPath.text.toString().trim()
        val uri = pickedUri
        if (typed.isEmpty() && uri == null) {
            appendLog(AntiSplitEngine.LEVEL_ERROR, getString(R.string.antisplit_select_first))
            return
        }
        val hasPerm = ToolUiHelper.ensureStorageAccess(this, "MERGE", 43) { msg ->
            appendLog(AntiSplitEngine.LEVEL_WARN, msg)
        }
        if (!hasPerm) return

        val options = AntiSplitConfig(requireContext()).snapshot()
        viewBinding.tvLog.text = ""
        setRunning(true)
        cancelFlag.set(false)
        appendLog(AntiSplitEngine.LEVEL_INFO, "Inspecting split archive...")

        val appCtx = requireContext().applicationContext
        worker.execute {
            try {
                val prepared = ToolUiHelper.prepareLocalFile(
                    context = appCtx,
                    typedPath = typed,
                    uri = uri,
                    pickedDisplayName = pickedName,
                    fallbackName = "bundle.apks",
                    tempPrefix = "antisplit_src",
                    tempExt = "zip"
                )
                val entries = AntiSplitEngine.listApkEntries(prepared.file)
                if (entries.isEmpty()) {
                    if (prepared.deleteTemp) prepared.file.delete()
                    activity?.runOnUiThread {
                        setRunning(false)
                        appendLog(AntiSplitEngine.LEVEL_ERROR, getString(R.string.antisplit_no_splits))
                    }
                    return@execute
                }

                when (options.splitMode) {
                    AntiSplitConfig.SplitMode.DEVICE -> {
                        val picked = SplitSelector.defaultSelectedSplits(
                            entries = entries.map { it.name },
                            supportedAbis = Build.SUPPORTED_ABIS.toList(),
                            localeLanguage = Locale.getDefault().language
                        )
                        runMergeOnWorker(prepared, picked, options)
                    }
                    AntiSplitConfig.SplitMode.ALL -> {
                        runMergeOnWorker(prepared, entries.map { it.name }.toSet(), options)
                    }
                    AntiSplitConfig.SplitMode.ASK -> {
                        activity?.runOnUiThread {
                            if (binding == null) {
                                if (prepared.deleteTemp) prepared.file.delete()
                                return@runOnUiThread
                            }
                            showSplitPickerDialog(prepared, entries, options)
                        }
                    }
                }
            } catch (t: Throwable) {
                activity?.runOnUiThread {
                    setRunning(false)
                    appendLog(AntiSplitEngine.LEVEL_ERROR, ToolUiHelper.formatErrorChain(t))
                }
            }
        }
    }

    private fun showSplitPickerDialog(
        prepared: PreparedLocalFile,
        entries: List<SplitEntryInfo>,
        options: AntiSplitConfig.Options
    ) {
        val host = activity ?: run {
            if (prepared.deleteTemp) prepared.file.delete()
            setRunning(false)
            return
        }
        val dialogBinding = DialogAntisplitSplitsBinding.inflate(layoutInflater)
        dialogBinding.tvSplitsTitle.text = prepared.displayName

        val defaults = SplitSelector.defaultSelectedSplits(
            entries = entries.map { it.name },
            supportedAbis = Build.SUPPORTED_ABIS.toList(),
            localeLanguage = Locale.getDefault().language
        )
        val boxes = ArrayList<Pair<String, CheckBox>>(entries.size)
        for (info in entries) {
            val cb = CheckBox(ContextThemeWrapper(host, R.style.DumperCheck)).apply {
                text = "${info.name} (${SplitSelector.formatSize(info.sizeBytes)})"
                isChecked = info.name in defaults
                setTextColor(ContextCompat.getColor(host, R.color.text_primary))
                buttonTintList = ContextCompat.getColorStateList(host, R.color.accent)
            }
            dialogBinding.llSplitItems.addView(cb)
            boxes.add(info.name to cb)
        }

        val dialog = ToolUiHelper.customDialog(this, host, dialogBinding.root)
        var started = false

        dialogBinding.btnPresetDevice.setOnClickListener {
            for ((name, cb) in boxes) cb.isChecked = name in defaults
        }
        dialogBinding.btnPresetAll.setOnClickListener {
            for ((_, cb) in boxes) cb.isChecked = true
        }
        dialogBinding.btnSplitsCancel.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnSplitsMerge.setOnClickListener {
            val chosen = boxes.filter { it.second.isChecked }.map { it.first }.toSet()
            if (chosen.isEmpty()) {
                toast(getString(R.string.antisplit_select_at_least_one))
                return@setOnClickListener
            }
            started = true
            dialog.dismiss()
            worker.execute { runMergeOnWorker(prepared, chosen, options) }
        }
        dialog.setOnDismissListener {
            if (!started) {
                if (prepared.deleteTemp) prepared.file.delete()
                setRunning(false)
                appendLog(AntiSplitEngine.LEVEL_WARN, "Cancelled.")
            }
        }
        dialog.show()
    }

    private fun runMergeOnWorker(
        prepared: PreparedLocalFile,
        selectedEntries: Set<String>,
        options: AntiSplitConfig.Options
    ) {
        val appContext = requireContext().applicationContext
        val ksName = options.activeKeystoreId.takeIf { it.isNotEmpty() }
            ?.let { KeystoreStore.findById(appContext, it)?.name }
        val outDir = File(Environment.getExternalStorageDirectory(), "ZApp/AntiSplit")
        val outFile = SplitSelector.buildOverwriteOutputFile(
            outDir = outDir,
            inputName = prepared.displayName,
            actionTag = "merged",
            signApk = options.signApk,
            keystoreId = options.activeKeystoreId,
            keystoreName = ksName
        )
        var error: String? = null

        try {
            AntiSplitEngine.merge(
                context = appContext,
                archiveFile = prepared.file,
                selectedEntries = selectedEntries,
                outputFile = outFile,
                options = options,
                cancel = cancelFlag,
                callback = object : AntiSplitCallback {
                    override fun onLog(level: Int, message: String) {
                        activity?.runOnUiThread { appendLog(level, message) }
                    }
                }
            )
        } catch (t: Throwable) {
            error = ToolUiHelper.formatErrorChain(t)
        } finally {
            if (prepared.deleteTemp) prepared.file.delete()
        }

        activity?.runOnUiThread {
            setRunning(false)
            when {
                error == null -> {
                    RecentActivity.add(appContext, "AntiSplit - ${outFile.name}")
                    if (options.autoInstall) {
                        if (options.signApk) {
                            context?.let { ToolUiHelper.launchSystemInstaller(it, outFile) }
                        } else {
                            appendLog(AntiSplitEngine.LEVEL_WARN, "Auto-install skipped: APK is unsigned.")
                        }
                    }
                }
                error!!.contains("cancelled", ignoreCase = true) -> {
                    appendLog(AntiSplitEngine.LEVEL_WARN, "Task cancelled.")
                }
                else -> {
                    appendLog(AntiSplitEngine.LEVEL_ERROR, error!!)
                }
            }
        }
    }

    private fun showSettingsDialog() {
        val host = activity ?: return
        val config = AntiSplitConfig(host)
        val dialogBinding = DialogAntisplitSettingsBinding.inflate(layoutInflater)
        var activeKeystoreId = config.activeKeystoreId
        var nativeMode = config.nativeLibsMode

        fun syncDynamicFields() {
            val selectedKs = activeKeystoreId.takeIf { it.isNotEmpty() }
                ?.let { KeystoreStore.findById(host, it) }
            dialogBinding.tvActiveKeystore.text = selectedKs?.let { "${it.name} (${it.alias})" }
                ?: getString(R.string.antisplit_key_builtin)
            dialogBinding.layoutKeySource.visibility =
                if (dialogBinding.cbSignApk.isChecked) View.VISIBLE else View.GONE
            dialogBinding.tvNativeLibsMode.text = when (nativeMode) {
                AntiSplitConfig.NativeLibsMode.ORIGINAL -> getString(R.string.antisplit_native_original)
                AntiSplitConfig.NativeLibsMode.UNCOMPRESSED -> getString(R.string.antisplit_native_false)
                AntiSplitConfig.NativeLibsMode.COMPRESSED -> getString(R.string.antisplit_native_true)
            }
        }

        fun loadFromOptions(opts: AntiSplitConfig.Options) {
            dialogBinding.rgSplitMode.check(
                when (opts.splitMode) {
                    AntiSplitConfig.SplitMode.DEVICE -> R.id.rbModeDevice
                    AntiSplitConfig.SplitMode.ALL -> R.id.rbModeAll
                    AntiSplitConfig.SplitMode.ASK -> R.id.rbModeAsk
                }
            )
            nativeMode = opts.nativeLibsMode
            dialogBinding.cbCopyObb.isChecked = opts.copyObb
            dialogBinding.cbCleanMeta.isChecked = opts.cleanMeta
            dialogBinding.cbAutoInstall.isChecked = opts.autoInstall
            dialogBinding.cbSignApk.isChecked = opts.signApk
            activeKeystoreId = opts.activeKeystoreId
            syncDynamicFields()
        }

        loadFromOptions(config.snapshot())

        dialogBinding.btnNativeLibsMode.setOnClickListener {
            val values = AntiSplitConfig.NativeLibsMode.values()
            nativeMode = values[(values.indexOf(nativeMode) + 1) % values.size]
            syncDynamicFields()
        }

        val openKeystoreManager = View.OnClickListener {
            ToolUiHelper.showKeystoreManagerDialog(this, worker, activeKeystoreId) { selectedId ->
                activeKeystoreId = selectedId
                syncDynamicFields()
            }
        }
        dialogBinding.btnActiveKeystore.setOnClickListener(openKeystoreManager)
        dialogBinding.btnManageKeystores.setOnClickListener(openKeystoreManager)
        dialogBinding.cbSignApk.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }

        val dialog = ToolUiHelper.customDialog(this, host, dialogBinding.root)
        dialogBinding.btnResetSettings.setOnClickListener {
            config.reset()
            loadFromOptions(AntiSplitConfig.Options())
        }
        dialogBinding.btnCancelSettings.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnSaveSettings.setOnClickListener {
            config.splitMode = when (dialogBinding.rgSplitMode.checkedRadioButtonId) {
                R.id.rbModeAll -> AntiSplitConfig.SplitMode.ALL
                R.id.rbModeAsk -> AntiSplitConfig.SplitMode.ASK
                else -> AntiSplitConfig.SplitMode.DEVICE
            }
            config.nativeLibsMode = nativeMode
            config.copyObb = dialogBinding.cbCopyObb.isChecked
            config.cleanMeta = dialogBinding.cbCleanMeta.isChecked
            config.autoInstall = dialogBinding.cbAutoInstall.isChecked
            config.signApk = dialogBinding.cbSignApk.isChecked
            config.activeKeystoreId = activeKeystoreId
            dialog.dismiss()
        }
        dialog.show()
    }

    private fun setRunning(value: Boolean) {
        running = value
        val viewBinding = binding ?: return
        viewBinding.btnMerge.text = getString(
            if (value) R.string.antisplit_cancel else R.string.antisplit_merge
        )
        viewBinding.btnSettings.isEnabled = !value
        viewBinding.btnSettings.alpha = if (value) 0.45f else 1f
        viewBinding.btnPickFile.isEnabled = !value
    }

    private fun appendLog(level: Int, raw: String) {
        val viewBinding = binding ?: return
        val ctx = context ?: return
        ToolUiHelper.appendColoredLog(ctx, viewBinding.tvLog, viewBinding.logScroll, level, raw)
    }

    private fun toast(message: String) {
        Toast.makeText(requireContext(), message, Toast.LENGTH_SHORT).show()
    }
}
