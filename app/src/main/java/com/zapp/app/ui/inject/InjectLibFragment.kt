package com.zapp.app.ui.inject

import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitConfig.NativeLibsMode
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.KeystoreStore
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.databinding.DialogClassPickerBinding
import com.zapp.app.databinding.DialogInjectSettingsBinding
import com.zapp.app.databinding.FragmentInjectLibBinding
import com.zapp.app.inject.ApkClassScanner
import com.zapp.app.inject.EntryClassCandidate
import com.zapp.app.inject.InjectConfig
import com.zapp.app.inject.InjectEngine
import com.zapp.app.inject.InjectTiming
import com.zapp.app.inject.ModMenuApkInjector
import com.zapp.app.inject.ModMenuLaunchMode
import com.zapp.app.inject.TargetEntryMode
import com.zapp.app.ui.common.PreparedLocalFile
import com.zapp.app.ui.common.ToolUiHelper
import com.zapp.app.ui.home.RecentActivity
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

// Inject Lib screen: injects a .so library and System.loadLibrary("<name>") call into target onCreate.
class InjectLibFragment : Fragment() {

    private var binding: FragmentInjectLibBinding? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val cancelFlag = AtomicBoolean(false)

    @Volatile
    private var running = false
    private var apkUri: Uri? = null
    private var apkDisplayName: String? = null
    private var soUri: Uri? = null
    private var soDisplayName: String? = null
    private var lastAppliedHeight = -1

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onApkPicked(uri)
    }

    private val soPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onSoPicked(uri)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentInjectLibBinding.inflate(inflater, container, false)
        binding = viewBinding

        viewBinding.injectRoot.addOnLayoutChangeListener { root, _, _, _, _, _, _, _, _ ->
            if (root.height > 0 && root.height != lastAppliedHeight) {
                lastAppliedHeight = root.height
                ToolUiHelper.applyProportionalSpacing(
                    this,
                    viewBinding.rowInputApk,
                    viewBinding.panelConsole,
                    root.height
                )
            }
        }
        viewBinding.btnPickApk.setOnClickListener { apkPicker.launch(arrayOf("*/*")) }
        viewBinding.btnPickSo.setOnClickListener { soPicker.launch(arrayOf("*/*")) }
        viewBinding.btnSettings.setOnClickListener { showSettingsDialog() }
        viewBinding.btnInject.setOnClickListener { onInjectClicked() }
        return viewBinding.root
    }

    override fun onDestroyView() {
        cancelFlag.set(true)
        worker.shutdownNow()
        super.onDestroyView()
        binding = null
    }

    private fun onApkPicked(uri: Uri) {
        val viewBinding = binding ?: return
        val name = ToolUiHelper.queryDisplayName(requireContext(), uri)
            ?: "app_${System.currentTimeMillis()}.apk"
        apkUri = uri
        apkDisplayName = name
        viewBinding.etApkPath.setText(ToolUiHelper.resolveRealPath(uri) ?: name)
    }

    private fun onSoPicked(uri: Uri) {
        val viewBinding = binding ?: return
        val name = ToolUiHelper.queryDisplayName(requireContext(), uri)
            ?: "libmod_${System.currentTimeMillis()}.so"
        soUri = uri
        soDisplayName = name
        viewBinding.etSoPath.setText(ToolUiHelper.resolveRealPath(uri) ?: name)
    }

    private fun onInjectClicked() {
        if (running) {
            cancelFlag.set(true)
            appendLog(AntiSplitEngine.LEVEL_WARN, "Cancelling...")
            return
        }
        val viewBinding = binding ?: return
        val typedApk = viewBinding.etApkPath.text.toString().trim()
        val typedSo = viewBinding.etSoPath.text.toString().trim()
        if ((typedApk.isEmpty() && apkUri == null) || (typedSo.isEmpty() && soUri == null)) {
            appendLog(AntiSplitEngine.LEVEL_ERROR, getString(R.string.inject_select_both))
            return
        }

        val hasPerm = ToolUiHelper.ensureStorageAccess(this, "INJECT", 44) { msg ->
            appendLog(AntiSplitEngine.LEVEL_WARN, msg)
        }
        if (!hasPerm) return

        val options = InjectConfig(requireContext()).snapshot()
        viewBinding.tvLog.text = ""
        setRunning(true)
        cancelFlag.set(false)
        appendLog(AntiSplitEngine.LEVEL_INFO, "Preparing files...")

        val appCtx = requireContext().applicationContext
        val curApkUri = apkUri
        val curApkName = apkDisplayName
        val curSoUri = soUri
        val curSoName = soDisplayName

        worker.execute {
            var prepApk: PreparedLocalFile? = null
            var prepSo: PreparedLocalFile? = null
            var error: String? = null
            var outFile: File? = null

            try {
                prepApk = ToolUiHelper.prepareLocalFile(
                    context = appCtx,
                    typedPath = typedApk,
                    uri = curApkUri,
                    pickedDisplayName = curApkName,
                    fallbackName = "target.apk",
                    tempPrefix = "inject_src",
                    tempExt = "apk"
                )
                prepSo = ToolUiHelper.prepareLocalFile(
                    context = appCtx,
                    typedPath = typedSo,
                    uri = curSoUri,
                    pickedDisplayName = curSoName,
                    fallbackName = "payload",
                    tempPrefix = "inject_payload",
                    tempExt = "bin"
                )

                val outDir = File(Environment.getExternalStorageDirectory(), "ZApp/Inject")
                val baseStem = prepApk.displayName.removeSuffix(".apk").removeSuffix(".APK")
                val isModMenuApk = isApkPayload(prepSo.file, prepSo.displayName)
                val outName = if (isModMenuApk) "${baseStem}_modmenu.apk" else "${baseStem}_injected.apk"
                val finalOut = SplitSelector.uniqueOutputFile(outDir, outName)
                outFile = finalOut

                val callback = object : AntiSplitCallback {
                    override fun onLog(level: Int, message: String) {
                        activity?.runOnUiThread { appendLog(level, message) }
                    }
                }
                if (isModMenuApk) {
                    InjectEngine.injectModMenuApk(
                        context = appCtx,
                        apkFile = prepApk.file,
                        modApkFile = prepSo.file,
                        modDisplayName = prepSo.displayName,
                        outputFile = finalOut,
                        options = options,
                        cancel = cancelFlag,
                        callback = callback
                    )
                } else {
                    InjectEngine.inject(
                        context = appCtx,
                        apkFile = prepApk.file,
                        soFile = prepSo.file,
                        soDisplayName = prepSo.displayName,
                        outputFile = finalOut,
                        options = options,
                        cancel = cancelFlag,
                        callback = callback
                    )
                }
            } catch (t: Throwable) {
                error = ToolUiHelper.formatErrorChain(t)
            } finally {
                if (prepApk?.deleteTemp == true) prepApk.file.delete()
                if (prepSo?.deleteTemp == true) prepSo.file.delete()
            }

            val savedFile = outFile
            activity?.runOnUiThread {
                setRunning(false)
                when {
                    error == null && savedFile != null -> {
                        RecentActivity.add(appCtx, "Inject Lib - ${savedFile.name}")
                        if (options.autoInstall) {
                            if (options.signApk) {
                                context?.let { ToolUiHelper.launchSystemInstaller(it, savedFile) }
                            } else {
                                appendLog(
                                    AntiSplitEngine.LEVEL_WARN,
                                    "Auto-install skipped: APK is unsigned."
                                )
                            }
                        }
                    }
                    error?.contains("cancelled", ignoreCase = true) == true -> {
                        appendLog(AntiSplitEngine.LEVEL_WARN, "Task cancelled.")
                    }
                    else -> {
                        appendLog(AntiSplitEngine.LEVEL_ERROR, error ?: "Unknown error.")
                    }
                }
            }
        }
    }

    private fun showSettingsDialog() {
        val host = activity ?: return
        val config = InjectConfig(host)
        val dialogBinding = DialogInjectSettingsBinding.inflate(layoutInflater)
        var activeKeystoreId = config.activeKeystoreId
        var nativeMode = config.nativeLibsMode

        fun syncDynamicFields() {
            val selectedKs = activeKeystoreId.takeIf { it.isNotEmpty() }
                ?.let { KeystoreStore.findById(host, it) }
            dialogBinding.tvActiveKeystore.text = selectedKs?.let { "${it.name} (${it.alias})" }
                ?: getString(R.string.antisplit_key_builtin)
            dialogBinding.layoutKeySource.visibility =
                if (dialogBinding.cbSignApk.isChecked) View.VISIBLE else View.GONE
            dialogBinding.layoutCustomClass.visibility =
                if (dialogBinding.rbTargetCustom.isChecked) View.VISIBLE else View.GONE
            dialogBinding.layoutCustomModEntry.visibility =
                if (dialogBinding.rbModMenuCustom.isChecked) View.VISIBLE else View.GONE
            dialogBinding.tvNativeLibsMode.text = when (nativeMode) {
                NativeLibsMode.ORIGINAL -> getString(R.string.antisplit_native_original)
                NativeLibsMode.UNCOMPRESSED -> getString(R.string.antisplit_native_false)
                NativeLibsMode.COMPRESSED -> getString(R.string.antisplit_native_true)
            }
        }

        fun loadFromOptions(opts: InjectConfig.Options) {
            dialogBinding.rgTargetEntry.check(
                when (opts.targetMode) {
                    TargetEntryMode.MAIN_ACTIVITY -> R.id.rbTargetMain
                    TargetEntryMode.APPLICATION -> R.id.rbTargetApp
                    TargetEntryMode.CUSTOM -> R.id.rbTargetCustom
                }
            )
            dialogBinding.etCustomClass.setText(opts.customClass)
            dialogBinding.rgTiming.check(
                when (opts.timing) {
                    InjectTiming.AFTER_SUPER -> R.id.rbTimingAfter
                    InjectTiming.BEFORE_SUPER -> R.id.rbTimingBefore
                }
            )
            dialogBinding.rgModMenuMode.check(
                when (opts.modMenuMode) {
                    ModMenuLaunchMode.AUTO_START -> R.id.rbModMenuAuto
                    ModMenuLaunchMode.MAIN_START -> R.id.rbModMenuMain
                    ModMenuLaunchMode.START_WITHOUT_PERMISSION -> R.id.rbModMenuNoPerm
                    ModMenuLaunchMode.CUSTOM -> R.id.rbModMenuCustom
                }
            )
            dialogBinding.etCustomModEntry.setText(opts.customModEntry)
            nativeMode = opts.nativeLibsMode
            dialogBinding.cbSignApk.isChecked = opts.signApk
            dialogBinding.cbAutoInstall.isChecked = opts.autoInstall
            activeKeystoreId = opts.activeKeystoreId
            syncDynamicFields()
        }

        loadFromOptions(config.snapshot())

        dialogBinding.rgTargetEntry.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }
        dialogBinding.rgModMenuMode.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }
        dialogBinding.cbSignApk.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }
        dialogBinding.btnNativeLibsMode.setOnClickListener {
            val values = NativeLibsMode.values()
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
        dialogBinding.btnScanApkClasses.setOnClickListener {
            showClassPickerDialog { pickedClass ->
                dialogBinding.etCustomClass.setText(pickedClass)
            }
        }
        dialogBinding.btnScanModEntries.setOnClickListener {
            showModEntryPickerDialog { pickedEntry ->
                dialogBinding.etCustomModEntry.setText(pickedEntry)
            }
        }

        val dialog = ToolUiHelper.customDialog(this, host, dialogBinding.root)
        dialogBinding.btnResetSettings.setOnClickListener {
            config.reset()
            loadFromOptions(InjectConfig.Options())
        }
        dialogBinding.btnCancelSettings.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnSaveSettings.setOnClickListener {
            config.targetMode = when (dialogBinding.rgTargetEntry.checkedRadioButtonId) {
                R.id.rbTargetApp -> TargetEntryMode.APPLICATION
                R.id.rbTargetCustom -> TargetEntryMode.CUSTOM
                else -> TargetEntryMode.MAIN_ACTIVITY
            }
            config.customClass = dialogBinding.etCustomClass.text.toString().trim()
            config.timing = when (dialogBinding.rgTiming.checkedRadioButtonId) {
                R.id.rbTimingBefore -> InjectTiming.BEFORE_SUPER
                else -> InjectTiming.AFTER_SUPER
            }
            config.modMenuMode = when (dialogBinding.rgModMenuMode.checkedRadioButtonId) {
                R.id.rbModMenuMain -> ModMenuLaunchMode.MAIN_START
                R.id.rbModMenuNoPerm -> ModMenuLaunchMode.START_WITHOUT_PERMISSION
                R.id.rbModMenuCustom -> ModMenuLaunchMode.CUSTOM
                else -> ModMenuLaunchMode.AUTO_START
            }
            config.customModEntry = dialogBinding.etCustomModEntry.text.toString().trim()
            config.nativeLibsMode = nativeMode
            config.signApk = dialogBinding.cbSignApk.isChecked
            config.autoInstall = dialogBinding.cbAutoInstall.isChecked
            config.activeKeystoreId = activeKeystoreId
            dialog.dismiss()
        }
        dialog.show()
    }

    private fun showClassPickerDialog(onPicked: (String) -> Unit) {
        val host = activity ?: return
        val typedApk = binding?.etApkPath?.text?.toString()?.trim().orEmpty()
        val pickedApkUri = apkUri
        if (typedApk.isEmpty() && pickedApkUri == null) {
            Toast.makeText(host, R.string.inject_picker_select_apk_first, Toast.LENGTH_SHORT).show()
            return
        }
        showAsyncListPicker(
            title = getString(R.string.inject_picker_title),
            scan = { cancel ->
                val res = ApkClassScanner.scanFromUriOrPath(host.applicationContext, typedApk, pickedApkUri, cancel)
                res.packageName to res.entries
            },
            onPicked = onPicked
        )
    }

    private fun showModEntryPickerDialog(onPicked: (String) -> Unit) {
        val host = activity ?: return
        val typedMod = binding?.etSoPath?.text?.toString()?.trim().orEmpty()
        val pickedModUri = soUri
        if (typedMod.isEmpty() && pickedModUri == null) {
            Toast.makeText(host, R.string.inject_picker_select_mod_first, Toast.LENGTH_SHORT).show()
            return
        }
        showAsyncListPicker(
            title = getString(R.string.inject_picker_mod_title),
            scan = { cancel ->
                val list = ModMenuApkInjector.scanEntryMethodCandidates(
                    host.applicationContext,
                    typedMod,
                    pickedModUri,
                    cancel
                ).map { EntryClassCandidate(it.displaySpec, it.badge, it.rank) }
                null to list
            },
            onPicked = onPicked
        )
    }

    private fun showAsyncListPicker(
        title: String,
        scan: (AtomicBoolean) -> Pair<String?, List<EntryClassCandidate>>,
        onPicked: (String) -> Unit
    ) {
        val host = activity ?: return
        val pickerBinding = DialogClassPickerBinding.inflate(layoutInflater)
        pickerBinding.tvClassPickerTitle.text = title
        val adapter = ClassCandidateAdapter()
        pickerBinding.lvClasses.adapter = adapter
        pickerBinding.tvClassPickerStatus.text = getString(R.string.inject_picker_scanning)
        pickerBinding.progressScan.visibility = View.VISIBLE

        val dialog = ToolUiHelper.customDialog(this, host, pickerBinding.root)
        val scanCancel = AtomicBoolean(false)
        val mainHandler = Handler(Looper.getMainLooper())
        var allEntries: List<EntryClassCandidate> = emptyList()
        var pendingFilter: Runnable? = null

        fun applyFilterNow(query: String) {
            if (allEntries.isEmpty()) return
            val source = allEntries
            worker.execute {
                val (visible, total) = ApkClassScanner.filterEntries(source, query, maxResults = 250)
                if (scanCancel.get()) return@execute
                mainHandler.post {
                    if (scanCancel.get() || !dialog.isShowing) return@post
                    adapter.submit(visible)
                    pickerBinding.tvClassPickerStatus.text = when {
                        total == 0 -> getString(R.string.inject_picker_empty)
                        visible.size < total -> "Showing ${visible.size} of $total matches (type to narrow)"
                        else -> "Found $total item(s)"
                    }
                }
            }
        }

        pickerBinding.etSearchClass.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                pendingFilter?.let { mainHandler.removeCallbacks(it) }
                val q = s?.toString().orEmpty()
                val task = Runnable { applyFilterNow(q) }
                pendingFilter = task
                mainHandler.postDelayed(task, 120L)
            }
        })

        pickerBinding.lvClasses.setOnItemClickListener { _, _, position, _ ->
            onPicked(adapter.getItem(position).className)
            dialog.dismiss()
        }
        pickerBinding.btnCloseClassPicker.setOnClickListener { dialog.dismiss() }
        dialog.setOnDismissListener {
            scanCancel.set(true)
            pendingFilter?.let { mainHandler.removeCallbacks(it) }
        }
        dialog.show()

        worker.execute {
            try {
                val (pkg, entries) = scan(scanCancel)
                if (scanCancel.get()) return@execute
                allEntries = entries
                val currentQuery = pickerBinding.etSearchClass.text?.toString().orEmpty()
                val (visible, total) = ApkClassScanner.filterEntries(allEntries, currentQuery, maxResults = 250)
                mainHandler.post {
                    if (scanCancel.get() || !dialog.isShowing) return@post
                    pickerBinding.progressScan.visibility = View.GONE
                    adapter.submit(visible)
                    val pkgLabel = pkg?.let { "$it • " } ?: ""
                    pickerBinding.tvClassPickerStatus.text = when {
                        total == 0 -> getString(R.string.inject_picker_empty)
                        visible.size < total -> "${pkgLabel}Showing ${visible.size} of $total (type to filter)"
                        else -> "${pkgLabel}$total item(s)"
                    }
                }
            } catch (t: Throwable) {
                if (scanCancel.get()) return@execute
                val msg = ToolUiHelper.formatErrorChain(t)
                mainHandler.post {
                    if (scanCancel.get() || !dialog.isShowing) return@post
                    pickerBinding.progressScan.visibility = View.GONE
                    pickerBinding.tvClassPickerStatus.text = msg
                }
            }
        }
    }

    private inner class ClassCandidateAdapter : BaseAdapter() {
        private var items: List<EntryClassCandidate> = emptyList()

        fun submit(list: List<EntryClassCandidate>) {
            items = list
            notifyDataSetChanged()
        }

        override fun getCount(): Int = items.size
        override fun getItem(position: Int): EntryClassCandidate = items[position]
        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val row: View
            val holder: Pair<TextView, TextView>
            if (convertView == null) {
                row = layoutInflater.inflate(R.layout.item_class_candidate, parent, false)
                holder = row.findViewById<TextView>(R.id.tvClassName) to
                    row.findViewById<TextView>(R.id.tvClassBadge)
                row.tag = holder
            } else {
                row = convertView
                @Suppress("UNCHECKED_CAST")
                holder = row.tag as Pair<TextView, TextView>
            }
            val item = items[position]
            holder.first.text = item.className
            holder.second.text = item.badge
            val badgeColor = when (item.rank) {
                0, 1 -> R.color.pink
                2, 3 -> R.color.teal
                else -> R.color.text_secondary
            }
            holder.second.setTextColor(ContextCompat.getColor(row.context, badgeColor))
            return row
        }
    }

    private fun isApkPayload(file: File, displayName: String): Boolean {
        if (displayName.endsWith(".apk", ignoreCase = true)) return true
        val head = ByteArray(4)
        val n = file.inputStream().use { it.read(head) }
        return n >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte()
    }

    private fun setRunning(value: Boolean) {
        running = value
        val viewBinding = binding ?: return
        viewBinding.btnInject.text = getString(
            if (value) R.string.antisplit_cancel else R.string.inject_action
        )
        viewBinding.btnSettings.isEnabled = !value
        viewBinding.btnSettings.alpha = if (value) 0.45f else 1f
        viewBinding.btnPickApk.isEnabled = !value
        viewBinding.btnPickSo.isEnabled = !value
    }

    private fun appendLog(level: Int, raw: String) {
        val viewBinding = binding ?: return
        val ctx = context ?: return
        ToolUiHelper.appendColoredLog(ctx, viewBinding.tvLog, viewBinding.logScroll, level, raw)
    }
}
