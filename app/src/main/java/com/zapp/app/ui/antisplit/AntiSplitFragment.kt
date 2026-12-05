package com.zapp.app.ui.antisplit

import android.Manifest
import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitConfig
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.SplitEntryInfo
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.databinding.DialogAntisplitSettingsBinding
import com.zapp.app.databinding.DialogAntisplitSplitsBinding
import com.zapp.app.databinding.FragmentAntisplitBinding
import com.zapp.app.ui.home.RecentActivity
import java.io.File
import java.io.FileOutputStream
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
    private var pendingKeystoreTarget: EditText? = null
    private var lastAppliedHeight = -1

    private val bundlePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onBundlePicked(uri)
    }

    private val keystorePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onKeystorePicked(uri)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentAntisplitBinding.inflate(inflater, container, false)
        binding = viewBinding

        viewBinding.antiSplitRoot.addOnLayoutChangeListener { root, _, _, _, _, _, _, _, _ ->
            applyProportionalSpacing(viewBinding, root.height)
        }
        viewBinding.btnPickFile.setOnClickListener { bundlePicker.launch(arrayOf("*/*")) }
        viewBinding.btnSettings.setOnClickListener { showSettingsDialog() }
        viewBinding.btnMerge.setOnClickListener { onMergeClicked() }
        return viewBinding.root
    }

    override fun onDestroyView() {
        cancelFlag.set(true)
        worker.shutdownNow()
        pendingKeystoreTarget = null
        super.onDestroyView()
        binding = null
    }

    private fun applyProportionalSpacing(viewBinding: FragmentAntisplitBinding, rootHeight: Int) {
        if (rootHeight <= 0 || rootHeight == lastAppliedHeight) return
        lastAppliedHeight = rootHeight

        val menuButton = activity?.findViewById<View>(R.id.btn_menu)
        val fallbackMenuBottom = (64 * resources.displayMetrics.density).toInt()
        val menuBottom = if (menuButton != null && menuButton.bottom > 0) {
            menuButton.bottom
        } else {
            fallbackMenuBottom
        }
        val fivePercent = (rootHeight * 0.05f).toInt()

        val inputLp = viewBinding.rowInput.layoutParams as ViewGroup.MarginLayoutParams
        val targetInputTop = menuBottom + fivePercent
        if (inputLp.topMargin != targetInputTop) {
            inputLp.topMargin = targetInputTop
            viewBinding.rowInput.layoutParams = inputLp
        }

        val consoleLp = viewBinding.panelConsole.layoutParams as ViewGroup.MarginLayoutParams
        if (consoleLp.topMargin != fivePercent) {
            consoleLp.topMargin = fivePercent
            viewBinding.panelConsole.layoutParams = consoleLp
        }
    }

    private fun onBundlePicked(uri: Uri) {
        val viewBinding = binding ?: return
        val name = queryDisplayName(uri) ?: "bundle_${System.currentTimeMillis()}.apks"
        val realPath = resolveRealPath(uri)
        pickedUri = uri
        pickedName = name
        viewBinding.etInputPath.setText(realPath ?: name)
    }

    private fun onKeystorePicked(uri: Uri) {
        val target = pendingKeystoreTarget ?: return
        val realPath = resolveRealPath(uri)
        if (realPath != null && File(realPath).canRead()) {
            target.setText(realPath)
            return
        }
        val name = queryDisplayName(uri) ?: "custom.keystore"
        val dest = File(requireContext().filesDir, "antisplit_keystore_$name")
        try {
            requireContext().contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(dest).use { output -> input.copyTo(output) }
            }
            target.setText(dest.absolutePath)
        } catch (e: Exception) {
            toast(e.message ?: "Failed to import keystore")
        }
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
        if (!ensureStorageAccess()) return

        val options = AntiSplitConfig(requireContext()).snapshot()
        viewBinding.tvLog.text = ""
        setRunning(true)
        cancelFlag.set(false)
        appendLog(AntiSplitEngine.LEVEL_INFO, "Inspecting split archive...")

        worker.execute {
            try {
                val prepared = prepareArchiveFile(typed, uri)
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
                    appendLog(AntiSplitEngine.LEVEL_ERROR, t.message ?: t.toString())
                }
            }
        }
    }

    private data class PreparedArchive(
        val file: File,
        val displayName: String,
        val deleteTemp: Boolean
    )

    private fun prepareArchiveFile(typed: String, uri: Uri?): PreparedArchive {
        if (typed.isNotEmpty()) {
            val direct = File(typed)
            if (direct.isFile && direct.canRead()) {
                return PreparedArchive(direct, direct.name, deleteTemp = false)
            }
        }
        val safeUri = uri ?: throw IllegalArgumentException("Input file is not readable: $typed")
        val display = pickedName ?: queryDisplayName(safeUri) ?: "bundle.apks"
        val temp = File(requireContext().cacheDir, "antisplit_src_${System.currentTimeMillis()}.zip")
        requireContext().contentResolver.openInputStream(safeUri)?.use { input ->
            FileOutputStream(temp).use { output -> input.copyTo(output) }
        } ?: throw IllegalStateException("Unable to open selected file.")
        return PreparedArchive(temp, display, deleteTemp = true)
    }

    private fun showSplitPickerDialog(
        prepared: PreparedArchive,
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

        val entryNames = entries.map { it.name }
        val defaults = SplitSelector.defaultSelectedSplits(
            entries = entryNames,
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

        val dialog = customDialog(host, dialogBinding.root)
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
        prepared: PreparedArchive,
        selectedEntries: Set<String>,
        options: AntiSplitConfig.Options
    ) {
        val outDir = File(Environment.getExternalStorageDirectory(), "ZApp/AntiSplit")
        val outFile = SplitSelector.uniqueOutputFile(
            outDir,
            SplitSelector.buildOutputFileName(prepared.displayName)
        )
        val appContext = requireContext().applicationContext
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
            error = formatErrorChain(t)
        } finally {
            if (prepared.deleteTemp) prepared.file.delete()
        }

        activity?.runOnUiThread {
            setRunning(false)
            when {
                error == null -> {
                    RecentActivity.add(appContext, "AntiSplit - ${outFile.name}")
                    if (options.promptInstall && options.signApk) {
                        promptInstallApk(outFile)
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

    private fun promptInstallApk(apkFile: File) {
        val host = activity ?: return
        dialogBuilder(host)
            .setTitle(R.string.antisplit_install_title)
            .setMessage(getString(R.string.antisplit_install_body, apkFile.absolutePath))
            .setPositiveButton(R.string.antisplit_install) { _, _ -> launchApkInstaller(apkFile) }
            .setNegativeButton(R.string.antisplit_later, null)
            .show()
    }

    private fun launchApkInstaller(apkFile: File) {
        val context = requireContext()
        try {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.provider",
                apkFile
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            toast(e.message ?: "Unable to launch package installer")
        }
    }

    private fun showSettingsDialog() {
        val host = activity ?: return
        val config = AntiSplitConfig(host)
        val dialogBinding = DialogAntisplitSettingsBinding.inflate(layoutInflater)

        var nativeMode = config.nativeLibsMode
        var keySource = config.keySource

        fun nativeLabel(mode: AntiSplitConfig.NativeLibsMode): String = when (mode) {
            AntiSplitConfig.NativeLibsMode.ORIGINAL -> getString(R.string.antisplit_native_original)
            AntiSplitConfig.NativeLibsMode.UNCOMPRESSED -> getString(R.string.antisplit_native_false)
            AntiSplitConfig.NativeLibsMode.COMPRESSED -> getString(R.string.antisplit_native_true)
        }

        fun keyLabel(source: AntiSplitConfig.KeySource): String = when (source) {
            AntiSplitConfig.KeySource.BUILTIN -> getString(R.string.antisplit_key_builtin)
            AntiSplitConfig.KeySource.CUSTOM -> getString(R.string.antisplit_key_custom)
        }

        fun syncDynamicFields() {
            dialogBinding.tvNativeLibsMode.text = nativeLabel(nativeMode)
            dialogBinding.tvKeySource.text = keyLabel(keySource)
            val signingOn = dialogBinding.cbSignApk.isChecked
            dialogBinding.layoutKeySource.visibility = if (signingOn) View.VISIBLE else View.GONE
            dialogBinding.layoutCustomKeystore.visibility =
                if (signingOn && keySource == AntiSplitConfig.KeySource.CUSTOM) View.VISIBLE else View.GONE
        }

        fun loadFromOptions(opts: AntiSplitConfig.Options) {
            when (opts.splitMode) {
                AntiSplitConfig.SplitMode.DEVICE -> dialogBinding.rbModeDevice.isChecked = true
                AntiSplitConfig.SplitMode.ALL -> dialogBinding.rbModeAll.isChecked = true
                AntiSplitConfig.SplitMode.ASK -> dialogBinding.rbModeAsk.isChecked = true
            }
            nativeMode = opts.nativeLibsMode
            keySource = opts.keySource
            dialogBinding.cbCopyObb.isChecked = opts.copyObb
            dialogBinding.cbCleanMeta.isChecked = opts.cleanMeta
            dialogBinding.cbPromptInstall.isChecked = opts.promptInstall
            dialogBinding.cbSignApk.isChecked = opts.signApk
            dialogBinding.etKeystorePath.setText(opts.customKeystorePath)
            dialogBinding.etKeystorePass.setText(opts.customKeystorePass)
            dialogBinding.etKeyAlias.setText(opts.customKeyAlias)
            dialogBinding.etKeyPass.setText(opts.customKeyPass)
            syncDynamicFields()
        }

        loadFromOptions(config.snapshot())

        val nativeLabels = arrayOf(
            getString(R.string.antisplit_native_original),
            getString(R.string.antisplit_native_false),
            getString(R.string.antisplit_native_true)
        )
        val nativeModes = AntiSplitConfig.NativeLibsMode.entries.toTypedArray()

        dialogBinding.btnNativeLibsMode.setOnClickListener {
            dialogBuilder(host)
                .setTitle(R.string.antisplit_native_libs)
                .setItems(nativeLabels) { _, which ->
                    nativeMode = nativeModes[which]
                    syncDynamicFields()
                }
                .show()
        }

        val keyLabels = arrayOf(
            getString(R.string.antisplit_key_builtin),
            getString(R.string.antisplit_key_custom)
        )
        val keySources = AntiSplitConfig.KeySource.entries.toTypedArray()

        dialogBinding.btnKeySource.setOnClickListener {
            dialogBuilder(host)
                .setTitle(R.string.antisplit_key_source)
                .setItems(keyLabels) { _, which ->
                    keySource = keySources[which]
                    syncDynamicFields()
                }
                .show()
        }

        dialogBinding.cbSignApk.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }

        dialogBinding.btnPickKeystore.setOnClickListener {
            pendingKeystoreTarget = dialogBinding.etKeystorePath
            keystorePicker.launch(arrayOf("*/*"))
        }

        val dialog = customDialog(host, dialogBinding.root)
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
            config.promptInstall = dialogBinding.cbPromptInstall.isChecked
            config.signApk = dialogBinding.cbSignApk.isChecked
            config.keySource = keySource
            config.customKeystorePath = dialogBinding.etKeystorePath.text.toString().trim()
            config.customKeystorePass = dialogBinding.etKeystorePass.text.toString()
            config.customKeyAlias = dialogBinding.etKeyAlias.text.toString().trim()
            config.customKeyPass = dialogBinding.etKeyPass.text.toString()
            dialog.dismiss()
        }
        dialog.setOnDismissListener { pendingKeystoreTarget = null }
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

    private fun ensureStorageAccess(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (Environment.isExternalStorageManager()) return true
            dialogBuilder(requireContext())
                .setTitle(R.string.dumper_need_access_title)
                .setMessage(R.string.dumper_need_access_body)
                .setPositiveButton(R.string.dumper_grant) { _, _ ->
                    try {
                        startActivity(
                            Intent(
                                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                                Uri.parse("package:${requireContext().packageName}")
                            )
                        )
                    } catch (e: Exception) {
                        startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                    }
                }
                .setNegativeButton(R.string.dumper_cancel, null)
                .show()
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
            ContextCompat.checkSelfPermission(
                requireContext(),
                Manifest.permission.WRITE_EXTERNAL_STORAGE
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 43)
            appendLog(AntiSplitEngine.LEVEL_WARN, "Grant storage permission, then press MERGE again.")
            return false
        }
        return true
    }

    private fun resolveRealPath(uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        val docId = try {
            DocumentsContract.getDocumentId(uri)
        } catch (e: Exception) {
            null
        } ?: return null
        if (docId.startsWith("raw:")) return docId.removePrefix("raw:")
        if (uri.authority != "com.android.externalstorage.documents") return null
        val parts = docId.split(":", limit = 2)
        if (parts.size != 2) return null
        return if (parts[0] == "primary") {
            "/storage/emulated/0/${parts[1]}"
        } else {
            "/storage/${parts[0]}/${parts[1]}"
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return try {
            requireContext().contentResolver
                .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
        } catch (e: Exception) {
            null
        }
    }

    private fun dialogBuilder(context: Context) =
        AlertDialog.Builder(ContextThemeWrapper(context, R.style.DumperDialogTheme))

    private fun customDialog(context: Context, root: View): Dialog {
        val dialog = Dialog(context)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setContentView(root)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        val width = (resources.displayMetrics.widthPixels * 0.92).toInt()
        dialog.window?.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT)
        return dialog
    }

    private fun appendLog(level: Int, raw: String) {
        val viewBinding = binding ?: return
        var message = raw
        val color = when (level) {
            AntiSplitEngine.LEVEL_WARN -> {
                if (!message.startsWith("WARNING")) message = "WARNING: $message"
                0xFFFFC93C.toInt()
            }
            AntiSplitEngine.LEVEL_ERROR -> {
                if (!message.startsWith("ERROR")) message = "ERROR: $message"
                0xFFFF5252.toInt()
            }
            AntiSplitEngine.LEVEL_DONE -> 0xFF4CD964.toInt()
            AntiSplitEngine.LEVEL_OUT -> 0xFF4FC3F7.toInt()
            else -> ContextCompat.getColor(requireContext(), R.color.text_primary)
        }
        val builder = SpannableStringBuilder(viewBinding.tvLog.text)
        if (builder.isNotEmpty()) builder.append("\n")
        val start = builder.length
        builder.append(message)
        builder.setSpan(
            ForegroundColorSpan(color),
            start,
            builder.length,
            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        viewBinding.tvLog.text = builder
        viewBinding.logScroll.post { viewBinding.logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun formatErrorChain(t: Throwable): String {
        val parts = ArrayList<String>()
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 5) {
            val msg = cur.message?.takeIf { it.isNotBlank() } ?: cur.javaClass.simpleName
            if (parts.lastOrNull() != msg) parts.add(msg)
            cur = cur.cause
            depth++
        }
        return parts.joinToString(" -> ")
    }

    private fun toast(message: String) {
        Toast.makeText(requireContext(), message, Toast.LENGTH_SHORT).show()
    }
}
