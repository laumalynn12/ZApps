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
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.antisplit.AntiSplitConfig
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.databinding.DialogAntisplitSettingsBinding
import com.zapp.app.databinding.DialogAntisplitSignatureBinding
import com.zapp.app.databinding.DialogAntisplitSplitsBinding
import com.zapp.app.databinding.DialogAntisplitThreadsBinding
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
    private var sessionOptions: AntiSplitConfig.Options? = null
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
        sessionOptions = AntiSplitConfig(requireContext()).snapshot()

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
                activity?.runOnUiThread {
                    if (binding == null) {
                        if (prepared.deleteTemp) prepared.file.delete()
                        return@runOnUiThread
                    }
                    showSplitPickerDialog(prepared, entries)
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

    private fun showSplitPickerDialog(prepared: PreparedArchive, entries: List<String>) {
        val host = activity ?: run {
            if (prepared.deleteTemp) prepared.file.delete()
            setRunning(false)
            return
        }
        val dialogBinding = DialogAntisplitSplitsBinding.inflate(layoutInflater)
        dialogBinding.tvSplitsTitle.text = prepared.displayName

        val defaults = SplitSelector.defaultSelectedSplits(
            entries = entries,
            supportedAbis = Build.SUPPORTED_ABIS.toList(),
            localeLanguage = Locale.getDefault().language
        )
        val boxes = ArrayList<Pair<String, CheckBox>>(entries.size)
        for (entry in entries) {
            val cb = CheckBox(ContextThemeWrapper(host, R.style.DumperCheck)).apply {
                text = entry
                isChecked = entry in defaults
                setTextColor(ContextCompat.getColor(host, R.color.text_primary))
                buttonTintList = ContextCompat.getColorStateList(host, R.color.accent)
            }
            dialogBinding.llSplitItems.addView(cb)
            boxes.add(entry to cb)
        }

        val dialog = customDialog(host, dialogBinding.root)
        var started = false

        dialogBinding.btnInversion.setOnClickListener {
            val current = boxes.filter { it.second.isChecked }.map { it.first }.toSet()
            val inverted = SplitSelector.invertSelection(entries, current)
            for ((name, cb) in boxes) {
                cb.isChecked = name in inverted
            }
        }
        dialogBinding.btnSplitsCancel.setOnClickListener {
            dialog.dismiss()
        }
        dialogBinding.btnSplitsMerge.setOnClickListener {
            val chosen = boxes.filter { it.second.isChecked }.map { it.first }.toSet()
            if (chosen.isEmpty()) {
                toast(getString(R.string.antisplit_select_at_least_one))
                return@setOnClickListener
            }
            started = true
            dialog.dismiss()
            startMergeJob(prepared, chosen)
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

    private fun startMergeJob(prepared: PreparedArchive, selectedEntries: Set<String>) {
        val options = sessionOptions ?: AntiSplitConfig(requireContext()).snapshot()
        val outDir = File(Environment.getExternalStorageDirectory(), "ZApp/AntiSplit")
        val outFile = SplitSelector.uniqueOutputFile(
            outDir,
            SplitSelector.buildOutputFileName(prepared.displayName)
        )
        val appContext = requireContext().applicationContext
        cancelFlag.set(false)

        worker.execute {
            var error: String? = null
            try {
                AntiSplitEngine.merge(
                    context = appContext,
                    archiveFile = prepared.file,
                    selectedEntries = selectedEntries,
                    outputFile = outFile,
                    options = options,
                    cancel = cancelFlag,
                    callback = object : AntiSplitCallbackBridge() {
                        override fun onLog(level: Int, message: String) {
                            activity?.runOnUiThread { appendLog(level, message) }
                        }
                    }
                )
            } catch (t: Throwable) {
                error = t.message ?: t.toString()
            } finally {
                if (prepared.deleteTemp) prepared.file.delete()
            }

            activity?.runOnUiThread {
                setRunning(false)
                when {
                    error == null -> {
                        RecentActivity.add(appContext, "AntiSplit - ${outFile.name}")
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
    }

    private abstract class AntiSplitCallbackBridge : com.zapp.app.antisplit.AntiSplitCallback

    private fun showSettingsDialog() {
        val host = activity ?: return
        val config = AntiSplitConfig(host)
        val current = sessionOptions ?: config.snapshot()
        val dialogBinding = DialogAntisplitSettingsBinding.inflate(layoutInflater)

        var selectedSigMode = current.signatureMode
        var signV1 = current.signV1
        var signV2 = current.signV2
        var signV3 = current.signV3
        var signV4 = current.signV4
        var selectedThreads = current.threads

        fun sigModeLabel(mode: AntiSplitConfig.SignatureMode): String = when (mode) {
            AntiSplitConfig.SignatureMode.TESTKEY -> getString(R.string.antisplit_sig_testkey)
            AntiSplitConfig.SignatureMode.NONE -> getString(R.string.antisplit_sig_none)
            AntiSplitConfig.SignatureMode.CUSTOM -> getString(R.string.antisplit_sig_custom)
        }

        fun syncSigModeUi() {
            dialogBinding.tvSigMode.text = sigModeLabel(selectedSigMode)
            dialogBinding.layoutCustomKeystore.visibility =
                if (selectedSigMode == AntiSplitConfig.SignatureMode.CUSTOM) View.VISIBLE else View.GONE
            dialogBinding.btnSigSchemes.isEnabled =
                selectedSigMode != AntiSplitConfig.SignatureMode.NONE
            dialogBinding.btnSigSchemes.alpha =
                if (selectedSigMode == AntiSplitConfig.SignatureMode.NONE) 0.4f else 1f
        }

        dialogBinding.etKeystorePath.setText(current.customKeystorePath)
        dialogBinding.etKeystorePass.setText(current.customKeystorePass)
        dialogBinding.etKeyAlias.setText(current.customKeyAlias)
        dialogBinding.etKeyPass.setText(current.customKeyPass)
        dialogBinding.cbKeepFolder.isChecked = current.keepFolderStructure
        dialogBinding.cbKeepBroken.isChecked = current.keepBrokenResources
        dialogBinding.cbMergePackages.isChecked = current.tryMergePackages
        dialogBinding.cbSetDebuggable.isChecked = current.setApkDebuggable
        dialogBinding.cbNetworkSec.isChecked = current.addNetworkSecurityConfig
        dialogBinding.cbRemoveProperty.isChecked = current.removeProperty
        syncSigModeUi()

        val modeLabels = arrayOf(
            getString(R.string.antisplit_sig_testkey),
            getString(R.string.antisplit_sig_none),
            getString(R.string.antisplit_sig_custom)
        )
        val modes = AntiSplitConfig.SignatureMode.entries.toTypedArray()

        dialogBinding.btnSigMode.setOnClickListener {
            dialogBuilder(host)
                .setTitle(R.string.antisplit_sig_file)
                .setItems(modeLabels) { _, which ->
                    selectedSigMode = modes[which]
                    syncSigModeUi()
                }
                .show()
        }

        dialogBinding.btnPickKeystore.setOnClickListener {
            pendingKeystoreTarget = dialogBinding.etKeystorePath
            keystorePicker.launch(arrayOf("*/*"))
        }

        dialogBinding.btnSigSchemes.setOnClickListener {
            showSignatureDialog(signV1, signV2, signV3, signV4) { v1, v2, v3, v4, persist ->
                signV1 = v1
                signV2 = v2
                signV3 = v3
                signV4 = v4
                if (persist) {
                    config.signV1 = v1
                    config.signV2 = v2
                    config.signV3 = v3
                    config.signV4 = v4
                }
            }
        }

        dialogBinding.btnThreads.setOnClickListener {
            showThreadsDialog(selectedThreads) { chosen ->
                selectedThreads = chosen
            }
        }

        val dialog = customDialog(host, dialogBinding.root)
        dialogBinding.btnCancelSettings.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnSaveSettings.setOnClickListener {
            config.signatureMode = selectedSigMode
            config.customKeystorePath = dialogBinding.etKeystorePath.text.toString().trim()
            config.customKeystorePass = dialogBinding.etKeystorePass.text.toString()
            config.customKeyAlias = dialogBinding.etKeyAlias.text.toString().trim()
            config.customKeyPass = dialogBinding.etKeyPass.text.toString()
            config.keepFolderStructure = dialogBinding.cbKeepFolder.isChecked
            config.keepBrokenResources = dialogBinding.cbKeepBroken.isChecked
            config.tryMergePackages = dialogBinding.cbMergePackages.isChecked
            config.setApkDebuggable = dialogBinding.cbSetDebuggable.isChecked
            config.addNetworkSecurityConfig = dialogBinding.cbNetworkSec.isChecked
            config.removeProperty = dialogBinding.cbRemoveProperty.isChecked
            config.threads = selectedThreads

            sessionOptions = config.snapshot().copy(
                signV1 = signV1,
                signV2 = signV2,
                signV3 = signV3,
                signV4 = signV4
            )
            dialog.dismiss()
        }
        dialog.setOnDismissListener { pendingKeystoreTarget = null }
        dialog.show()
    }

    private fun showSignatureDialog(
        initV1: Boolean,
        initV2: Boolean,
        initV3: Boolean,
        initV4: Boolean,
        onDone: (Boolean, Boolean, Boolean, Boolean, Boolean) -> Unit
    ) {
        val host = activity ?: return
        val sigBinding = DialogAntisplitSignatureBinding.inflate(layoutInflater)
        sigBinding.cbSigV1.isChecked = initV1
        sigBinding.cbSigV2.isChecked = initV2
        sigBinding.cbSigV3.isChecked = initV3
        sigBinding.cbSigV4.isChecked = initV4
        sigBinding.cbSigSave.isChecked = false

        val dialog = customDialog(host, sigBinding.root)
        sigBinding.btnSigInfo.setOnClickListener {
            dialogBuilder(host)
                .setTitle(R.string.antisplit_sig_info_title)
                .setMessage(R.string.antisplit_sig_info_body)
                .setPositiveButton(R.string.antisplit_ok, null)
                .show()
        }
        sigBinding.btnSigCancel.setOnClickListener { dialog.dismiss() }
        sigBinding.btnSigOk.setOnClickListener {
            onDone(
                sigBinding.cbSigV1.isChecked,
                sigBinding.cbSigV2.isChecked,
                sigBinding.cbSigV3.isChecked,
                sigBinding.cbSigV4.isChecked,
                sigBinding.cbSigSave.isChecked
            )
            dialog.dismiss()
        }
        dialog.show()
    }

    private fun showThreadsDialog(currentThreads: Int, onSaved: (Int) -> Unit) {
        val host = activity ?: return
        val threadsBinding = DialogAntisplitThreadsBinding.inflate(layoutInflater)
        threadsBinding.npThreads.minValue = 1
        threadsBinding.npThreads.maxValue = AntiSplitConfig.MAX_THREADS
        threadsBinding.npThreads.value = currentThreads.coerceIn(1, AntiSplitConfig.MAX_THREADS)

        val dialog = customDialog(host, threadsBinding.root)
        threadsBinding.btnThreadsReset.setOnClickListener {
            threadsBinding.npThreads.value = AntiSplitConfig.defaultThreads()
        }
        threadsBinding.btnThreadsCancel.setOnClickListener { dialog.dismiss() }
        threadsBinding.btnThreadsSave.setOnClickListener {
            onSaved(threadsBinding.npThreads.value)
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

    private fun toast(message: String) {
        Toast.makeText(requireContext(), message, Toast.LENGTH_SHORT).show()
    }
}
