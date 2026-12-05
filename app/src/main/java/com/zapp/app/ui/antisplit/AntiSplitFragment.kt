package com.zapp.app.ui.antisplit

import android.Manifest
import android.app.Activity
import android.app.Dialog
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.view.ContextThemeWrapper
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.widget.CheckBox
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.StorageAccess
import com.zapp.app.antisplit.AntiSplitCallback
import com.zapp.app.antisplit.AntiSplitConfig
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.KeystoreCreateParams
import com.zapp.app.antisplit.KeystoreStore
import com.zapp.app.antisplit.MergeResult
import com.zapp.app.antisplit.SplitEntryInfo
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.antisplit.UserKeystore
import com.zapp.app.databinding.DialogAntisplitSettingsBinding
import com.zapp.app.databinding.DialogAntisplitSplitsBinding
import com.zapp.app.databinding.DialogKeystoreCreateBinding
import com.zapp.app.databinding.DialogKeystoreManagerBinding
import com.zapp.app.databinding.FragmentAntisplitBinding
import com.zapp.app.ui.home.RecentActivity
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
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
    private var pendingInstallFile: File? = null
    private var pendingInstallPkg: String? = null
    private var installedViaBroadcast = false
    private var installReceiver: BroadcastReceiver? = null

    private val bundlePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onBundlePicked(uri)
    }

    private val installLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            onInstallerResult(result.resultCode)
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
        unregisterInstallReceiver()
        cancelFlag.set(true)
        worker.shutdownNow()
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
                    appendLog(AntiSplitEngine.LEVEL_ERROR, formatErrorChain(t))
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
        var result: MergeResult? = null
        var error: String? = null

        try {
            result = AntiSplitEngine.merge(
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
                    if (options.autoInstall) {
                        if (options.signApk) {
                            launchSystemInstaller(outFile, result?.packageName)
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

    private fun launchSystemInstaller(apkFile: File, packageName: String?) {
        val context = context ?: return
        unregisterInstallReceiver()
        pendingInstallFile = apkFile
        pendingInstallPkg = packageName
        installedViaBroadcast = false

        if (!packageName.isNullOrBlank()) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context?, intent: Intent?) {
                    val pkg = intent?.data?.schemeSpecificPart
                    if (pkg == pendingInstallPkg) {
                        installedViaBroadcast = true
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }
            ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_EXPORTED)
            installReceiver = receiver
        }

        try {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.provider",
                apkFile
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                putExtra(Intent.EXTRA_RETURN_RESULT, true)
            }
            installLauncher.launch(intent)
        } catch (e: Exception) {
            unregisterInstallReceiver()
            pendingInstallFile = null
            pendingInstallPkg = null
            toast(e.message ?: "Unable to launch package installer")
        }
    }

    private fun onInstallerResult(resultCode: Int) {
        unregisterInstallReceiver()
        val file = pendingInstallFile ?: return
        pendingInstallFile = null
        pendingInstallPkg = null

        if (resultCode == Activity.RESULT_OK || installedViaBroadcast) {
            if (file.exists() && file.delete()) {
                appendLog(AntiSplitEngine.LEVEL_INFO, "Installed! Removed APK: ${file.name}")
            }
        } else {
            appendLog(AntiSplitEngine.LEVEL_WARN, "Install cancelled or not confirmed; APK kept.")
        }
    }

    private fun unregisterInstallReceiver() {
        val receiver = installReceiver ?: return
        installReceiver = null
        try {
            context?.unregisterReceiver(receiver)
        } catch (_: Exception) {
        }
    }

    private fun showSettingsDialog() {
        val host = activity ?: return
        val config = AntiSplitConfig(host)
        val dialogBinding = DialogAntisplitSettingsBinding.inflate(layoutInflater)

        var nativeMode = config.nativeLibsMode
        var activeKeystoreId = config.activeKeystoreId

        fun nativeLabel(mode: AntiSplitConfig.NativeLibsMode): String = when (mode) {
            AntiSplitConfig.NativeLibsMode.ORIGINAL -> getString(R.string.antisplit_native_original)
            AntiSplitConfig.NativeLibsMode.UNCOMPRESSED -> getString(R.string.antisplit_native_false)
            AntiSplitConfig.NativeLibsMode.COMPRESSED -> getString(R.string.antisplit_native_true)
        }

        fun activeKeystoreLabel(id: String): String {
            if (id.isEmpty()) return getString(R.string.antisplit_key_builtin)
            val ks = KeystoreStore.findById(host, id)
            return if (ks != null) "${ks.name} (${ks.alias})" else getString(R.string.antisplit_key_builtin)
        }

        fun syncDynamicFields() {
            dialogBinding.tvNativeLibsMode.text = nativeLabel(nativeMode)
            if (activeKeystoreId.isNotEmpty() && KeystoreStore.findById(host, activeKeystoreId) == null) {
                activeKeystoreId = ""
            }
            dialogBinding.tvActiveKeystore.text = activeKeystoreLabel(activeKeystoreId)
            dialogBinding.layoutKeySource.visibility =
                if (dialogBinding.cbSignApk.isChecked) View.VISIBLE else View.GONE
        }

        fun loadFromOptions(opts: AntiSplitConfig.Options) {
            when (opts.splitMode) {
                AntiSplitConfig.SplitMode.DEVICE -> dialogBinding.rbModeDevice.isChecked = true
                AntiSplitConfig.SplitMode.ALL -> dialogBinding.rbModeAll.isChecked = true
                AntiSplitConfig.SplitMode.ASK -> dialogBinding.rbModeAsk.isChecked = true
            }
            nativeMode = opts.nativeLibsMode
            activeKeystoreId = opts.activeKeystoreId
            dialogBinding.cbCopyObb.isChecked = opts.copyObb
            dialogBinding.cbCleanMeta.isChecked = opts.cleanMeta
            dialogBinding.cbAutoInstall.isChecked = opts.autoInstall
            dialogBinding.cbSignApk.isChecked = opts.signApk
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

        val openKeystoreManager: (View) -> Unit = {
            showKeystoreManagerDialog(activeKeystoreId) { selectedId ->
                activeKeystoreId = selectedId
                syncDynamicFields()
            }
        }
        dialogBinding.btnActiveKeystore.setOnClickListener(openKeystoreManager)
        dialogBinding.btnManageKeystores.setOnClickListener(openKeystoreManager)
        dialogBinding.cbSignApk.setOnCheckedChangeListener { _, _ -> syncDynamicFields() }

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
            config.autoInstall = dialogBinding.cbAutoInstall.isChecked
            config.signApk = dialogBinding.cbSignApk.isChecked
            config.activeKeystoreId = activeKeystoreId
            dialog.dismiss()
        }
        dialog.show()
    }

    private fun showKeystoreManagerDialog(
        initialSelectedId: String,
        onSelectionChanged: (String) -> Unit
    ) {
        val host = activity ?: return
        val mgrBinding = DialogKeystoreManagerBinding.inflate(layoutInflater)
        val dialog = customDialog(host, mgrBinding.root)
        var currentId = initialSelectedId

        fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
        val dateFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)

        fun renderList() {
            val container = mgrBinding.llKeystoreList
            container.removeAllViews()
            val customItems = KeystoreStore.list(host)
            if (currentId.isNotEmpty() && customItems.none { it.id == currentId }) {
                currentId = ""
                onSelectionChanged("")
            }

            fun addRow(
                id: String,
                title: String,
                subtitle: String,
                deletable: Boolean
            ) {
                val active = id == currentId
                val row = LinearLayout(host).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setBackgroundResource(if (active) R.drawable.bg_input else R.drawable.bg_card)
                    setPadding(dp(12), dp(10), dp(10), dp(10))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(8) }
                    setOnClickListener {
                        currentId = id
                        onSelectionChanged(id)
                        renderList()
                    }
                }

                val icon = ImageView(host).apply {
                    setImageResource(if (active) R.drawable.ic_check else R.drawable.ic_key)
                    imageTintList = ContextCompat.getColorStateList(
                        host,
                        if (active) R.color.teal else R.color.text_secondary
                    )
                    layoutParams = LinearLayout.LayoutParams(dp(22), dp(22))
                }

                val textBox = LinearLayout(host).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(
                        0,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        1f
                    ).apply { marginStart = dp(10) }
                }

                val tvTitle = TextView(host).apply {
                    text = title
                    setTextColor(ContextCompat.getColor(host, R.color.text_primary))
                    textSize = 14f
                    setTypeface(null, android.graphics.Typeface.BOLD)
                }
                val tvSub = TextView(host).apply {
                    text = subtitle
                    setTextColor(ContextCompat.getColor(host, R.color.text_secondary))
                    textSize = 11.5f
                }
                textBox.addView(tvTitle)
                textBox.addView(tvSub)
                row.addView(icon)
                row.addView(textBox)

                if (deletable) {
                    val btnDel = ImageButton(host).apply {
                        setImageResource(R.drawable.ic_delete)
                        imageTintList = ContextCompat.getColorStateList(host, R.color.pink)
                        background = null
                        contentDescription = getString(R.string.antisplit_delete_keystore)
                        setPadding(dp(8), dp(8), dp(8), dp(8))
                        setOnClickListener {
                            KeystoreStore.delete(host, id)
                            if (currentId == id) {
                                currentId = ""
                                onSelectionChanged("")
                            }
                            renderList()
                        }
                    }
                    row.addView(btnDel)
                }
                container.addView(row)
            }

            addRow(
                id = "",
                title = getString(R.string.antisplit_key_builtin),
                subtitle = getString(R.string.antisplit_keystore_builtin_sub),
                deletable = false
            )

            if (customItems.isEmpty()) {
                val hint = TextView(host).apply {
                    text = getString(R.string.antisplit_keystore_empty)
                    setTextColor(ContextCompat.getColor(host, R.color.text_offset))
                    textSize = 12f
                    setPadding(dp(4), dp(12), dp(4), dp(4))
                }
                container.addView(hint)
            } else {
                for (item in customItems) {
                    val exp = dateFmt.format(Date(item.expiresAt))
                    val org = listOf(item.commonName, item.organization)
                        .filter { it.isNotBlank() }
                        .joinToString(", ")
                    val sub = "Alias: ${item.alias} • RSA-${item.keySize} • Exp: $exp" +
                        if (org.isNotEmpty()) "\n$org" else ""
                    addRow(
                        id = item.id,
                        title = item.name,
                        subtitle = sub,
                        deletable = true
                    )
                }
            }
        }

        renderList()

        mgrBinding.btnCreateKeystore.setOnClickListener {
            showCreateKeystoreDialog { created ->
                currentId = created.id
                onSelectionChanged(created.id)
                renderList()
            }
        }
        mgrBinding.btnCloseKeystores.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }

    private fun showCreateKeystoreDialog(onCreated: (UserKeystore) -> Unit) {
        val host = activity ?: return
        val createBinding = DialogKeystoreCreateBinding.inflate(layoutInflater)
        createBinding.etKsValidity.setText("10000")

        fun fill(params: KeystoreCreateParams) {
            createBinding.etKsName.setText(params.name)
            createBinding.etKsAlias.setText(params.alias)
            createBinding.etKsStorePass.setText(params.storePassword)
            createBinding.etKsKeyPass.setText(params.keyPassword)
            createBinding.etKsValidity.setText(params.validityDays.toString())
            if (params.keySize == 4096) {
                createBinding.rbRsa4096.isChecked = true
            } else {
                createBinding.rbRsa2048.isChecked = true
            }
            createBinding.etKsCn.setText(params.commonName)
            createBinding.etKsOu.setText(params.orgUnit)
            createBinding.etKsO.setText(params.organization)
            createBinding.etKsL.setText(params.locality)
            createBinding.etKsSt.setText(params.state)
            createBinding.etKsC.setText(params.country)
        }

        val dialog = customDialog(host, createBinding.root)

        createBinding.btnKsRandom.setOnClickListener {
            fill(KeystoreStore.randomParams())
        }
        createBinding.btnKsCancel.setOnClickListener { dialog.dismiss() }
        createBinding.btnKsGenerate.setOnClickListener {
            val name = createBinding.etKsName.text.toString().trim()
            val alias = createBinding.etKsAlias.text.toString().trim()
            val storePass = createBinding.etKsStorePass.text.toString()
            val keyPass = createBinding.etKsKeyPass.text.toString()
            val validity = createBinding.etKsValidity.text.toString().trim().toIntOrNull() ?: 0
            if (name.isEmpty() || alias.isEmpty() || storePass.isEmpty() || validity <= 0) {
                toast(getString(R.string.antisplit_ks_invalid))
                return@setOnClickListener
            }

            val params = KeystoreCreateParams(
                name = name,
                alias = alias,
                storePassword = storePass,
                keyPassword = keyPass,
                validityDays = validity,
                keySize = if (createBinding.rbRsa4096.isChecked) 4096 else 2048,
                commonName = createBinding.etKsCn.text.toString().trim(),
                orgUnit = createBinding.etKsOu.text.toString().trim(),
                organization = createBinding.etKsO.text.toString().trim(),
                locality = createBinding.etKsL.text.toString().trim(),
                state = createBinding.etKsSt.text.toString().trim(),
                country = createBinding.etKsC.text.toString().trim()
            )

            createBinding.btnKsGenerate.isEnabled = false
            createBinding.btnKsGenerate.alpha = 0.45f
            val appCtx = host.applicationContext
            worker.execute {
                try {
                    val created = KeystoreStore.generate(appCtx, params)
                    activity?.runOnUiThread {
                        dialog.dismiss()
                        onCreated(created)
                        toast("Generated ${created.name}")
                    }
                } catch (t: Throwable) {
                    activity?.runOnUiThread {
                        createBinding.btnKsGenerate.isEnabled = true
                        createBinding.btnKsGenerate.alpha = 1f
                        toast(formatErrorChain(t))
                    }
                }
            }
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
        if (StorageAccess.hasAccess(requireContext())) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            StorageAccess.openAllFilesSettings(requireContext())
            appendLog(AntiSplitEngine.LEVEL_WARN, "Grant all files access, then press MERGE again.")
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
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
