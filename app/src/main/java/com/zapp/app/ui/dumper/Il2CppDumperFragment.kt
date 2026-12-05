package com.zapp.app.ui.dumper

import android.app.Dialog
import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.view.ContextThemeWrapper
import android.view.Window
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.ui.home.RecentActivity
import com.zapp.app.databinding.DialogDumperConfigBinding
import com.zapp.app.databinding.DialogPromptHexBinding
import com.zapp.app.databinding.DialogPromptManualBinding
import com.zapp.app.databinding.FragmentIl2cppDumperBinding
import com.zapp.app.il2cpp.DumpCallback
import com.zapp.app.il2cpp.DumperConfig
import com.zapp.app.il2cpp.NativeTools
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

// Il2Cpp dumper screen: two file inputs, a live output panel, a DUMP button
// and the Configuration dialog, mirroring the reference app.
class Il2CppDumperFragment : Fragment(), DumpCallback {

    private var binding: FragmentIl2cppDumperBinding? = null
    private val io = Executors.newSingleThreadExecutor()

    @Volatile
    private var running = false
    private var libPicked: PickedFile? = null
    private var metadataPicked: PickedFile? = null

    // Second field of the combined manual-mode dialog, replayed when the
    // core asks for MetadataRegistration right after CodeRegistration.
    @Volatile
    private var pendingMetadataReg: String? = null

    private data class PickedFile(
        val name: String,
        val path: String,
        val display: String,
        val pfd: ParcelFileDescriptor? = null
    )

    private val libPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) prepareFile(uri, isLib = true)
    }
    private val metadataPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) prepareFile(uri, isLib = false)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentIl2cppDumperBinding.inflate(inflater, container, false)
        binding = viewBinding
        viewBinding.btnPickLib.setOnClickListener { libPicker.launch(arrayOf("*/*")) }
        viewBinding.btnPickMetadata.setOnClickListener { metadataPicker.launch(arrayOf("*/*")) }
        viewBinding.btnConfig.setOnClickListener { showConfigDialog() }
        viewBinding.btnDump.setOnClickListener { startDump() }
        return viewBinding.root
    }

    override fun onDestroyView() {
        libPicked?.pfd?.close()
        metadataPicked?.pfd?.close()
        if (running) {
            try {
                NativeTools.nativeCancel()
            } catch (t: Throwable) {
                // Library not loaded; nothing to cancel.
            }
        }
        io.shutdownNow()
        super.onDestroyView()
        binding = null
    }

    // Dialogs in this screen share the navy theme (no grey title/button bars).
    private fun dialogBuilder(context: Context) =
        AlertDialog.Builder(ContextThemeWrapper(context, R.style.DumperDialogTheme))

    // Resolves a picked file to a path the native core can open directly,
    // with no copying: the real storage path when the app may read it, or
    // an open descriptor (/proc/self/fd) when only the SAF grant reaches
    // it (e.g. another app's Android/data folder).
    private fun prepareFile(uri: Uri, isLib: Boolean) {
        val viewBinding = binding ?: return
        val name = queryDisplayName(uri) ?: "input_${System.currentTimeMillis()}"
        val realPath = resolveRealPath(uri)
        val picked = if (realPath != null && File(realPath).canRead()) {
            PickedFile(name, realPath, realPath)
        } else {
            val pfd = try {
                requireContext().contentResolver.openFileDescriptor(uri, "r")
            } catch (e: Exception) {
                null
            }
            if (pfd != null) {
                PickedFile(name, "/proc/self/fd/${pfd.fd}", realPath ?: name, pfd)
            } else {
                PickedFile(name, realPath ?: "", realPath ?: name)
            }
        }
        if (isLib) {
            libPicked?.pfd?.close()
            libPicked = picked
            viewBinding.etLibPath.setText(picked.display)
        } else {
            metadataPicked?.pfd?.close()
            metadataPicked = picked
            viewBinding.etMetadataPath.setText(picked.display)
        }
    }

    // Real filesystem path behind a document uri, when the provider
    // exposes one (external storage volumes, raw download ids, file://).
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

    // A typed readable path wins; otherwise the pick's usable path.
    private fun resolvePath(text: String, picked: PickedFile?): String? {
        val typed = text.trim()
        if (typed.isNotEmpty() && typed == picked?.display && picked.path.isNotEmpty()) {
            return picked.path
        }
        if (typed.isNotEmpty() && File(typed).canRead()) return typed
        if (picked != null && picked.path.isNotEmpty()) return picked.path
        return null
    }

    private fun startDump() {
        val viewBinding = binding ?: return
        if (running) return
        val lib = resolvePath(viewBinding.etLibPath.text.toString(), libPicked)
        val metadata = resolvePath(viewBinding.etMetadataPath.text.toString(), metadataPicked)
        if (lib == null || metadata == null) {
            appendLog(2, getString(R.string.dumper_select_first))
            return
        }
        if (!ensureStorageAccess()) return

        val base = File(Environment.getExternalStorageDirectory(), "ZApp")
        var index = 1
        while (File(base, "Dump$index").exists()) index++
        val outDir = File(base, "Dump$index").absolutePath

        val configJson = DumperConfig(requireContext()).toJson()
        pendingMetadataReg = null
        viewBinding.tvLog.text = ""
        setRunning(true)
        io.execute {
            val error = try {
                NativeTools.nativeRun(metadata, lib, outDir, configJson, this)
            } catch (t: Throwable) {
                t.message ?: t.toString()
            }
            activity?.runOnUiThread { finishDump(outDir, error) }
        }
    }

    private fun finishDump(outDir: String, error: String?) {
        setRunning(false)
        when {
            error == null -> {
                appendLog(0, "Out: $outDir/")
                appendLog(0, "Task Completed!")
                RecentActivity.add(requireContext(), "Dump completed - ${File(outDir).name}")
                releaseFdPicks()
            }
            error.contains("cancelled", ignoreCase = true) ->
                appendLog(1, "Task cancelled.")
            else -> appendLog(2, error)
        }
    }

    // Descriptor-based picks are one-shot: once a dump used them, close
    // the descriptors and clear those inputs. Plain path picks stay.
    private fun releaseFdPicks() {
        val viewBinding = binding ?: return
        if (libPicked?.pfd != null) {
            libPicked?.pfd?.close()
            libPicked = null
            viewBinding.etLibPath.text = null
        }
        if (metadataPicked?.pfd != null) {
            metadataPicked?.pfd?.close()
            metadataPicked = null
            viewBinding.etMetadataPath.text = null
        }
    }

    private fun setRunning(value: Boolean) {
        running = value
        val viewBinding = binding ?: return
        viewBinding.btnDump.isEnabled = !value
        viewBinding.btnDump.alpha = if (value) 0.45f else 1f
    }

    // Dump output goes to shared storage, which needs all-files access on
    // Android 11+ and the classic write permission before that.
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
                requireContext(), Manifest.permission.WRITE_EXTERNAL_STORAGE
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 42)
            appendLog(1, "Grant the storage permission, then press DUMP again.")
            return false
        }
        return true
    }

    // region DumpCallback (called from the native thread)

    override fun onLog(level: Int, message: String) {
        activity?.runOnUiThread { appendLog(level, message) }
    }

    override fun onPromptHex(title: String, message: String): String? {
        if (title == "Manual mode" && message.contains("CodeRegistration")) {
            return showManualDialog()
        }
        if (title == "Manual mode" && message.contains("MetadataRegistration")) {
            val value = pendingMetadataReg
            pendingMetadataReg = null
            return value
        }
        return showHexDialog(title, message)
    }

    override fun onPromptChoice(title: String, message: String, options: Array<String>): Int {
        val host = activity ?: return -1
        var result = -1
        val latch = CountDownLatch(1)
        host.runOnUiThread {
            dialogBuilder(host)
                .setTitle(title)
                .setMessage(message)
                .setItems(options) { _, which ->
                    result = which
                    latch.countDown()
                }
                .setNegativeButton(R.string.dumper_cancel) { _, _ -> latch.countDown() }
                .setOnCancelListener { latch.countDown() }
                .show()
        }
        latch.await()
        return result
    }

    // endregion

    // Bare Dialog with a transparent window: the layout supplies the whole
    // surface, so no framework title or button bars can clash with it.
    private fun customDialog(context: Context, root: View): Dialog {
        val dialog = Dialog(context)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setContentView(root)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        val width = (resources.displayMetrics.widthPixels * 0.92).toInt()
        dialog.window?.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT)
        return dialog
    }

    // Single hex input dialog (dump address prompt).
    private fun showHexDialog(title: String, message: String): String? {
        val host = activity ?: return null
        var result: String? = null
        val latch = CountDownLatch(1)
        host.runOnUiThread {
            val dialogBinding = DialogPromptHexBinding.inflate(layoutInflater)
            dialogBinding.tvPromptTitle.text = title
            dialogBinding.tvPromptMessage.text = message
            val dialog = customDialog(host, dialogBinding.root)
            dialogBinding.btnPromptOk.setOnClickListener {
                result = dialogBinding.etPromptValue.text.toString()
                dialog.dismiss()
            }
            dialogBinding.btnPromptCancel.setOnClickListener { dialog.dismiss() }
            dialog.setOnDismissListener { latch.countDown() }
            dialog.show()
        }
        latch.await()
        return result
    }

    // Manual mode: one dialog, CodeRegistration above MetadataRegistration.
    private fun showManualDialog(): String? {
        val host = activity ?: return null
        var result: String? = null
        val latch = CountDownLatch(1)
        host.runOnUiThread {
            val dialogBinding = DialogPromptManualBinding.inflate(layoutInflater)
            val dialog = customDialog(host, dialogBinding.root)
            dialogBinding.btnManualOk.setOnClickListener {
                val code = dialogBinding.etCodeRegistration.text.toString().trim()
                val meta = dialogBinding.etMetadataRegistration.text.toString().trim()
                if (code.isNotEmpty() && meta.isNotEmpty()) {
                    pendingMetadataReg = meta
                    result = code
                    dialog.dismiss()
                }
            }
            dialogBinding.btnManualCancel.setOnClickListener { dialog.dismiss() }
            dialog.setOnDismissListener { latch.countDown() }
            dialog.show()
        }
        latch.await()
        return result
    }

    private fun showConfigDialog() {
        val host = activity ?: return
        val config = DumperConfig(host)
        val dialogBinding = DialogDumperConfigBinding.inflate(layoutInflater)

        fun load(values: DumperConfig.Values) {
            dialogBinding.cbDumpMethod.isChecked = values.dumpMethod
            dialogBinding.cbDumpField.isChecked = values.dumpField
            dialogBinding.cbDumpProperty.isChecked = values.dumpProperty
            dialogBinding.cbDumpAttribute.isChecked = values.dumpAttribute
            dialogBinding.cbDumpFieldOffset.isChecked = values.dumpFieldOffset
            dialogBinding.cbDumpMethodOffset.isChecked = values.dumpMethodOffset
            dialogBinding.cbDumpTypeDefIndex.isChecked = values.dumpTypeDefIndex
            dialogBinding.cbGenerateDummyDll.isChecked = values.generateDummyDll
            dialogBinding.cbGenerateStruct.isChecked = values.generateStruct
            dialogBinding.cbDummyDllAddToken.isChecked = values.dummyDllAddToken
            dialogBinding.cbForceIl2CppVersion.isChecked = values.forceIl2CppVersion
            dialogBinding.etForceVersion.setText(values.forceVersionText)
            dialogBinding.cbForceDump.isChecked = values.forceDump
            dialogBinding.cbNoRedirectedPointer.isChecked = values.noRedirectedPointer
        }
        load(
            DumperConfig.Values(
                dumpMethod = config.dumpMethod,
                dumpField = config.dumpField,
                dumpProperty = config.dumpProperty,
                dumpAttribute = config.dumpAttribute,
                dumpFieldOffset = config.dumpFieldOffset,
                dumpMethodOffset = config.dumpMethodOffset,
                dumpTypeDefIndex = config.dumpTypeDefIndex,
                generateDummyDll = config.generateDummyDll,
                generateStruct = config.generateStruct,
                dummyDllAddToken = config.dummyDllAddToken,
                forceIl2CppVersion = config.forceIl2CppVersion,
                forceVersionText = config.forceVersion,
                forceDump = config.forceDump,
                noRedirectedPointer = config.noRedirectedPointer
            )
        )

        val dialog = customDialog(host, dialogBinding.root)
        // RESET restores the defaults in place instead of closing the dialog.
        dialogBinding.btnResetConfig.setOnClickListener {
            config.reset()
            load(DumperConfig.DEFAULTS)
        }
        dialogBinding.btnCancelConfig.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnOkConfig.setOnClickListener {
            config.dumpMethod = dialogBinding.cbDumpMethod.isChecked
            config.dumpField = dialogBinding.cbDumpField.isChecked
            config.dumpProperty = dialogBinding.cbDumpProperty.isChecked
            config.dumpAttribute = dialogBinding.cbDumpAttribute.isChecked
            config.dumpFieldOffset = dialogBinding.cbDumpFieldOffset.isChecked
            config.dumpMethodOffset = dialogBinding.cbDumpMethodOffset.isChecked
            config.dumpTypeDefIndex = dialogBinding.cbDumpTypeDefIndex.isChecked
            config.generateDummyDll = dialogBinding.cbGenerateDummyDll.isChecked
            config.generateStruct = dialogBinding.cbGenerateStruct.isChecked
            config.dummyDllAddToken = dialogBinding.cbDummyDllAddToken.isChecked
            config.forceIl2CppVersion = dialogBinding.cbForceIl2CppVersion.isChecked
            config.forceVersion = dialogBinding.etForceVersion.text.toString()
            config.forceDump = dialogBinding.cbForceDump.isChecked
            config.noRedirectedPointer = dialogBinding.cbNoRedirectedPointer.isChecked
            dialog.dismiss()
        }
        dialog.show()
    }

    // Appends one colored line and scrolls the panel to the bottom.
    private fun appendLog(level: Int, raw: String) {
        val viewBinding = binding ?: return
        var message = raw
        val color = when (level) {
            1 -> {
                if (!message.startsWith("WARNING")) message = "WARNING: $message"
                0xFFFFC93C.toInt()
            }
            2 -> {
                if (!message.startsWith("ERROR")) message = "ERROR: $message"
                0xFFFF5252.toInt()
            }
            else -> when {
                message == "Done!" || message == "Task Completed!" -> 0xFF4CD964.toInt()
                message.startsWith("Out:") -> 0xFF4FC3F7.toInt()
                else -> ContextCompat.getColor(requireContext(), R.color.text_primary)
            }
        }
        val builder = SpannableStringBuilder(viewBinding.tvLog.text)
        if (builder.isNotEmpty()) builder.append("\n")
        val start = builder.length
        builder.append(message)
        builder.setSpan(
            ForegroundColorSpan(color), start, builder.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        viewBinding.tvLog.text = builder
        viewBinding.logScroll.post { viewBinding.logScroll.fullScroll(View.FOCUS_DOWN) }
    }
}
