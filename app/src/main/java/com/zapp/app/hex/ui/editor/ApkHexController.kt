package com.zapp.app.hex.ui.editor

import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.OpenableColumns
import android.text.Editable
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.view.inputmethod.InputMethodManager
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.ImageView
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.zapp.app.R
import com.zapp.app.hex.core.HexFormat
import com.zapp.app.hex.data.FdByteSource
import com.zapp.app.hex.data.FileByteSource
import com.zapp.app.antisplit.AntiSplitConfig
import com.zapp.app.antisplit.ApkSigningHelper
import com.zapp.app.antisplit.SplitSelector
import com.zapp.app.hex.data.HexDocument
import com.zapp.app.ui.common.ToolUiHelper
import com.zapp.app.databinding.ActivityHexEditorBinding
import com.zapp.app.databinding.DialogGotoBinding
import com.zapp.app.databinding.DialogHexGenBinding
import com.zapp.app.databinding.DialogInputTextBinding
import java.io.File
import java.nio.ByteBuffer

/** APK-container mode for the hex editor: pick a library from an APK, edit it,
 *  then repack and install the patched APK on save. */
class ApkHexController(
    private val activity: HexEditorActivity,
    private val getBinding: () -> ActivityHexEditorBinding?,
    private val getDocument: () -> HexDocument?,
    private val setDocument: (HexDocument) -> Unit,
    private val setBaseFileName: (String) -> Unit,
    private val onLibraryOpened: () -> Unit,
    private val onDocumentSaved: () -> Unit,
) {


    // APK container mode: editing one lib extracted from an APK; Save repacks.
    private var apkContainerFile: File? = null
    private var copiedApkFile: File? = null
    private var apkLibs: List<ApkLibScanner.LibEntry> = emptyList()
    private var libraryChosen = false
    private var apkEntryPath: String? = null
    private var tempSoFile: File? = null
    private var apkOverlay: View? = null
    private var pendingInstallApk: File? = null
    private var pendingInstallPkg: String? = null
    private var packageReceiverRegistered = false

    private val packageRemovedReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != Intent.ACTION_PACKAGE_REMOVED) return
            val pkg = intent.data?.schemeSpecificPart ?: return
            if (pkg != pendingInstallPkg) return
            val apk = pendingInstallApk ?: return
            pendingInstallApk = null
            pendingInstallPkg = null
            unregisterPackageReceiver()
            ToolUiHelper.launchSystemInstaller(context, apk)
        }
    }


    fun showApkOverlay(text: String) {
        hideApkOverlay()
        val container = FrameLayout(activity)
        container.setBackgroundColor(ContextCompat.getColor(activity, R.color.grid_bg))
        val label = TextView(activity)
        label.text = text
        label.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        label.gravity = Gravity.CENTER
        container.addView(
            label,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        (activity.window.decorView as? ViewGroup)?.addView(
            container,
            ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        apkOverlay = container
    }

    private fun hideApkOverlay() {
        apkOverlay?.let { overlay -> (overlay.parent as? ViewGroup)?.removeView(overlay) }
        apkOverlay = null
    }

    fun maybeEnterApkMode(uri: Uri, displayName: String) {
        val pathName = uri.path ?: ""
        val isApk = displayName.endsWith(".apk", ignoreCase = true) ||
            pathName.endsWith(".apk", ignoreCase = true)
        if (!isApk) return
        Thread {
            val apkFile = resolveApkFile(uri)
            if (apkFile == null) {
                activity.runOnUiThread {
                    hideApkOverlay()
                    toast("Cannot read APK")
                }
                return@Thread
            }
            val libs = try {
                ApkLibScanner.listLibs(apkFile)
            } catch (_: Exception) {
                emptyList()
            }
            activity.runOnUiThread {
                hideApkOverlay()
                if (libs.isEmpty()) {
                    toast("No native libraries in this APK")
                    return@runOnUiThread
                }
                apkContainerFile = apkFile
                apkLibs = libs
                showApkLibraryDialog()
            }
        }.start()
    }

    private fun resolveApkFile(uri: Uri): File? {
        if (uri.scheme == "file") {
            val file = File(uri.path ?: return null)
            return if (file.canRead()) file else null
        }
        return try {
            val tmp = File(activity.cacheDir, "hex_src_${System.currentTimeMillis()}.apk")
            val input = activity.contentResolver.openInputStream(uri) ?: return null
            input.use { stream -> tmp.outputStream().use { out -> stream.copyTo(out) } }
            if (tmp.length() > 0L) {
                copiedApkFile = tmp
                tmp
            } else {
                tmp.delete()
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun showApkLibraryDialog() {
        val libs = apkLibs
        if (libs.isEmpty()) return
        val container = LinearLayout(activity)
        container.orientation = LinearLayout.VERTICAL
        container.setBackgroundResource(R.drawable.bg_dialog)
        container.setPadding(dp(16), dp(18), dp(16), dp(12))

        val titleView = TextView(activity)
        titleView.text = "Select a library"
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
        titleView.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
        titleView.setTypeface(titleView.typeface, android.graphics.Typeface.BOLD)
        container.addView(titleView)

        val subView = TextView(activity)
        subView.text = apkContainerFile?.name ?: ""
        subView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
        subView.setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
        subView.setPadding(0, dp(2), 0, dp(6))
        container.addView(subView)

        val scroller = ScrollView(activity)
        val listLayout = LinearLayout(activity)
        listLayout.orientation = LinearLayout.VERTICAL
        scroller.addView(listLayout)
        scroller.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            (activity.resources.displayMetrics.heightPixels * 0.55).toInt(),
        )
        container.addView(scroller)

        val dialog = AlertDialog.Builder(activity).setView(container).create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.setOnDismissListener {
            if (!libraryChosen && tempSoFile == null) activity.finish()
        }

        var lastAbi: String? = null
        for (lib in libs) {
            if (lib.abi != lastAbi) {
                lastAbi = lib.abi
                val header = TextView(activity)
                header.text = lib.abi
                header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                header.setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
                header.setTypeface(header.typeface, android.graphics.Typeface.BOLD)
                header.setPadding(dp(4), dp(12), dp(4), dp(4))
                listLayout.addView(header)
            }
            val row = LinearLayout(activity)
            row.orientation = LinearLayout.HORIZONTAL
            row.gravity = Gravity.CENTER_VERTICAL
            row.setPadding(dp(8), dp(10), dp(8), dp(10))
            val out = TypedValue()
            activity.theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            row.background = ContextCompat.getDrawable(activity, out.resourceId)

            val texts = LinearLayout(activity)
            texts.orientation = LinearLayout.VERTICAL
            texts.layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            val nameView = TextView(activity)
            nameView.text = lib.name
            nameView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            nameView.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
            nameView.typeface = android.graphics.Typeface.MONOSPACE
            nameView.maxLines = 1
            nameView.ellipsize = android.text.TextUtils.TruncateAt.MIDDLE
            val metaView = TextView(activity)
            metaView.text = SplitSelector.formatSize(lib.size)
            metaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            metaView.setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
            texts.addView(nameView)
            texts.addView(metaView)
            row.addView(texts)

            val chevron = TextView(activity)
            chevron.text = "›"
            chevron.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            chevron.setTextColor(ContextCompat.getColor(activity, R.color.text_secondary))
            row.addView(chevron)

            row.setOnClickListener {
                if (getDocument()?.dirty == true) {
                    toast("Unsaved changes - save first")
                    dialog.dismiss()
                    return@setOnClickListener
                }
                libraryChosen = true
                dialog.dismiss()
                openLibraryEntry(lib)
            }
            listLayout.addView(row)

            val divider = View(activity)
            divider.setBackgroundColor(ContextCompat.getColor(activity, R.color.divider))
            divider.layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1),
            )
            listLayout.addView(divider)
        }
        dialog.show()
        dialog.window?.attributes = dialog.window?.attributes?.apply { dimAmount = 0.65f }
    }

    private fun openLibraryEntry(lib: ApkLibScanner.LibEntry) {
        val apk = apkContainerFile ?: return
        showApkOverlay("Extracting ${lib.name}...")
        Thread {
            try {
                val tmp = File(activity.cacheDir, "hex_lib_${System.currentTimeMillis()}.so")
                ApkLibScanner.extract(apk, lib.path, tmp)
                activity.runOnUiThread {
                    hideApkOverlay()
                    if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
                    tempSoFile?.delete()
                    tempSoFile = tmp
                    apkEntryPath = lib.path
                    getDocument()?.close()
                    setDocument(HexDocument(FileByteSource(tmp), tmp.canWrite()))
                    setBaseFileName("${apk.name} · ${lib.name}")
                    onLibraryOpened()
                }
            } catch (_: Exception) {
                activity.runOnUiThread {
                    hideApkOverlay()
                    toast("Cannot extract library")
                }
            }
        }.start()
    }

    fun savePatchedApk() {
        val apk = apkContainerFile ?: return
        val entryPath = apkEntryPath ?: return
        val soFile = tempSoFile ?: return
        try {
            getDocument()?.save()
        } catch (_: Exception) {
            toast("Save failed")
            return
        }
        getBinding()?.btnSave?.isEnabled = false
        toast("Repacking APK...")
        Thread {
            try {
                val keystoreId = AntiSplitConfig(activity).activeKeystoreId
                @Suppress("DEPRECATION")
                val outDir = File(Environment.getExternalStorageDirectory(), "ZApp/HexPatch")
                outDir.mkdirs()
                val base = apk.name.removeSuffix(".apk").removeSuffix(".APK")
                val out = File(outDir, "${base}_patched.apk")
                ApkRepacker.repackReplaceLib(activity, apk, entryPath, soFile, out, keystoreId) { }
                activity.runOnUiThread {
                    getBinding()?.btnSave?.isEnabled = true
                    onDocumentSaved()
                    onRepackSuccess(out, keystoreId)
                }
            } catch (e: Exception) {
                activity.runOnUiThread {
                    getBinding()?.btnSave?.isEnabled = true
                    toast("Repack failed: ${e.message ?: "unknown error"}")
                }
            }
        }.start()
    }

    private fun onRepackSuccess(outputApk: File, keystoreId: String) {
        val pm = activity.packageManager
        val pkg = try {
            pm.getPackageArchiveInfo(outputApk.absolutePath, 0)?.packageName
        } catch (_: Exception) {
            null
        }
        if (pkg.isNullOrBlank()) {
            toast("Patched APK saved: ${outputApk.name}")
            return
        }
        val flags = if (Build.VERSION.SDK_INT >= 28) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        }
        val installed = try {
            pm.getPackageInfo(pkg, flags)
        } catch (_: Exception) {
            null
        }
        if (installed == null) {
            toast("Patched APK saved: ${outputApk.name}")
            ToolUiHelper.launchSystemInstaller(activity, outputApk)
            return
        }
        val installedSha = installedCertSha256(installed)
        val activeSha = ApkSigningHelper.certificateSha256(activity, keystoreId)
        if (installedSha != null && activeSha != null && installedSha.equals(activeSha, ignoreCase = true)) {
            toast("Patched APK saved: ${outputApk.name}")
            ToolUiHelper.launchSystemInstaller(activity, outputApk)
            return
        }
        AlertDialog.Builder(activity)
            .setTitle("Different signing key")
            .setMessage(
                "$pkg is already installed with a different signing key. " +
                    "Uninstall it first, then install the patched APK?"
            )
            .setPositiveButton("Uninstall & install") { _, _ ->
                pendingInstallApk = outputApk
                pendingInstallPkg = pkg
                registerPackageReceiver()
                try {
                    activity.startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
                } catch (_: Exception) {
                    pendingInstallApk = null
                    pendingInstallPkg = null
                    unregisterPackageReceiver()
                    toast("Cannot open uninstall screen")
                }
            }
            .setNegativeButton("Later", null)
            .show()
    }

    private fun installedCertSha256(info: PackageInfo): String? {
        val certBytes = try {
            if (Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION") info.signatures?.firstOrNull()?.toByteArray()
            }
        } catch (_: Exception) {
            null
        } ?: return null
        return ApkSigningHelper.sha256Hex(certBytes)
    }

    private fun registerPackageReceiver() {
        if (packageReceiverRegistered) return
        val filter = IntentFilter(Intent.ACTION_PACKAGE_REMOVED).apply {
            addDataScheme("package")
        }
        activity.registerReceiver(packageRemovedReceiver, filter)
        packageReceiverRegistered = true
    }

    private fun unregisterPackageReceiver() {
        if (!packageReceiverRegistered) return
        try {
            activity.unregisterReceiver(packageRemovedReceiver)
        } catch (_: Exception) {
        }
        packageReceiverRegistered = false
    }


    fun isApkMode(): Boolean = apkContainerFile != null

    fun onDestroy() {
        hideApkOverlay()
        unregisterPackageReceiver()
        tempSoFile?.delete()
        copiedApkFile?.delete()
    }

    private fun dp(value: Int): Int =
        (value * activity.activity.resources.displayMetrics.density).toInt()

    private fun toast(message: String) {
        Toast.makeText(activity, message, Toast.LENGTH_SHORT).show()
    }
}
