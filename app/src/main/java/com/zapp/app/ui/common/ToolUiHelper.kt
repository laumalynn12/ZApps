package com.zapp.app.ui.common

import android.Manifest
import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.StorageAccess
import com.zapp.app.antisplit.AntiSplitEngine
import com.zapp.app.antisplit.KeystoreCreateParams
import com.zapp.app.antisplit.KeystoreStore
import com.zapp.app.antisplit.UserKeystore
import com.zapp.app.databinding.DialogKeystoreCreateBinding
import com.zapp.app.databinding.DialogKeystoreManagerBinding
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ExecutorService

data class PreparedLocalFile(
    val file: File,
    val displayName: String,
    val deleteTemp: Boolean
)

// Shared UI, file-URI, log console, installer, and Keystore Manager helpers for tool screens.
object ToolUiHelper {

    fun applyProportionalSpacing(
        fragment: Fragment,
        firstSection: View,
        consolePanel: View,
        rootHeight: Int
    ) {
        val menuButton = fragment.activity?.findViewById<View>(R.id.btn_menu)
        val fallbackMenuBottom = (64 * fragment.resources.displayMetrics.density).toInt()
        val menuBottom = if (menuButton != null && menuButton.bottom > 0) {
            menuButton.bottom
        } else {
            fallbackMenuBottom
        }
        val fivePercent = (rootHeight * 0.05f).toInt()

        val firstLp = firstSection.layoutParams as ViewGroup.MarginLayoutParams
        val targetTop = menuBottom + fivePercent
        if (firstLp.topMargin != targetTop) {
            firstLp.topMargin = targetTop
            firstSection.layoutParams = firstLp
        }

        val consoleLp = consolePanel.layoutParams as ViewGroup.MarginLayoutParams
        if (consoleLp.topMargin != fivePercent) {
            consoleLp.topMargin = fivePercent
            consolePanel.layoutParams = consoleLp
        }
    }

    fun ensureStorageAccess(
        fragment: Fragment,
        actionLabel: String,
        requestCode: Int,
        onWarn: (String) -> Unit
    ): Boolean {
        val context = fragment.requireContext()
        if (StorageAccess.hasAccess(context)) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            StorageAccess.openAllFilesSettings(context)
            onWarn("Grant all files access, then press $actionLabel again.")
            return false
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            fragment.requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), requestCode)
            onWarn("Grant storage permission, then press $actionLabel again.")
            return false
        }
        return true
    }

    fun prepareLocalFile(
        context: Context,
        typedPath: String,
        uri: Uri?,
        pickedDisplayName: String?,
        fallbackName: String,
        tempPrefix: String,
        tempExt: String
    ): PreparedLocalFile {
        if (typedPath.isNotEmpty()) {
            val direct = File(typedPath)
            if (direct.isFile && direct.canRead()) {
                return PreparedLocalFile(direct, direct.name, deleteTemp = false)
            }
        }
        val safeUri = uri ?: throw IllegalArgumentException("Input file is not readable: $typedPath")
        val display = pickedDisplayName ?: queryDisplayName(context, safeUri) ?: fallbackName
        val temp = File(context.cacheDir, "${tempPrefix}_${System.currentTimeMillis()}.$tempExt")
        context.contentResolver.openInputStream(safeUri)?.use { input ->
            FileOutputStream(temp).use { output -> input.copyTo(output) }
        } ?: throw IllegalStateException("Unable to open selected file.")
        return PreparedLocalFile(temp, display, deleteTemp = true)
    }

    fun resolveRealPath(uri: Uri): String? {
        if (uri.scheme == "file") return uri.path
        val docId = try {
            DocumentsContract.getDocumentId(uri)
        } catch (_: Exception) {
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

    fun queryDisplayName(context: Context, uri: Uri): String? {
        return try {
            context.contentResolver
                .query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
        } catch (_: Exception) {
            null
        }
    }

    fun launchSystemInstaller(context: Context, apkFile: File) {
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
            context.startActivity(intent)
        } catch (e: Exception) {
            Toast.makeText(
                context,
                e.message ?: "Unable to launch package installer",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    fun customDialog(fragment: Fragment, context: Context, root: View): Dialog {
        val dialog = Dialog(context)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setContentView(root)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        val width = (fragment.resources.displayMetrics.widthPixels * 0.92).toInt()
        dialog.window?.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT)
        return dialog
    }

    fun showKeystoreManagerDialog(
        fragment: Fragment,
        worker: ExecutorService,
        initialSelectedId: String,
        onSelectionChanged: (String) -> Unit
    ) {
        val host = fragment.activity ?: return
        val mgrBinding = DialogKeystoreManagerBinding.inflate(fragment.layoutInflater)
        val dialog = customDialog(fragment, host, mgrBinding.root)
        var currentId = initialSelectedId

        fun dp(v: Int): Int = (v * fragment.resources.displayMetrics.density).toInt()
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
                    setTypeface(null, Typeface.BOLD)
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
                        contentDescription = fragment.getString(R.string.antisplit_delete_keystore)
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
                title = fragment.getString(R.string.antisplit_key_builtin),
                subtitle = fragment.getString(R.string.antisplit_keystore_builtin_sub),
                deletable = false
            )

            if (customItems.isEmpty()) {
                val hint = TextView(host).apply {
                    text = fragment.getString(R.string.antisplit_keystore_empty)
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
            showCreateKeystoreDialog(fragment, worker) { created ->
                currentId = created.id
                onSelectionChanged(created.id)
                renderList()
            }
        }
        mgrBinding.btnCloseKeystores.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }

    private fun showCreateKeystoreDialog(
        fragment: Fragment,
        worker: ExecutorService,
        onCreated: (UserKeystore) -> Unit
    ) {
        val host = fragment.activity ?: return
        val createBinding = DialogKeystoreCreateBinding.inflate(fragment.layoutInflater)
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

        val dialog = customDialog(fragment, host, createBinding.root)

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
                Toast.makeText(
                    host,
                    fragment.getString(R.string.antisplit_ks_invalid),
                    Toast.LENGTH_SHORT
                ).show()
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
                    fragment.activity?.runOnUiThread {
                        dialog.dismiss()
                        onCreated(created)
                        Toast.makeText(host, "Generated ${created.name}", Toast.LENGTH_SHORT).show()
                    }
                } catch (t: Throwable) {
                    fragment.activity?.runOnUiThread {
                        createBinding.btnKsGenerate.isEnabled = true
                        createBinding.btnKsGenerate.alpha = 1f
                        Toast.makeText(host, formatErrorChain(t), Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
        dialog.show()
    }

    fun appendColoredLog(
        context: Context,
        tvLog: TextView,
        logScroll: ScrollView,
        level: Int,
        raw: String
    ) {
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
            else -> ContextCompat.getColor(context, R.color.text_primary)
        }
        val builder = SpannableStringBuilder(tvLog.text)
        if (builder.isNotEmpty()) builder.append("\n")
        val start = builder.length
        builder.append(message)
        builder.setSpan(
            ForegroundColorSpan(color),
            start,
            builder.length,
            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE
        )
        tvLog.text = builder
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
    }

    fun formatErrorChain(t: Throwable): String {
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
}
