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
import java.nio.ByteOrder

class HexEditorActivity : AppCompatActivity() {

    private lateinit var binding: ActivityHexEditorBinding
    private var document: HexDocument? = null
    private var searchType = "Hex Text"
    private var baseFileName = ""
    private val inspectorValues = ArrayList<TextView>()

    private val apkController: ApkHexController by lazy {
        ApkHexController(
            activity = this,
            getBinding = { if (::binding.isInitialized) binding else null },
            getDocument = { document },
            setDocument = { document = it },
            setBaseFileName = { baseFileName = it },
            onLibraryOpened = {
                binding.hexView.document = document
                refreshTitle()
                binding.hexView.refresh()
                updateStatus()
                updateUndoRedo()
            },
            onDocumentSaved = {
                binding.hexView.refresh()
                refreshTitle()
                afterEdit()
            },
        )
    }

    private val hexGenController: HexGenDialogController by lazy { HexGenDialogController(this) }

    private val hexDropdowns: HexDropdowns by lazy {
        HexDropdowns(this) { if (::binding.isInitialized) binding else null }
    }

    private fun showMenuDialog(icons: List<Int>, labels: List<String>, onPick: (Int) -> Unit) =
        hexDropdowns.showMenuDialog(icons, labels, onPick)

    private fun showListDialog(
        title: String,
        items: List<String>,
        matchAnchorWidth: Boolean = false,
        onPick: (String) -> Unit,
    ) = hexDropdowns.showListDialog(title, items, matchAnchorWidth, onPick)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityHexEditorBinding.inflate(layoutInflater)
        setContentView(binding.root)
        val uri = intent.data
        if (uri == null) {
            finish()
            return
        }
        // APKs go through the library picker first; cover the editor until
        // the user picks a library so raw APK bytes are never shown/editable.
        val openedName = displayName(uri)
        val uriPath = uri.path ?: ""
        if (openedName.endsWith(".apk", ignoreCase = true) ||
            uriPath.endsWith(".apk", ignoreCase = true)
        ) {
            apkController.showApkOverlay("Reading APK libraries...")
        }
        if (!openDocument(uri)) {
            toast("Cannot open file")
            finish()
            return
        }
        baseFileName = displayName(uri)
        refreshTitle()
        binding.hexView.document = document
        binding.hexView.onCursorChanged = {
            updateStatus()
            if (binding.panelInspector.visibility == View.VISIBLE) {
                refreshInspector()
            }
        }
        // Both panels span half the screen width.
        val halfWidth = resources.displayMetrics.widthPixels / 2
        binding.panelSearch.layoutParams = binding.panelSearch.layoutParams.apply { width = halfWidth }
        binding.panelInspector.layoutParams = binding.panelInspector.layoutParams.apply { width = halfWidth }
        buildKeypad()
        buildInspectorRows()
        wireActions()
        binding.scrim.setOnClickListener {
            binding.panelContainer.closePanel()
        }
        binding.panelContainer.onStateChanged = { open ->
            binding.scrim.visibility = if (open) View.VISIBLE else View.GONE
        }
        updateStatus()
        updateUndoRedo()
        if (document?.writable != true) {
            toast("Opened read-only")
        }
        apkController.maybeEnterApkMode(uri, baseFileName)
        val openOffset = intent.getLongExtra(EXTRA_OFFSET, -1L)
        val openedDoc = document
        if (openOffset >= 0L && openedDoc != null && openedDoc.size > 0L) {
            binding.hexView.setCursor(openOffset.coerceAtMost(openedDoc.size - 1L))
            binding.hexView.refresh()
            updateStatus()
        }
        // Come back where the user left off after a recreation.
        val savedCursor = savedInstanceState?.getLong("cursor", 0L) ?: 0L
        if (savedCursor > 0L) {
            binding.hexView.setCursor(savedCursor)
            binding.hexView.refresh()
            updateStatus()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putLong("cursor", binding.hexView.cursorPos)
    }

    private fun openDocument(uri: Uri): Boolean {
        return try {
            if (uri.scheme == "file") {
                val file = File(uri.path ?: return false)
                document = HexDocument(FileByteSource(file), file.canWrite())
            } else {
                var writable = true
                val pfd = try {
                    contentResolver.openFileDescriptor(uri, "rw")
                } catch (e: Exception) {
                    writable = false
                    contentResolver.openFileDescriptor(uri, "r")
                } ?: return false
                document = HexDocument(FdByteSource(pfd), writable)
            }
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun displayName(uri: Uri): String {
        if (uri.scheme == "content") {
            try {
                val cursor = contentResolver.query(uri, null, null, null, null)
                if (cursor != null) {
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0 && cursor.moveToFirst()) {
                        val name = cursor.getString(index)
                        cursor.close()
                        if (!name.isNullOrEmpty()) return name
                    }
                    cursor.close()
                }
            } catch (e: Exception) {
            }
        }
        val segment = uri.lastPathSegment ?: return "file"
        return segment.substringAfterLast('/')
    }

    private fun buildKeypad() {
        val labels = "0123456789ABCDEF"
        var row: LinearLayout? = null
        var i = 0
        while (i < labels.length) {
            if (i % 8 == 0) {
                row = LinearLayout(this)
                row.orientation = LinearLayout.HORIZONTAL
                binding.keypadContainer.addView(row)
            }
            val label = labels[i]
            val key = TextView(this)
            key.text = label.toString()
            key.gravity = Gravity.CENTER
            key.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            key.setTextColor(ContextCompat.getColor(this, R.color.key_text))
            val params = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            key.layoutParams = params
            key.setPadding(0, dp(9), 0, dp(9))
            val out = TypedValue()
            theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, out, true)
            key.setBackgroundResource(out.resourceId)
            key.setOnClickListener {
                if (binding.hexView.inputHexDigit(Character.digit(label, 16))) {
                    updateUndoRedo()
                }
            }
            row?.addView(key)
            i++
        }
    }

    private fun buildInspectorRows() {
        val labels = listOf(
            "Signed Byte", "Unsigned Byte", "Signed Short", "Unsigned Short",
            "Signed Int", "Unsigned Int", "Signed Long", "Unsigned Long",
            "Float", "Double"
        )
        for (label in labels) {
            val labelView = TextView(this)
            labelView.text = label
            labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            labelView.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            val labelParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            labelParams.topMargin = dp(10)
            labelView.layoutParams = labelParams
            val valueView = TextView(this)
            valueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            valueView.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            binding.inspRows.addView(labelView)
            binding.inspRows.addView(valueView)
            inspectorValues.add(valueView)
        }
    }

    private fun wireActions() {
        binding.btnUndo.setOnClickListener {
            val pos = document?.undo()
            if (pos != null) {
                binding.hexView.setCursor(pos)
                binding.hexView.refresh()
                afterEdit()
            }
        }
        binding.btnRedo.setOnClickListener {
            val pos = document?.redo()
            if (pos != null) {
                binding.hexView.setCursor(pos)
                binding.hexView.refresh()
                afterEdit()
            }
        }
        binding.btnSave.setOnClickListener {
            if (apkController.isApkMode()) {
                apkController.savePatchedApk()
                return@setOnClickListener
            }
            try {
                document?.save()
                binding.hexView.refresh()
                afterEdit()
                toast("Saved")
            } catch (e: Exception) {
                toast("Save failed")
            }
        }
        binding.btnMore.setOnClickListener { view ->
            hexDropdowns.menuAnchor = view
            showMainMenu()
        }
        binding.btnKeyboardMode.setOnClickListener {
            binding.keypadContainer.visibility =
                if (binding.keypadContainer.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        }
        // Only the value segment is tappable; the highlight covers just that segment.
        binding.btnDataType.setOnClickListener {
            hexDropdowns.menuAnchor = binding.rowDataType
            showListDialog("Data type", HexFormat.searchTypes, matchAnchorWidth = true) { chosen ->
                searchType = chosen
                binding.tvDataType.text = chosen
            }
        }
        binding.btnDoSearch.setOnClickListener {
            doSearch(binding.hexView.cursorPos)
        }
        binding.etSearchText.setOnEditorActionListener { view, actionId, _ ->
            if (actionId == android.view.inputmethod.EditorInfo.IME_ACTION_DONE) {
                val imm = getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager
                imm.hideSoftInputFromWindow(view.windowToken, 0)
                view.clearFocus()
                doSearch(binding.hexView.cursorPos)
                true
            } else {
                false
            }
        }
        binding.btnSearchNext.setOnClickListener {
            doSearch(binding.hexView.cursorPos + 1)
        }
        binding.cbInspectorEndian.setOnCheckedChangeListener { _, _ ->
            refreshInspector()
        }
    }

    private fun afterEdit() {
        updateStatus()
        updateUndoRedo()
        refreshTitle()
        if (binding.panelInspector.visibility == View.VISIBLE) {
            refreshInspector()
        }
    }

    private fun updateUndoRedo() {
        binding.btnUndo.alpha = if (document?.canUndo == true) 1f else 0.35f
        binding.btnRedo.alpha = if (document?.canRedo == true) 1f else 0.35f
        binding.btnSave.alpha = if (document?.dirty == true) 1f else 0.35f
    }

    private fun updateStatus() {
        val doc = document ?: return
        val pos = binding.hexView.cursorPos
        val value = doc.byteAt(pos)
        val mode = "[HEX]"
        binding.tvStatus.text = "Val: " + HexFormat.byteHex(value) + "h Pos: " +
            pos.toString(16).uppercase() + "h Size: " + doc.size.toString(16).uppercase() + "h " + mode
    }

    private fun refreshTitle() {
        binding.tvFileName.text = if (document?.dirty == true) baseFileName + " *" else baseFileName
    }

    private fun showMainMenu() {
        val apkMode = apkController.isApkMode()
        val icons = ArrayList<Int>().apply {
            add(R.drawable.ic_search)
            add(R.drawable.ic_eye)
            add(R.drawable.ic_goto)
            add(R.drawable.ic_paste)
            add(R.drawable.ic_hex_gen)
            if (apkMode) add(R.drawable.ic_layers)
            add(R.drawable.ic_exit)
        }
        val labels = ArrayList<String>().apply {
            add("Search")
            add("Inspector")
            add("Goto...")
            add("Paste from...")
            add("Hex Gen")
            if (apkMode) add("APK libraries")
            add("Exit")
        }
        showMenuDialog(icons, labels) { index ->
            when (index) {
                0 -> binding.panelContainer.openPanel(binding.panelSearch, true)
                1 -> {
                    binding.panelContainer.openPanel(binding.panelInspector, false)
                    refreshInspector()
                }
                2 -> showGotoDialog()
                3 -> showPasteMenu()
                4 -> hexGenController.show()
                else -> if (apkMode && index == labels.lastIndex - 1) {
                    apkController.showApkLibraryDialog()
                } else {
                    requestExit()
                }
            }
        }
    }

    // ---- APK container mode ----
    private fun showPasteMenu() {
        val labels = listOf(
            "Paste from Hex Text",
            "Paste from Decimal Text",
            "Paste from Binary Text",
            "Paste from Ascii",
            "Paste from Base64"
        )
        showListDialog("Paste from...", labels) { chosen ->
            showPasteInput(chosen)
        }
    }

    private fun showPasteInput(kind: String) {
        val inputBinding = DialogInputTextBinding.inflate(layoutInflater)
        inputBinding.tvInputTitle.text = kind
        val dialog = AlertDialog.Builder(this)
            .setView(inputBinding.root)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        inputBinding.btnInputCancel.setOnClickListener { dialog.dismiss() }
        inputBinding.btnInputOk.setOnClickListener {
            val text = inputBinding.etInputValue.text.toString()
            val data = when (kind) {
                "Paste from Hex Text" -> HexFormat.parseHexText(text)
                "Paste from Decimal Text" -> HexFormat.parseDecimalText(text)
                "Paste from Binary Text" -> HexFormat.parseBinaryText(text)
                "Paste from Ascii" -> HexFormat.asciiBytes(text)
                else -> HexFormat.parseBase64(text)
            }
            if (data == null || data.isEmpty()) {
                toast("Invalid input")
            } else {
                dialog.dismiss()
                val doc = document ?: return@setOnClickListener
                val start = binding.hexView.cursorPos
                doc.setBytes(start, data)
                binding.hexView.refresh()
                binding.hexView.setCursor(minOf(start + data.size, doc.size - 1))
                afterEdit()
            }
        }
        dialog.show()
    }

    private fun showGotoDialog() {
        val doc = document ?: return
        val gotoBinding = DialogGotoBinding.inflate(layoutInflater)
        gotoBinding.etGotoValue.hint = "0..." + (doc.size - 1).coerceAtLeast(0).toString(16).uppercase()
        var fixingGoto = false
        gotoBinding.etGotoValue.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {
            }

            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
            }

            override fun afterTextChanged(s: Editable?) {
                if (fixingGoto) return
                val text = s?.toString() ?: return
                if (text.length > 2 && (text.startsWith("0x") || text.startsWith("0X"))) {
                    fixingGoto = true
                    gotoBinding.etGotoValue.setText("0" + text.substring(2))
                    gotoBinding.etGotoValue.setSelection(gotoBinding.etGotoValue.text?.length ?: 0)
                    fixingGoto = false
                }
            }
        })
        val dialog = AlertDialog.Builder(this)
            .setView(gotoBinding.root)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        gotoBinding.btnGotoCancel.setOnClickListener { dialog.dismiss() }
        gotoBinding.btnGotoOk.setOnClickListener {
            val raw = gotoBinding.etGotoValue.text.toString().trim()
            val cleaned = if (raw.startsWith("0x") || raw.startsWith("0X")) "0" + raw.substring(2) else raw
            val value = if (gotoBinding.cbGotoHex.isChecked) {
                cleaned.toLongOrNull(16)
            } else {
                cleaned.toLongOrNull(10)
            }
            if (value == null) {
                toast("Invalid offset")
            } else {
                dialog.dismiss()
                binding.hexView.gotoPosition(value)
                updateStatus()
            }
        }
        dialog.show()
    }

    private fun doSearch(from: Long) {
        val doc = document ?: return
        val text = binding.etSearchText.text.toString()
        val pattern = HexFormat.patternFor(searchType, text, binding.cbSearchEndian.isChecked)
        if (pattern == null || pattern.isEmpty()) {
            toast("Invalid search content")
            return
        }
        var found = doc.find(pattern, from)
        if (found < 0 && from > 0) {
            found = doc.find(pattern, 0)
        }
        if (found < 0) {
            toast("Not found")
            return
        }
        // Found: drop the keyboard before jumping to the match.
        val imm = getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager
        imm.hideSoftInputFromWindow(binding.etSearchText.windowToken, 0)
        binding.etSearchText.clearFocus()
        binding.panelContainer.closePanel()
        binding.hexView.gotoPosition(found)
        updateStatus()
    }

    private fun refreshInspector() {
        val doc = document ?: return
        if (inspectorValues.size < 10) return
        val pos = binding.hexView.cursorPos
        val data = doc.readRange(pos, 8)
        binding.tvInspHex.text = HexFormat.hexDump(data)
        val buffer = ByteBuffer.wrap(data).order(
            if (binding.cbInspectorEndian.isChecked) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        )
        inspectorValues[0].text = data[0].toInt().toString()
        inspectorValues[1].text = (data[0].toInt() and 0xFF).toString()
        inspectorValues[2].text = buffer.getShort(0).toString()
        inspectorValues[3].text = (buffer.getShort(0).toInt() and 0xFFFF).toString()
        inspectorValues[4].text = buffer.getInt(0).toString()
        inspectorValues[5].text = (buffer.getInt(0).toLong() and 0xFFFFFFFFL).toString()
        inspectorValues[6].text = buffer.getLong(0).toString()
        inspectorValues[7].text = buffer.getLong(0).toULong().toString()
        inspectorValues[8].text = buffer.getFloat(0).toString()
        inspectorValues[9].text = buffer.getDouble(0).toString()
    }

    private fun requestExit() {
        if (document?.dirty == true) {
            AlertDialog.Builder(this)
                .setTitle("Unsaved changes")
                .setMessage("Save changes before exiting?")
                .setPositiveButton("Save") { _, _ ->
                    try {
                        document?.save()
                    } catch (e: Exception) {
                    }
                    finish()
                }
                .setNegativeButton("Discard") { _, _ -> finish() }
                .setNeutralButton("Cancel", null)
                .show()
        } else {
            finish()
        }
    }

    override fun onBackPressed() {
        if (binding.panelContainer.isOpen) {
            binding.panelContainer.closePanel()
            return
        }
        requestExit()
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (binding.keypadContainer.visibility == View.VISIBLE) {
            val digit = when (keyCode) {
                in KeyEvent.KEYCODE_0..KeyEvent.KEYCODE_9 -> keyCode - KeyEvent.KEYCODE_0
                in KeyEvent.KEYCODE_A..KeyEvent.KEYCODE_F -> keyCode - KeyEvent.KEYCODE_A + 10
                else -> -1
            }
            if (digit >= 0) {
                if (binding.hexView.inputHexDigit(digit)) {
                    updateUndoRedo()
                }
                return true
            }
            if (keyCode == KeyEvent.KEYCODE_DEL) {
                binding.hexView.moveBack()
                return true
            }
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onDestroy() {
        apkController.onDestroy()
        document?.close()
        super.onDestroy()
    }

    private fun dp(value: Int): Int {
        return (value * resources.displayMetrics.density).toInt()
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    companion object {
        const val EXTRA_OFFSET = "hex_offset"
    }
}
