package com.zapp.app.hex.ui.editor

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.text.Editable
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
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
import com.zapp.app.hex.data.HexDocument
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityHexEditorBinding.inflate(layoutInflater)
        setContentView(binding.root)
        val uri = intent.data
        if (uri == null) {
            finish()
            return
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
            menuAnchor = view
            showMainMenu()
        }
        binding.btnKeyboardMode.setOnClickListener {
            binding.keypadContainer.visibility =
                if (binding.keypadContainer.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        }
        // Only the value segment is tappable; the highlight covers just that segment.
        binding.btnDataType.setOnClickListener {
            menuAnchor = binding.rowDataType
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

    // Anchor for dropdown menus; they open next to the tapped button, not centered.
    private var menuAnchor: View? = null

    private fun showMainMenu() {
        val icons = listOf(R.drawable.ic_search, R.drawable.ic_eye, R.drawable.ic_goto, R.drawable.ic_paste, R.drawable.ic_hex_gen, R.drawable.ic_exit)
        val labels = listOf("Search", "Inspector", "Goto...", "Paste from...", "Hex Gen", "Exit")
        showMenuDialog(icons, labels) { index ->
            when (index) {
                0 -> binding.panelContainer.openPanel(binding.panelSearch, true)
                1 -> {
                    binding.panelContainer.openPanel(binding.panelInspector, false)
                    refreshInspector()
                }
                2 -> showGotoDialog()
                3 -> showPasteMenu()
                4 -> showHexGenDialog()
                5 -> requestExit()
            }
        }
    }

    private fun showHexGenDialog() {
        val genBinding = DialogHexGenBinding.inflate(layoutInflater)
        val dialog = AlertDialog.Builder(this)
            .setView(genBinding.root)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))

        val kinds = HexGen.Kind.values()
        genBinding.spKind.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            HexGen.kindLabels(),
        )

        fun currentArch(): HexGen.Arch =
            if (genBinding.rbArmv7.isChecked) HexGen.Arch.ARMV7 else HexGen.Arch.ARM64

        fun currentKind(): HexGen.Kind = kinds[genBinding.spKind.selectedItemPosition.coerceIn(0, kinds.lastIndex)]

        fun runGenerate() {
            val kind = currentKind()
            val result = HexGen.generate(
                currentArch(),
                kind,
                genBinding.etValue.text.toString(),
                genBinding.rbTrue.isChecked,
            )
            genBinding.tvResult.text = result ?: "Invalid value"
            genBinding.tvResult.tag = result
        }

        fun applyKindVisibility() {
            val kind = currentKind()
            when (kind) {
                HexGen.Kind.BOOL -> {
                    genBinding.etValue.visibility = View.GONE
                    genBinding.rgBool.visibility = View.VISIBLE
                    genBinding.btnGenerate.visibility = View.VISIBLE
                }
                HexGen.Kind.NOP, HexGen.Kind.RET -> {
                    genBinding.etValue.visibility = View.GONE
                    genBinding.rgBool.visibility = View.GONE
                    genBinding.btnGenerate.visibility = View.GONE
                    runGenerate()
                }
                else -> {
                    genBinding.etValue.visibility = View.VISIBLE
                    genBinding.rgBool.visibility = View.GONE
                    genBinding.btnGenerate.visibility = View.VISIBLE
                }
            }
        }

        genBinding.spKind.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                applyKindVisibility()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
        }
        genBinding.rgArch.setOnCheckedChangeListener { _, _ ->
            if (currentKind() == HexGen.Kind.NOP || currentKind() == HexGen.Kind.RET) runGenerate()
        }
        genBinding.btnGenerate.setOnClickListener { runGenerate() }
        genBinding.btnGenCopy.setOnClickListener {
            val result = genBinding.tvResult.tag as? String
            if (result.isNullOrEmpty()) {
                Toast.makeText(this, "Nothing to copy - generate first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("hex", result))
            Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
        }
        genBinding.btnGenClose.setOnClickListener { dialog.dismiss() }

        applyKindVisibility()
        dialog.show()
    }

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

    private fun showMenuDialog(icons: List<Int>, labels: List<String>, onPick: (Int) -> Unit) {
        val container = LinearLayout(this)
        container.orientation = LinearLayout.VERTICAL
        container.setBackgroundResource(R.drawable.bg_dialog)
        container.setPadding(dp(8), dp(8), dp(8), dp(8))
        val popup = dropdownPopup(container)
        var i = 0
        while (i < labels.size) {
            val index = i
            val rowLayout = LinearLayout(this)
            rowLayout.orientation = LinearLayout.HORIZONTAL
            rowLayout.gravity = Gravity.CENTER_VERTICAL
            rowLayout.setPadding(dp(12), dp(11), dp(12), dp(11))
            val out = TypedValue()
            theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            rowLayout.setBackgroundResource(out.resourceId)
            val iconView = ImageView(this)
            iconView.setImageResource(icons[i])
            val iconParams = LinearLayout.LayoutParams(dp(24), dp(24))
            iconView.layoutParams = iconParams
            val textView = TextView(this)
            textView.text = labels[i]
            textView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            textView.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            val textParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            textParams.marginStart = dp(16)
            textView.layoutParams = textParams
            rowLayout.addView(iconView)
            rowLayout.addView(textView)
            rowLayout.setOnClickListener {
                popup.dismiss()
                onPick(index)
            }
            container.addView(rowLayout)
            i++
        }
        showDropdown(popup, container)
    }

    private fun showListDialog(title: String, items: List<String>, matchAnchorWidth: Boolean = false, onPick: (String) -> Unit) {
        val container = LinearLayout(this)
        container.orientation = LinearLayout.VERTICAL
        container.setBackgroundResource(R.drawable.bg_dialog)
        container.setPadding(dp(10), dp(12), dp(10), dp(12))
        val titleView = TextView(this)
        titleView.text = title
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        titleView.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
        titleView.setPadding(dp(12), dp(2), dp(12), dp(8))
        container.addView(titleView)
        // Long lists scroll inside a capped dropdown instead of filling the screen.
        val listLayout = LinearLayout(this)
        listLayout.orientation = LinearLayout.VERTICAL
        val scroller = ScrollView(this)
        scroller.addView(listLayout)
        if (items.size > 6) {
            scroller.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(264)
            )
        }
        container.addView(scroller)
        val popup = dropdownPopup(container)
        for (item in items) {
            val textView = TextView(this)
            textView.text = item
            textView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            textView.setTextColor(ContextCompat.getColor(this, R.color.text_primary))
            textView.setPadding(dp(12), dp(11), dp(12), dp(11))
            val out = TypedValue()
            theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            textView.setBackgroundResource(out.resourceId)
            textView.setOnClickListener {
                popup.dismiss()
                onPick(item)
            }
            listLayout.addView(textView)
        }
        showDropdown(popup, container, matchAnchorWidth)
    }

    private fun dropdownPopup(content: View): PopupWindow {
        val popup = PopupWindow(content, LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT, true)
        popup.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        popup.elevation = dp(8).toFloat()
        return popup
    }

    // Right-aligns the dropdown under its anchor, like an overflow menu.
    private fun showDropdown(popup: PopupWindow, content: View, matchAnchorWidth: Boolean = false) {
        val anchor = menuAnchor ?: binding.btnMore
        if (matchAnchorWidth) {
            popup.width = anchor.width
            popup.showAsDropDown(anchor, 0, dp(4))
        } else {
            content.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED)
            val xOffset = anchor.width - content.measuredWidth
            popup.showAsDropDown(anchor, xOffset, dp(4))
        }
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
