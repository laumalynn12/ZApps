package com.zapp.app.hex.ui.editor

import android.app.Activity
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

/** Dialog generating ARMv7/ARM64 hex patch codes (see [HexGen]). */
class HexGenDialogController(private val activity: Activity) {

    fun show() {
        val genBinding = DialogHexGenBinding.inflate(activity.layoutInflater)
        val dialog = AlertDialog.Builder(activity)
            .setView(genBinding.root)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))

        val kinds = HexGen.Kind.values()
        genBinding.spKind.adapter = ArrayAdapter(
            activity,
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
                Toast.makeText(activity, "Nothing to copy - generate first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("hex", result))
            Toast.makeText(activity, "Copied", Toast.LENGTH_SHORT).show()
        }
        genBinding.btnGenClose.setOnClickListener { dialog.dismiss() }

        applyKindVisibility()
        dialog.show()
    }

}
