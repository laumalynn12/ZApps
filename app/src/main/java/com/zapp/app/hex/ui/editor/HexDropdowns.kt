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

/** Dropdown popup menus anchored under a toolbar button. */
class HexDropdowns(
    private val activity: Activity,
    private val getBinding: () -> ActivityHexEditorBinding?,
) {
    var menuAnchor: View? = null

    fun showMenuDialog(icons: List<Int>, labels: List<String>, onPick: (Int) -> Unit) {
        val container = LinearLayout(activity)
        container.orientation = LinearLayout.VERTICAL
        container.setBackgroundResource(R.drawable.bg_dialog)
        container.setPadding(dp(8), dp(8), dp(8), dp(8))
        val popup = dropdownPopup(container)
        var i = 0
        while (i < labels.size) {
            val index = i
            val rowLayout = LinearLayout(activity)
            rowLayout.orientation = LinearLayout.HORIZONTAL
            rowLayout.gravity = Gravity.CENTER_VERTICAL
            rowLayout.setPadding(dp(12), dp(11), dp(12), dp(11))
            val out = TypedValue()
            activity.theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            rowLayout.setBackgroundResource(out.resourceId)
            val iconView = ImageView(activity)
            iconView.setImageResource(icons[i])
            val iconParams = LinearLayout.LayoutParams(dp(24), dp(24))
            iconView.layoutParams = iconParams
            val textView = TextView(activity)
            textView.text = labels[i]
            textView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            textView.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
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

    fun showListDialog(title: String, items: List<String>, matchAnchorWidth: Boolean = false, onPick: (String) -> Unit) {
        val container = LinearLayout(activity)
        container.orientation = LinearLayout.VERTICAL
        container.setBackgroundResource(R.drawable.bg_dialog)
        container.setPadding(dp(10), dp(12), dp(10), dp(12))
        val titleView = TextView(activity)
        titleView.text = title
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        titleView.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
        titleView.setPadding(dp(12), dp(2), dp(12), dp(8))
        container.addView(titleView)
        // Long lists scroll inside a capped dropdown instead of filling the screen.
        val listLayout = LinearLayout(activity)
        listLayout.orientation = LinearLayout.VERTICAL
        val scroller = ScrollView(activity)
        scroller.addView(listLayout)
        if (items.size > 6) {
            scroller.layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(264)
            )
        }
        container.addView(scroller)
        val popup = dropdownPopup(container)
        for (item in items) {
            val textView = TextView(activity)
            textView.text = item
            textView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f)
            textView.setTextColor(ContextCompat.getColor(activity, R.color.text_primary))
            textView.setPadding(dp(12), dp(11), dp(12), dp(11))
            val out = TypedValue()
            activity.theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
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
        val anchor = menuAnchor ?: getBinding()?.btnMore ?: return
        if (matchAnchorWidth) {
            popup.width = anchor.width
            popup.showAsDropDown(anchor, 0, dp(4))
        } else {
            content.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED)
            val xOffset = anchor.width - content.measuredWidth
            popup.showAsDropDown(anchor, xOffset, dp(4))
        }
    }


    private fun dp(value: Int): Int =
        (value * activity.activity.resources.displayMetrics.density).toInt()
}
