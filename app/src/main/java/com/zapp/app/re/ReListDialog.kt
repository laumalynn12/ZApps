package com.zapp.app.re

import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.view.LayoutInflater
import android.view.View
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R

/** Modal option-list dialog used across RE Studio actions. */
class ReListDialogController(private val fragment: Fragment) {

    fun showCustomListDialog(
        title: String,
        subtitle: String,
        options: List<ReDialogOption>,
        onCancel: (() -> Unit)? = null,
        onSelect: (Int) -> Unit,
    ) {
        val ctx = fragment.context ?: return
        val dialogView = LayoutInflater.from(ctx).inflate(R.layout.dialog_re_list, null)
        val tvTitle = dialogView.findViewById<TextView>(R.id.tvDialogTitle)
        val tvSub = dialogView.findViewById<TextView>(R.id.tvDialogSubtitle)
        val rv = dialogView.findViewById<RecyclerView>(R.id.rvDialogOptions)
        val btnCancel = dialogView.findViewById<TextView>(R.id.btnDialogCancel)

        tvTitle.text = title
        if (subtitle.isNotBlank()) {
            tvSub.text = subtitle
            tvSub.visibility = View.VISIBLE
        }

        val dialog = AlertDialog.Builder(ctx)
            .setView(dialogView)
            .create()

        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))

        rv.layoutManager = LinearLayoutManager(ctx)
        rv.adapter = ReDialogOptionAdapter(options) { index ->
            dialog.dismiss()
            onSelect(index)
        }
        btnCancel.setOnClickListener {
            dialog.dismiss()
            onCancel?.invoke()
        }
        dialog.setOnCancelListener { onCancel?.invoke() }
        dialog.show()
    }

}
