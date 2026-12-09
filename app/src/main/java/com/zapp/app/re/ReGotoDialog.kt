package com.zapp.app.re

import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Handler
import android.view.LayoutInflater
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import com.zapp.app.R
import java.util.concurrent.ExecutorService

/** Go-to-address dialog for the Disasm tab. */
class GotoDialogController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getSession: () -> ReSession?,
    private val navigate: (startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) -> Unit,
) {

    fun show() {
        val ctx = fragment.context ?: return
        val view = LayoutInflater.from(ctx).inflate(R.layout.dialog_re_goto, null)
        val etInput = view.findViewById<EditText>(R.id.etGotoInput)
        val btnCancel = view.findViewById<TextView>(R.id.btnGotoCancel)
        val btnJump = view.findViewById<TextView>(R.id.btnGotoJump)

        etInput.setText(ReTsvParser.formatHex(ReStudioStore.disasmStartVa))
        etInput.setSelection(etInput.text.length)

        val dialog = AlertDialog.Builder(ctx)
            .setView(view)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))

        val submitAddress = {
            val raw = etInput.text.toString().trim()
            val activeSession = getSession()
            if (activeSession != null) {
                if (raw.startsWith("file:", ignoreCase = true) || raw.startsWith("+")) {
                    val hexPart = raw.removePrefix("file:").removePrefix("FILE:").removePrefix("+")
                    val off = ReTsvParser.parseHexAddress(hexPart)
                    if (off == null) {
                        Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                    } else {
                        dialog.dismiss()
                        worker.execute {
                            val mappedVa = activeSession.offsetToVa(off)
                            mainHandler.post {
                                if (!fragment.isAdded) return@post
                                if (mappedVa == null) {
                                    Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                                } else {
                                    navigate(mappedVa, mappedVa, ReTsvParser.formatHex(mappedVa), true)
                                }
                            }
                        }
                    }
                } else {
                    val va = ReTsvParser.parseHexAddress(raw)
                    if (va == null) {
                        Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                    } else {
                        dialog.dismiss()
                        navigate(va, va, ReTsvParser.formatHex(va), true)
                    }
                }
            }
        }

        etInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_GO || actionId == EditorInfo.IME_ACTION_DONE) {
                submitAddress()
                true
            } else false
        }
        btnJump.setOnClickListener { submitAddress() }
        btnCancel.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }

}
