package com.zapp.app.terminal

import android.content.Context
import android.view.KeyEvent
import android.view.MotionEvent
import com.termux.shared.termux.terminal.TermuxTerminalViewClientBase
import com.termux.terminal.TerminalSession
import com.termux.view.TerminalView

class ZappTerminalViewClient(
    private val context: Context,
    private val terminalView: TerminalView,
    private val onToggleKeyboard: () -> Unit,
) : TermuxTerminalViewClientBase() {

    override fun shouldBackButtonBeMappedToEscape(): Boolean = false

    override fun onSingleTapUp(e: MotionEvent) {
        terminalView.requestFocus()
    }

    override fun onLongPress(event: MotionEvent): Boolean {
        // Long-press enters TerminalView's own text-selection mode.
        return false
    }

    override fun onKeyDown(keyCode: Int, e: KeyEvent, session: TerminalSession): Boolean {
        return false
    }

    override fun readControlKey(): Boolean = false
    override fun readAltKey(): Boolean = false
    override fun readShiftKey(): Boolean = false
    override fun readFnKey(): Boolean = false

    fun onToggleSoftKeyboardRequest() = onToggleKeyboard()
}
