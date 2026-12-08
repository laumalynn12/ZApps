package com.zapp.app.terminal

import android.content.Context
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.inputmethod.InputMethodManager
import com.termux.shared.termux.extrakeys.ExtraKeysView
import com.termux.shared.termux.extrakeys.SpecialButton
import com.termux.shared.termux.terminal.TermuxTerminalViewClientBase
import com.termux.terminal.TerminalSession
import com.termux.view.TerminalView

class ZappTerminalViewClient(
    private val context: Context,
    private val terminalView: TerminalView,
    initialFontSize: Int,
    defaultFontSize: Int,
    private val onFontSizeChanged: (Int) -> Unit,
    private val onToggleKeyboard: () -> Unit,
) : TermuxTerminalViewClientBase() {

    var extraKeysView: ExtraKeysView? = null
    private var fontSize = initialFontSize
    private val minFontSize = (defaultFontSize / 2).coerceAtLeast(12)
    private val maxFontSize = (defaultFontSize * 5 / 2).coerceAtLeast(defaultFontSize + 2)

    val currentFontSize: Int get() = fontSize

    fun changeFontSize(step: Int): Int {
        val next = (fontSize + step).coerceIn(minFontSize, maxFontSize)
        if (next != fontSize) {
            fontSize = next
            terminalView.setTextSize(next)
            terminalView.updateSize()
            terminalView.onScreenUpdated()
            onFontSizeChanged(next)
        }
        return fontSize
    }

    override fun onScale(scale: Float): Float {
        val step = when {
            scale < 0.9f -> -2
            scale > 1.1f -> 2
            else -> return scale
        }
        changeFontSize(step)
        return 1.0f
    }

    override fun shouldBackButtonBeMappedToEscape(): Boolean = false

    override fun onSingleTapUp(e: MotionEvent) {
        terminalView.requestFocus()
        if (e.isFromSource(InputDevice.SOURCE_MOUSE)) return
        if (terminalView.mEmulator?.isMouseTrackingActive() == true) return
        terminalView.post {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.showSoftInput(terminalView, 0)
        }
    }

    override fun onLongPress(event: MotionEvent): Boolean {
        return false
    }

    override fun onKeyDown(keyCode: Int, e: KeyEvent, session: TerminalSession): Boolean {
        return false
    }

    override fun readControlKey(): Boolean =
        extraKeysView?.readSpecialButton(SpecialButton.CTRL, true) == true

    override fun readAltKey(): Boolean =
        extraKeysView?.readSpecialButton(SpecialButton.ALT, true) == true

    override fun readShiftKey(): Boolean =
        extraKeysView?.readSpecialButton(SpecialButton.SHIFT, true) == true

    override fun readFnKey(): Boolean =
        extraKeysView?.readSpecialButton(SpecialButton.FN, true) == true

    fun onToggleSoftKeyboardRequest() = onToggleKeyboard()
}
