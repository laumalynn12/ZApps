package com.zapp.app.hex.ui.editor

import android.content.Context
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.View
import android.widget.FrameLayout
import kotlin.math.abs

class PanelContainer @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : FrameLayout(context, attrs) {

    var openPanel: View? = null
        private set

    private var fromLeft = true

    var onStateChanged: ((Boolean) -> Unit)? = null

    val isOpen: Boolean
        get() = openPanel != null

    private var downX = 0f
    private var downY = 0f
    private var dragging = false

    fun openPanel(panel: View, panelFromLeft: Boolean) {
        val current = openPanel
        if (current != null && current != panel) {
            current.visibility = GONE
            current.translationX = 0f
        }
        openPanel = panel
        fromLeft = panelFromLeft
        panel.visibility = VISIBLE
        panel.post {
            val width = panel.width.toFloat()
            if (width > 0) {
                panel.translationX = if (panelFromLeft) -width else width
                panel.animate().translationX(0f).setDuration(200).start()
            }
        }
        onStateChanged?.invoke(true)
    }

    fun closePanel() {
        val panel = openPanel ?: return
        openPanel = null
        val width = panel.width.toFloat()
        val target = if (fromLeft) -width else width
        if (width > 0) {
            panel.animate().translationX(target).setDuration(200).withEndAction {
                panel.visibility = GONE
                panel.translationX = 0f
            }.start()
        } else {
            panel.visibility = GONE
        }
        onStateChanged?.invoke(false)
    }

    override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
        val panel = openPanel ?: return false
        when (event.action) {
            MotionEvent.ACTION_DOWN -> {
                downX = event.x
                downY = event.y
                dragging = false
                return false
            }
            MotionEvent.ACTION_MOVE -> {
                if (dragging) return true
                val dx = event.x - downX
                val dy = event.y - downY
                if (abs(dx) > abs(dy) * 1.5f && abs(dx) > 24f) {
                    val closing = if (fromLeft) dx < 0 else dx > 0
                    val inside = event.x >= panel.left && event.x <= panel.right &&
                        event.y >= panel.top && event.y <= panel.bottom
                    if (closing && inside) {
                        dragging = true
                        return true
                    }
                }
                return false
            }
        }
        return false
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val panel = openPanel ?: return super.onTouchEvent(event)
        if (!dragging) return super.onTouchEvent(event)
        when (event.action) {
            MotionEvent.ACTION_MOVE -> {
                val dx = event.x - downX
                val width = panel.width.toFloat()
                panel.translationX = if (fromLeft) {
                    dx.coerceIn(-width, 0f)
                } else {
                    dx.coerceIn(0f, width)
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                dragging = false
                if (abs(panel.translationX) > panel.width / 3f) {
                    closePanel()
                } else {
                    panel.animate().translationX(0f).setDuration(150).start()
                }
                return true
            }
        }
        return true
    }
}
