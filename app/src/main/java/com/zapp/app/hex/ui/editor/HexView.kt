package com.zapp.app.hex.ui.editor

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.Choreographer
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.View
import androidx.core.content.ContextCompat
import com.zapp.app.R
import com.zapp.app.hex.core.HexFormat
import com.zapp.app.hex.data.HexDocument
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

class HexView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    companion object {
        private const val BYTES_PER_ROW = 8
        private const val ROW_HEIGHT_DP = 25f
        private const val CONTROL_BOX_FROM = 0x10
        private const val ASCII_GAP_DP = 14f
        private const val DIVIDER_OFFSET_DP = 7f
    }

    var document: HexDocument? = null
        set(value) {
            field = value
            cursorPos = 0
            nibble = 0
            scrollYPx = 0.0
            offsetDigits = max(5, (value?.size ?: 0).toString(16).length)
            computeMetrics()
            invalidate()
        }

    var cursorPos: Long = 0
        private set

    var onCursorChanged: ((Long) -> Unit)? = null

    private var nibble = 0
    private var offsetDigits = 5
    private var scrollYPx = 0.0

    private val density = resources.displayMetrics.density
    private val scaledDensity = resources.displayMetrics.scaledDensity

    private fun dp(value: Float): Float = value * density

    private val textSizePx = 14f * scaledDensity
    private val rowHeight = dp(ROW_HEIGHT_DP)
    private val headerHeight = dp(26f)

    private val offsetPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Typeface.MONOSPACE
        textSize = textSizePx
        color = ContextCompat.getColor(context, R.color.text_offset)
    }
    private val hexPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Typeface.MONOSPACE
        textSize = textSizePx
        color = ContextCompat.getColor(context, R.color.text_byte)
    }
    private val asciiPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Typeface.MONOSPACE
        textSize = textSizePx
        color = ContextCompat.getColor(context, R.color.text_ascii)
    }
    private val headerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Typeface.MONOSPACE
        textSize = 12.5f * scaledDensity
        color = ContextCompat.getColor(context, R.color.text_secondary)
        textAlign = Paint.Align.CENTER
    }
    private val selectionPaint = Paint().apply {
        color = ContextCompat.getColor(context, R.color.selection)
        style = Paint.Style.FILL
    }
    private val headerBgPaint = Paint().apply {
        color = ContextCompat.getColor(context, R.color.grid_header_bg)
        style = Paint.Style.FILL
    }
    private val linePaint = Paint().apply {
        color = ContextCompat.getColor(context, R.color.divider)
        strokeWidth = dp(1f)
    }
    private val rowBandPaint = Paint().apply {
        color = ContextCompat.getColor(context, R.color.cursor_row)
        style = Paint.Style.FILL
    }
    private val boxPaint = Paint().apply {
        style = Paint.Style.STROKE
        strokeWidth = dp(1f)
    }
    private val cursorPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.accent)
        style = Paint.Style.FILL
    }

    private val blinkHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private var blinkOn = true
    private val blinkRunnable = object : Runnable {
        override fun run() {
            blinkOn = !blinkOn
            invalidate()
            blinkHandler.postDelayed(this, 530)
        }
    }

    private fun resetBlink() {
        blinkOn = true
        blinkHandler.removeCallbacks(blinkRunnable)
        blinkHandler.postDelayed(blinkRunnable, 530)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        resetBlink()
    }

    override fun onDetachedFromWindow() {
        blinkHandler.removeCallbacks(blinkRunnable)
        super.onDetachedFromWindow()
    }
    private val modifiedColor = ContextCompat.getColor(context, R.color.text_modified)
    private val asciiColor = ContextCompat.getColor(context, R.color.text_ascii)
    private val asciiChars = CharArray(1)
    private val normalByteColor = ContextCompat.getColor(context, R.color.text_byte)
    private val whiteColor = ContextCompat.getColor(context, R.color.text_primary)

    private var charWidth = 0f
    private var padLeft = 0f
    private var offsetWidth = 0f
    private var hexStartX = 0f
    private var cellWidth = 0f
    private var groupGap = 0f
    private var asciiStartX = 0f
    private var asciiCellWidth = 0f

    private fun computeMetrics() {
        charWidth = hexPaint.measureText("0")
        padLeft = dp(10f)
        offsetWidth = offsetDigits * charWidth
        hexStartX = padLeft + offsetWidth + dp(9f)
        groupGap = dp(6f)
        asciiCellWidth = charWidth + dp(2.5f)
        val minCell = charWidth * 2 + dp(3.5f)
        val avail = width - dp(10f) - hexStartX
        val fixed = charWidth * 3 + groupGap + dp(ASCII_GAP_DP) + (BYTES_PER_ROW - 1) * asciiCellWidth
        cellWidth = if (width > 0) max(minCell, (avail - fixed) / (BYTES_PER_ROW - 1)) else minCell
        val hexEnd = hexCellX(BYTES_PER_ROW - 1) + charWidth * 2
        asciiStartX = hexEnd + dp(ASCII_GAP_DP)
    }

    private fun hexCellX(index: Int): Float {
        var x = hexStartX + index * cellWidth
        if (index >= 4) x += groupGap
        return x
    }

    private fun asciiCellX(index: Int): Float = asciiStartX + index * asciiCellWidth

    private fun totalRows(): Long {
        val doc = document ?: return 0
        if (doc.size == 0L) return 0
        return (doc.size + BYTES_PER_ROW - 1) / BYTES_PER_ROW
    }

    private fun viewportHeight(): Float = height - headerHeight

    private fun maxScroll(): Double {
        val content = totalRows() * rowHeight
        return max(0.0, content - viewportHeight().toDouble())
    }

    private fun clampScroll() {
        val max = maxScroll()
        if (scrollYPx < 0) scrollYPx = 0.0
        if (scrollYPx > max) scrollYPx = max
    }

    fun refresh() {
        invalidate()
    }

    fun setCursor(pos: Long) {
        resetBlink()
        val doc = document ?: return
        if (doc.size == 0L) return
        cursorPos = pos.coerceIn(0, doc.size - 1)
        nibble = 0
        ensureCursorVisible()
        invalidate()
        onCursorChanged?.invoke(cursorPos)
    }

    fun gotoPosition(pos: Long) {
        resetBlink()
        val doc = document ?: return
        if (doc.size == 0L) return
        cursorPos = pos.coerceIn(0, doc.size - 1)
        nibble = 0
        val rowTop = (cursorPos / BYTES_PER_ROW) * rowHeight.toDouble()
        scrollYPx = (rowTop - viewportHeight() / 3.0).coerceIn(0.0, maxScroll())
        invalidate()
        onCursorChanged?.invoke(cursorPos)
    }

    private fun ensureCursorVisible() {
        val rowTop = (cursorPos / BYTES_PER_ROW) * rowHeight.toDouble()
        val rowBottom = rowTop + rowHeight
        val viewH = viewportHeight().toDouble()
        if (rowTop < scrollYPx) {
            scrollYPx = rowTop
        } else if (rowBottom > scrollYPx + viewH) {
            scrollYPx = rowBottom - viewH
        }
        clampScroll()
    }

    fun inputHexDigit(digit: Int): Boolean {
        resetBlink()
        val doc = document ?: return false
        if (!doc.writable || doc.size == 0L) return false
        val current = doc.byteAt(cursorPos)
        val newValue = if (nibble == 0) {
            (digit shl 4) or (current and 0x0F)
        } else {
            (current and 0xF0) or digit
        }
        doc.setBytes(cursorPos, byteArrayOf(newValue.toByte()))
        if (nibble == 0) {
            nibble = 1
        } else {
            nibble = 0
            if (cursorPos < doc.size - 1) cursorPos++
        }
        ensureCursorVisible()
        invalidate()
        onCursorChanged?.invoke(cursorPos)
        return true
    }

    fun inputAscii(ch: Char): Boolean {
        resetBlink()
        val doc = document ?: return false
        if (!doc.writable || doc.size == 0L) return false
        doc.setBytes(cursorPos, byteArrayOf((ch.code and 0xFF).toByte()))
        nibble = 0
        if (cursorPos < doc.size - 1) cursorPos++
        ensureCursorVisible()
        invalidate()
        onCursorChanged?.invoke(cursorPos)
        return true
    }

    fun moveBack() {
        resetBlink()
        if (nibble == 1) {
            nibble = 0
        } else if (cursorPos > 0) {
            cursorPos--
        }
        ensureCursorVisible()
        invalidate()
        onCursorChanged?.invoke(cursorPos)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        computeMetrics()
        clampScroll()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val doc = document ?: return
        val fm = hexPaint.fontMetrics
        if (doc.size > 0L) {
            canvas.save()
            canvas.clipRect(0f, headerHeight, width.toFloat(), height.toFloat())
            val dividerHexX = hexCellX(BYTES_PER_ROW - 1) + charWidth * 2 + dp(DIVIDER_OFFSET_DP)
            val dividerOffsetX = padLeft + offsetWidth + dp(4f)
            canvas.drawLine(dividerOffsetX, headerHeight, dividerOffsetX, height.toFloat(), linePaint)
            canvas.drawLine(dividerHexX, headerHeight, dividerHexX, height.toFloat(), linePaint)
            val firstRow = (scrollYPx / rowHeight).toLong()
            val rowOffsetPx = (scrollYPx - firstRow * rowHeight).toFloat()
            var row = firstRow
            var rowTop = headerHeight - rowOffsetPx
            val hexChars = CharArray(2)
            val digits = "0123456789ABCDEF"
            while (rowTop < height) {
                val rowStart = row * BYTES_PER_ROW
                if (rowStart >= doc.size) break
                val baseline = rowTop + rowHeight / 2f - (fm.ascent + fm.descent) / 2f
                if (cursorPos >= rowStart && cursorPos < rowStart + BYTES_PER_ROW) {
                    canvas.drawRect(dividerOffsetX, rowTop, width.toFloat(), rowTop + rowHeight, rowBandPaint)
                }
                canvas.drawText(HexFormat.offsetHex(rowStart, offsetDigits), padLeft, baseline, offsetPaint)
                var col = 0
                while (col < BYTES_PER_ROW) {
                    val pos = rowStart + col
                    if (pos >= doc.size) break
                    val value = doc.byteAt(pos)
                    val cellX = hexCellX(col)
                    val isCursor = pos == cursorPos
                    hexChars[0] = digits[(value shr 4) and 0xF]
                    hexChars[1] = digits[value and 0xF]
                    hexPaint.color = if (doc.isModified(pos)) modifiedColor else normalByteColor
                    canvas.drawText(hexChars, 0, 2, cellX, baseline, hexPaint)
                    if (isCursor && blinkOn) {
                        val caretX = cellX + nibble * charWidth - dp(1f)
                        canvas.drawRect(caretX, rowTop + dp(3f), caretX + dp(2f), rowTop + rowHeight - dp(3f), cursorPaint)
                    }
                    val asciiX = asciiCellX(col)
                    if (isCursor) {
                        canvas.drawRect(asciiX - dp(1f), rowTop + dp(2f), asciiX + charWidth + dp(1f), rowTop + rowHeight - dp(2f), selectionPaint)
                    }
                    if (value in CONTROL_BOX_FROM..0x1F || value in 0x7F..0x9F) {
                        boxPaint.color = if (isCursor) whiteColor else asciiColor
                        canvas.drawRect(asciiX + charWidth * 0.15f, baseline + fm.ascent * 0.8f, asciiX + charWidth * 0.85f, baseline, boxPaint)
                    } else if (value > 0x1F) {
                        asciiChars[0] = value.toChar()
                        asciiPaint.color = if (isCursor) whiteColor else asciiColor
                        canvas.drawText(asciiChars, 0, 1, asciiX, baseline, asciiPaint)
                    }
                    col++
                }
                row++
                rowTop += rowHeight
            }
            canvas.restore()
        }
        canvas.drawRect(0f, 0f, width.toFloat(), headerHeight, headerBgPaint)
        val headerBaseline = headerHeight / 2f - (headerPaint.fontMetrics.ascent + headerPaint.fontMetrics.descent) / 2f
        var i = 0
        while (i < BYTES_PER_ROW) {
            canvas.drawText(i.toString(), hexCellX(i) + charWidth, headerBaseline, headerPaint)
            canvas.drawText(i.toString(), asciiCellX(i) + charWidth / 2f, headerBaseline, headerPaint)
            i++
        }
        canvas.drawLine(0f, headerHeight, width.toFloat(), headerHeight, linePaint)
        if (doc.size == 0L) {
            canvas.drawText("Empty file", width / 2f, headerHeight + dp(40f), headerPaint)
        }
    }

    private var flingVelocity = 0.0
    private var flinging = false
    private var lastFrameTime = 0L

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!flinging) return
            if (lastFrameTime != 0L) {
                val dt = (frameTimeNanos - lastFrameTime) / 1_000_000_000.0
                scrollYPx += flingVelocity * dt
                val before = flingVelocity
                flingVelocity *= Math.pow(0.12, dt)
                if (scrollYPx <= 0 || scrollYPx >= maxScroll()) {
                    clampScroll()
                    flinging = false
                }
                if (abs(flingVelocity) < 24 || before == 0.0) {
                    flinging = false
                }
                invalidate()
            }
            lastFrameTime = frameTimeNanos
            if (flinging) {
                Choreographer.getInstance().postFrameCallback(this)
            }
        }
    }

    private fun startFling(velocityPxPerSec: Double) {
        flingVelocity = velocityPxPerSec
        flinging = true
        lastFrameTime = 0L
        Choreographer.getInstance().postFrameCallback(frameCallback)
    }

    private fun stopFling() {
        flinging = false
    }

    private val gestureDetector = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDown(e: MotionEvent): Boolean {
            stopFling()
            return true
        }

        override fun onScroll(e1: MotionEvent?, e2: MotionEvent, distanceX: Float, distanceY: Float): Boolean {
            scrollYPx += distanceY
            clampScroll()
            invalidate()
            return true
        }

        override fun onFling(e1: MotionEvent?, e2: MotionEvent, velocityX: Float, velocityY: Float): Boolean {
            startFling(-velocityY.toDouble())
            return true
        }

        override fun onSingleTapUp(e: MotionEvent): Boolean {
            val pos = hitTest(e.x, e.y)
            if (pos != null) {
                setCursor(pos)
            }
            return true
        }
    })

    private fun hitTest(x: Float, y: Float): Long? {
        val doc = document ?: return null
        if (doc.size == 0L || y < headerHeight) return null
        val contentY = y - headerHeight + scrollYPx
        val row = (contentY / rowHeight).toLong()
        if (row < 0) return null
        val rowStart = row * BYTES_PER_ROW
        if (rowStart >= doc.size) return null
        var col = 0
        while (col < BYTES_PER_ROW) {
            val cellX = hexCellX(col)
            val half = (cellWidth - charWidth * 2) / 2f
            if (x >= cellX - half && x < cellX + charWidth * 2 + half) {
                return min(rowStart + col, doc.size - 1)
            }
            col++
        }
        col = 0
        while (col < BYTES_PER_ROW) {
            val cellX = asciiCellX(col)
            if (x >= cellX - dp(2f) && x < cellX + asciiCellWidth) {
                return min(rowStart + col, doc.size - 1)
            }
            col++
        }
        if (x < hexStartX) return rowStart
        return null
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        gestureDetector.onTouchEvent(event)
        return true
    }
}
