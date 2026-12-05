package com.zapp.app.ui.dumper

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View
import androidx.core.graphics.PathParser
import kotlin.math.sin
import kotlin.random.Random

// Decorative header animation for the dumper screen: a pulsing Unity cube
// over two drifting sine waves, with twinkling stars behind it.
class DumperAnimView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    private val density = resources.displayMetrics.density
    private var startMillis = 0L
    private var animating = false

    private val cubePath: Path? = try {
        PathParser.createPathFromPathData(UNITY_PATH)
    } catch (e: Exception) {
        null
    }

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF8A3DC1.toInt()
        style = Paint.Style.FILL
    }
    private val cubePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFDB35BB.toInt()
        style = Paint.Style.FILL
    }
    private val waveMagenta = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFDB35BB.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 2f * density
        alpha = 120
    }
    private val waveTeal = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF19D3C5.toInt()
        style = Paint.Style.STROKE
        strokeWidth = 2f * density
        alpha = 120
    }
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFFFFFFFF.toInt()
        style = Paint.Style.FILL
    }

    // Fixed pseudo-random star field, regenerated when the size changes.
    private data class Star(val x: Float, val y: Float, val r: Float, val phase: Float, val speed: Float)

    private var stars: List<Star> = emptyList()

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        val random = Random(42)
        stars = List(36) {
            Star(
                x = random.nextFloat() * w,
                y = random.nextFloat() * h,
                r = (0.8f + random.nextFloat() * 1.4f) * density,
                phase = random.nextFloat() * 6.28f,
                speed = 0.6f + random.nextFloat() * 1.4f
            )
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startMillis = System.currentTimeMillis()
        animating = true
        invalidate()
    }

    override fun onDetachedFromWindow() {
        animating = false
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val t = (System.currentTimeMillis() - startMillis) / 1000f
        val w = width.toFloat()
        val h = height.toFloat()
        if (w == 0f || h == 0f) return

        // Twinkling stars.
        for (star in stars) {
            starPaint.alpha = (90 + 140 * (0.5f + 0.5f * sin(t * star.speed + star.phase))).toInt()
            canvas.drawCircle(star.x, star.y, star.r, starPaint)
        }

        // Two sine waves drifting in opposite directions.
        drawWave(canvas, w, h * 0.62f, h * 0.10f, t * 1.4f, waveMagenta)
        drawWave(canvas, w, h * 0.70f, h * 0.07f, -t * 1.1f, waveTeal)

        // Pulsing Unity cube in the center, with a soft violet halo.
        val path = cubePath
        if (path != null) {
            val base = h * 0.52f
            val pulse = 1f + 0.045f * sin(t * 2f)
            canvas.save()
            canvas.translate(w / 2f, h / 2f)
            canvas.scale(base / 24f * pulse * 1.25f, base / 24f * pulse * 1.25f)
            canvas.translate(-12f, -12f)
            glowPaint.alpha = (40 + 25 * (0.5f + 0.5f * sin(t * 2f))).toInt()
            canvas.drawPath(path, glowPaint)
            canvas.restore()

            canvas.save()
            canvas.translate(w / 2f, h / 2f)
            canvas.scale(base / 24f * pulse, base / 24f * pulse)
            canvas.translate(-12f, -12f)
            cubePaint.alpha = (215 + 40 * (0.5f + 0.5f * sin(t * 2f))).toInt()
            canvas.drawPath(path, cubePaint)
            canvas.restore()
        }

        if (animating) postInvalidateOnAnimation()
    }

    private fun drawWave(canvas: Canvas, w: Float, midY: Float, amp: Float, phase: Float, paint: Paint) {
        val path = Path()
        val step = 6f * density
        var x = 0f
        path.moveTo(0f, midY + amp * sin(phase))
        while (x < w) {
            x += step
            path.lineTo(x, midY + amp * sin(phase + x / (26f * density)))
        }
        canvas.drawPath(path, paint)
    }

    private companion object {
        // Unity cube logo path (24x24 viewport), same data as ic_unity.
        const val UNITY_PATH =
            "M12.9288,4.2939 16.7285,6.4868c0.1366,0.077 0.1415,0.2905 0,0.3675l-4.515,2.6076a0.4192,0.4192 0 0 1 -0.4246,0L7.274,6.8543c-0.139,-0.0745 -0.1415,-0.293 0,-0.3675l3.7972,-2.193V0L1.3758,5.5977V16.793l3.7177,-2.1456v-4.3858c-0.0025,-0.1565 0.1813,-0.2682 0.318,-0.1838l4.5148,2.6076a0.4252,0.4252 0 0 1 0.2136,0.3676v5.2127c0.0025,0.1565 -0.1813,0.2682 -0.3179,0.1838l-3.7996,-2.1929 -3.7178,2.1457L12,24l9.6954,-5.5977 -3.7178,-2.1457 -3.7996,2.1929c-0.1341,0.082 -0.3229,-0.0248 -0.3179,-0.1838V13.053c0,-0.1565 0.087,-0.2956 0.2136,-0.3676l4.5149,-2.6076c0.134,-0.082 0.3228,0.0224 0.3179,0.1838v4.3858l3.7177,2.1456V5.5977L12.9288,0Z"
    }
}
