package com.zapp.app.re

import android.annotation.SuppressLint
import android.graphics.Typeface
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.TextPaint
import android.text.style.ClickableSpan
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R

/** Line-by-line monospace pseudocode adapter with per-bind C syntax highlighting and tappable function VAs. */
class PseudoAdapter(
    private val onJumpToVa: (Long, String) -> Unit,
) : RecyclerView.Adapter<PseudoAdapter.Holder>() {

    private val lines = ArrayList<String>()
    private var funcTargets: Map<String, Long> = emptyMap()
    private var lineDigits: Int = 1

    fun submitCode(rawCode: String, targets: Map<String, Long> = emptyMap()) {
        lines.clear()
        if (rawCode.isNotEmpty()) {
            val split = rawCode.split('\n')
            val end = if (split.isNotEmpty() && split.last().isEmpty()) split.size - 1 else split.size
            for (i in 0 until end) {
                lines.add(split[i])
            }
        }
        lineDigits = lines.size.coerceAtLeast(1).toString().length
        funcTargets = targets
        notifyDataSetChanged()
    }

    override fun getItemCount(): Int = lines.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_pseudo_line, parent, false)
        return Holder(view, onJumpToVa)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(position, lines[position], funcTargets, lineDigits)
    }

    class Holder(
        view: View,
        private val onJumpToVa: (Long, String) -> Unit,
    ) : RecyclerView.ViewHolder(view) {
        private val tvLineNum: TextView = view.findViewById(R.id.tvLineNum)
        private val tvCodeLine: TextView = view.findViewById(R.id.tvCodeLine)

        private val colorKeyword = ContextCompat.getColor(view.context, R.color.magenta)
        private val colorString = ContextCompat.getColor(view.context, R.color.text_ascii)
        private val colorNumber = ContextCompat.getColor(view.context, R.color.orange)
        private val colorComment = ContextCompat.getColor(view.context, R.color.text_offset)
        private val colorFunc = ContextCompat.getColor(view.context, R.color.teal)
        private val colorLabel = ContextCompat.getColor(view.context, R.color.violet)

        private var lastMeasuredDigits: Int = -1

        init {
            attachTapOnlySpanListener(tvCodeLine)
        }

        fun bind(position: Int, line: String, targets: Map<String, Long>, lineDigits: Int) {
            if (lastMeasuredDigits != lineDigits) {
                lastMeasuredDigits = lineDigits
                val textWidth = tvLineNum.paint.measureText("9".repeat(lineDigits.coerceAtLeast(1)))
                val targetWidth = kotlin.math.ceil(textWidth).toInt() + tvLineNum.paddingEnd
                val lp = tvLineNum.layoutParams
                if (lp != null && lp.width != targetWidth) {
                    lp.width = targetWidth
                    tvLineNum.layoutParams = lp
                }
            }
            tvLineNum.text = (position + 1).toString()
            tvCodeLine.text = highlightLine(line, targets)
        }

        private fun highlightLine(line: String, targets: Map<String, Long>): CharSequence {
            if (line.isEmpty()) return ""
            val sb = SpannableStringBuilder(line)
            val n = line.length
            var i = 0

            while (i < n) {
                val ch = line[i]
                // Single-line comment
                if (ch == '/' && i + 1 < n && line[i + 1] == '/') {
                    sb.setSpan(ForegroundColorSpan(colorComment), i, n, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                    break
                }
                // String literal
                if (ch == '"') {
                    val start = i
                    i++
                    while (i < n) {
                        if (line[i] == '\\' && i + 1 < n) {
                            i += 2
                            continue
                        }
                        if (line[i] == '"') {
                            i++
                            break
                        }
                        i++
                    }
                    sb.setSpan(ForegroundColorSpan(colorString), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                    continue
                }
                // Numeric literal (0x... or standalone digit sequence)
                if (ch.isDigit() && (i == 0 || !isIdentChar(line[i - 1]))) {
                    val start = i
                    if (ch == '0' && i + 1 < n && (line[i + 1] == 'x' || line[i + 1] == 'X')) {
                        i += 2
                        while (i < n && isHexChar(line[i])) i++
                    } else {
                        while (i < n && line[i].isDigit()) i++
                    }
                    sb.setSpan(ForegroundColorSpan(colorNumber), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                    continue
                }
                // Identifier / keyword / label / callable function
                if (ch.isLetter() || ch == '_' || ch == '$') {
                    val start = i
                    i++
                    while (i < n && isIdentChar(line[i])) i++
                    val word = line.substring(start, i)

                    if (KEYWORDS.contains(word)) {
                        sb.setSpan(ForegroundColorSpan(colorKeyword), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                        sb.setSpan(StyleSpan(Typeface.BOLD), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                    } else if (word.startsWith("label_") && i < n && line[i] == ':') {
                        sb.setSpan(ForegroundColorSpan(colorLabel), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                    } else if (i < n && line[i] == '(') {
                        val targetVa = resolveFuncTargetVa(word, targets)
                        sb.setSpan(ForegroundColorSpan(colorFunc), start, i, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                        if (targetVa != 0L) {
                            sb.setSpan(
                                object : ClickableSpan() {
                                    override fun onClick(widget: View) {
                                        onJumpToVa(targetVa, word)
                                    }

                                    override fun updateDrawState(ds: TextPaint) {
                                        ds.color = colorFunc
                                        ds.isUnderlineText = true
                                    }
                                },
                                start,
                                i,
                                Spannable.SPAN_EXCLUSIVE_EXCLUSIVE,
                            )
                        }
                    }
                    continue
                }
                i++
            }
            return sb
        }

        private fun resolveFuncTargetVa(ident: String, targets: Map<String, Long>): Long {
            targets[ident]?.let { if (it != 0L) return it }
            if (ident.startsWith("sub_")) {
                return ReTsvParser.parseHexAddress(ident.removePrefix("sub_")) ?: 0L
            }
            return 0L
        }

        @SuppressLint("ClickableViewAccessibility")
        private fun attachTapOnlySpanListener(tv: TextView) {
            var downX = 0f
            var downY = 0f
            tv.setOnTouchListener { v, event ->
                val tvView = v as? TextView ?: return@setOnTouchListener false
                val text = tvView.text as? Spannable ?: return@setOnTouchListener false
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        downX = event.x
                        downY = event.y
                        findSpanAt(tvView, text, event) != null
                    }
                    MotionEvent.ACTION_UP -> {
                        val moved = kotlin.math.abs(event.x - downX) > 24f || kotlin.math.abs(event.y - downY) > 24f
                        if (!moved) {
                            val span = findSpanAt(tvView, text, event)
                            if (span != null) {
                                span.onClick(tvView)
                                return@setOnTouchListener true
                            }
                        }
                        false
                    }
                    else -> false
                }
            }
        }

        private fun findSpanAt(tv: TextView, text: Spannable, event: MotionEvent): ClickableSpan? {
            val layout = tv.layout ?: return null
            val x = (event.x - tv.totalPaddingLeft + tv.scrollX).toInt()
            val y = (event.y - tv.totalPaddingTop + tv.scrollY).toInt()
            if (y < 0 || y >= layout.height) return null
            val line = layout.getLineForVertical(y)
            val off = layout.getOffsetForHorizontal(line, x.toFloat())
            return text.getSpans(off, off, ClickableSpan::class.java).firstOrNull()
        }

        companion object {
            private val KEYWORDS = hashSetOf(
                "void", "int64_t", "uint64_t", "int32_t", "uint32_t",
                "int16_t", "uint16_t", "int8_t", "uint8_t", "char",
                "if", "else", "while", "switch", "case", "default",
                "break", "continue", "return", "goto", "asm",
            )

            private fun isIdentChar(c: Char): Boolean = c.isLetterOrDigit() || c == '_' || c == '$'
            private fun isHexChar(c: Char): Boolean =
                c.isDigit() || (c in 'a'..'f') || (c in 'A'..'F')
        }
    }
}
