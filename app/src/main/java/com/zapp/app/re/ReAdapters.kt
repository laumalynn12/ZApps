package com.zapp.app.re

import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.util.TypedValue
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.annotation.ColorRes
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R
import kotlin.math.ceil

/** Generic two-column row model: name/meta on the left, VA/offset on the right. */
data class ReRowUi(
    val primary: String,
    val meta: String,
    val rightVa: String,
    val rightSub: String,
    val va: Long,
    val secondaryVa: Long = 0L,
    val tag: Int = 0,
)

/** Styled choice item rendered inside Vice Neon list dialogs. */
data class ReDialogOption(
    val title: String,
    val subtitle: String = "",
    val badge: String = "",
    @ColorRes val accentColorRes: Int = R.color.teal,
)

class ReRowListAdapter(
    private val onClick: (ReRowUi) -> Unit,
    private val onLongClick: ((ReRowUi) -> Unit)? = null,
) : RecyclerView.Adapter<ReRowListAdapter.Holder>() {

    private val items = ArrayList<ReRowUi>()

    fun submitList(newItems: List<ReRowUi>) {
        items.clear()
        items.addAll(newItems)
        notifyDataSetChanged()
    }

    fun appendList(moreItems: List<ReRowUi>) {
        if (moreItems.isEmpty()) return
        val start = items.size
        items.addAll(moreItems)
        notifyItemRangeInserted(start, moreItems.size)
    }

    override fun getItemCount(): Int = items.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_list_row, parent, false)
        return Holder(view)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position], onClick, onLongClick)
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        private val tvLeftPrimary: TextView = view.findViewById(R.id.tvRowLeftPrimary)
        private val tvLeftMeta: TextView = view.findViewById(R.id.tvRowLeftMeta)
        private val tvRightVa: TextView = view.findViewById(R.id.tvRowRightVa)
        private val tvRightOffset: TextView = view.findViewById(R.id.tvRowRightOffset)

        fun bind(
            item: ReRowUi,
            onClick: (ReRowUi) -> Unit,
            onLongClick: ((ReRowUi) -> Unit)?,
        ) {
            tvLeftPrimary.text = item.primary
            tvLeftMeta.text = item.meta
            tvLeftMeta.visibility = if (item.meta.isEmpty()) View.GONE else View.VISIBLE
            tvRightVa.text = item.rightVa
            tvRightOffset.text = item.rightSub
            tvRightOffset.visibility = if (item.rightSub.isEmpty()) View.GONE else View.VISIBLE

            itemView.setOnClickListener { onClick(item) }
            if (onLongClick != null) {
                itemView.setOnLongClickListener {
                    onLongClick.invoke(item)
                    true
                }
            } else {
                itemView.setOnLongClickListener(null)
            }
        }
    }
}

data class DisasmTableMetrics(
    val vaWidthPx: Int,
    val bytesWidthPx: Int,
    val mnemWidthPx: Int,
    val opsWidthPx: Int,
    val flowWidthPx: Int,
    val commentWidthPx: Int,
    val showBytesCol: Boolean,
    val hasFlowCol: Boolean,
    val hasCommentCol: Boolean,
)

class ReDisasmAdapter(
    private val onClick: (DisasmRow) -> Unit,
    private val onLongClick: (DisasmRow) -> Unit,
    private val onTableMetricsChanged: ((DisasmTableMetrics) -> Unit)? = null,
) : RecyclerView.Adapter<ReDisasmAdapter.Holder>() {

    private val rows = ArrayList<DisasmRow>()
    private var highlightVa: Long = 0L
    private var showBytes: Boolean = false
    private var metrics: DisasmTableMetrics? = null

    fun submitWindow(newRows: List<DisasmRow>, targetHighlightVa: Long = 0L) {
        rows.clear()
        rows.addAll(newRows)
        highlightVa = targetHighlightVa
        metrics = null
        notifyDataSetChanged()
    }

    fun appendWindow(moreRows: List<DisasmRow>) {
        if (moreRows.isEmpty()) return
        val start = rows.size
        rows.addAll(moreRows)
        val oldMetrics = metrics
        metrics = null
        // Re-notify all bound items if expanding columns is needed; safe and quick on 160-row chunks
        if (oldMetrics != null) {
            notifyDataSetChanged()
        } else {
            notifyItemRangeInserted(start, moreRows.size)
        }
    }

    fun setShowBytes(enabled: Boolean) {
        if (showBytes == enabled) return
        showBytes = enabled
        metrics = null
        notifyDataSetChanged()
    }

    fun currentMetrics(context: Context): DisasmTableMetrics {
        metrics?.let { return it }
        val computed = computeMetrics(context)
        metrics = computed
        onTableMetricsChanged?.invoke(computed)
        return computed
    }

    private fun computeMetrics(context: Context): DisasmTableMetrics {
        val dm = context.resources.displayMetrics
        fun dp(v: Float): Int = ceil(v * dm.density).toInt()
        fun paint(sp: Float, bold: Boolean = false): Paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = if (bold) Typeface.MONOSPACE.let { Typeface.create(it, Typeface.BOLD) } else Typeface.MONOSPACE
            textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, sp, dm)
        }

        val pVa = paint(11f)
        val pBytes = paint(10.5f)
        val pMnem = paint(12f, bold = true)
        val pOps = paint(11.5f)
        val pFlow = paint(10f, bold = true)
        val pCmt = paint(11f)

        var maxVa = pVa.measureText("0x000000")
        var maxBytes = pBytes.measureText("00 00 00 00")
        var maxMnem = pMnem.measureText("OP")
        var maxOps = pOps.measureText("OPERANDS")
        var maxCmt = pCmt.measureText("COMMENT")
        var hasFlow = false
        var hasComment = false

        for (r in rows) {
            maxVa = maxOf(maxVa, pVa.measureText(r.vaHex))
            if (showBytes && r.rawBytesHex.isNotEmpty()) {
                maxBytes = maxOf(maxBytes, pBytes.measureText(r.rawBytesHex))
            }
            maxMnem = maxOf(maxMnem, pMnem.measureText(r.mnemonic))
            if (r.operands.isNotEmpty()) {
                maxOps = maxOf(maxOps, pOps.measureText(r.operands))
            }
            if (r.isFollowable) hasFlow = true
            if (r.comment.isNotEmpty()) {
                hasComment = true
                maxCmt = maxOf(maxCmt, pCmt.measureText("; ${r.comment}"))
            }
        }

        val vaW = maxOf(dp(84f), ceil(maxVa).toInt() + dp(16f))
        val bytesW = if (showBytes) maxOf(dp(96f), ceil(maxBytes).toInt() + dp(16f)) else 0
        val mnemW = maxOf(dp(60f), ceil(maxMnem).toInt() + dp(16f))
        val opsW = maxOf(dp(140f), ceil(maxOps).toInt() + dp(18f))
        val flowW = if (hasFlow) maxOf(dp(56f), ceil(pFlow.measureText("DATA▸")).toInt() + dp(14f)) else 0
        val cmtW = if (hasComment) maxOf(dp(120f), ceil(maxCmt).toInt() + dp(22f)) else 0

        return DisasmTableMetrics(
            vaWidthPx = vaW,
            bytesWidthPx = bytesW,
            mnemWidthPx = mnemW,
            opsWidthPx = opsW,
            flowWidthPx = flowW,
            commentWidthPx = cmtW,
            showBytesCol = showBytes,
            hasFlowCol = hasFlow,
            hasCommentCol = hasComment,
        )
    }

    fun lastRow(): DisasmRow? = rows.lastOrNull()

    override fun getItemCount(): Int = rows.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_disasm_row, parent, false)
        return Holder(view)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val m = currentMetrics(holder.itemView.context)
        val row = rows[position]
        holder.bind(
            row = row,
            position = position,
            isHighlighted = row.va == highlightVa,
            metrics = m,
            onClick = onClick,
            onLongClick = onLongClick,
        )
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        private val viewAccent: View = view.findViewById(R.id.viewAsmAccent)
        private val tvVa: TextView = view.findViewById(R.id.tvAsmVa)
        private val tvBytes: TextView = view.findViewById(R.id.tvAsmBytes)
        private val divBytes: View = view.findViewById(R.id.divAsmBytes)
        private val tvMnemonic: TextView = view.findViewById(R.id.tvAsmMnemonic)
        private val tvOperands: TextView = view.findViewById(R.id.tvAsmOperands)
        private val divFlow: View = view.findViewById(R.id.divAsmFlow)
        private val tvFollowTag: TextView = view.findViewById(R.id.tvAsmFollowTag)
        private val divComment: View = view.findViewById(R.id.divAsmComment)
        private val tvComment: TextView = view.findViewById(R.id.tvAsmComment)

        fun bind(
            row: DisasmRow,
            position: Int,
            isHighlighted: Boolean,
            metrics: DisasmTableMetrics,
            onClick: (DisasmRow) -> Unit,
            onLongClick: (DisasmRow) -> Unit,
        ) {
            val ctx = itemView.context

            setColWidth(tvVa, metrics.vaWidthPx)
            setColWidth(tvMnemonic, metrics.mnemWidthPx)
            setColWidth(tvOperands, metrics.opsWidthPx)

            tvVa.text = row.vaHex
            tvMnemonic.text = row.mnemonic
            tvOperands.text = row.operands

            val bytesVis = if (metrics.showBytesCol) View.VISIBLE else View.GONE
            tvBytes.visibility = bytesVis
            divBytes.visibility = bytesVis
            if (metrics.showBytesCol) {
                setColWidth(tvBytes, metrics.bytesWidthPx)
                tvBytes.text = row.rawBytesHex
            }

            val flowVis = if (metrics.hasFlowCol) View.VISIBLE else View.GONE
            tvFollowTag.visibility = flowVis
            divFlow.visibility = flowVis
            if (metrics.hasFlowCol) {
                setColWidth(tvFollowTag, metrics.flowWidthPx)
                if (row.isFollowable) {
                    tvFollowTag.text = when (row.kind) {
                        4 -> "DATA▸"
                        1 -> "CALL▸"
                        else -> "JMP▸"
                    }
                    val tagColor = when (row.kind) {
                        1 -> R.color.teal
                        3 -> R.color.orange
                        else -> R.color.text_ascii
                    }
                    tvFollowTag.setTextColor(ContextCompat.getColor(ctx, tagColor))
                } else {
                    tvFollowTag.text = ""
                }
            }

            val cmtVis = if (metrics.hasCommentCol) View.VISIBLE else View.GONE
            tvComment.visibility = cmtVis
            divComment.visibility = cmtVis
            if (metrics.hasCommentCol) {
                setColWidth(tvComment, metrics.commentWidthPx)
                tvComment.text = if (row.comment.isNotEmpty()) "; ${row.comment}" else ""
            }

            val mnemColor = when (row.kind) {
                1 -> R.color.teal
                2 -> R.color.pink
                3 -> R.color.orange
                4 -> R.color.text_ascii
                else -> R.color.text_primary
            }
            tvMnemonic.setTextColor(ContextCompat.getColor(ctx, mnemColor))

            viewAccent.setBackgroundColor(
                when {
                    isHighlighted -> ContextCompat.getColor(ctx, R.color.teal)
                    row.kind == 1 -> 0x9919D3C5.toInt()
                    row.kind == 3 -> 0x99FFB35C.toInt()
                    row.kind == 2 -> 0x99FF5C8D.toInt()
                    else -> 0x00000000
                }
            )

            itemView.setBackgroundColor(
                when {
                    isHighlighted -> 0x2819D3C5
                    position % 2 == 1 -> 0xFF131E31.toInt()
                    else -> 0xFF0E1624.toInt()
                }
            )

            itemView.setOnClickListener { onClick(row) }
            itemView.setOnLongClickListener {
                onLongClick(row)
                true
            }
        }

        private fun setColWidth(v: View, widthPx: Int) {
            val lp = v.layoutParams
            if (lp != null && lp.width != widthPx) {
                lp.width = widthPx
                v.layoutParams = lp
            }
        }
    }
}

class ReDialogOptionAdapter(
    private val options: List<ReDialogOption>,
    private val onPick: (Int) -> Unit,
) : RecyclerView.Adapter<ReDialogOptionAdapter.Holder>() {

    override fun getItemCount(): Int = options.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_dialog_option, parent, false)
        return Holder(view)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(options[position], position, onPick)
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        private val accent: View = view.findViewById(R.id.viewOptionAccent)
        private val title: TextView = view.findViewById(R.id.tvOptionTitle)
        private val sub: TextView = view.findViewById(R.id.tvOptionSub)
        private val badge: TextView = view.findViewById(R.id.tvOptionBadge)

        fun bind(opt: ReDialogOption, pos: Int, onPick: (Int) -> Unit) {
            accent.setBackgroundColor(ContextCompat.getColor(itemView.context, opt.accentColorRes))
            title.text = opt.title
            sub.text = opt.subtitle
            sub.visibility = if (opt.subtitle.isEmpty()) View.GONE else View.VISIBLE
            badge.text = opt.badge
            badge.visibility = if (opt.badge.isEmpty()) View.GONE else View.VISIBLE
            itemView.setOnClickListener { onPick(pos) }
        }
    }
}
