package com.zapp.app.re

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.annotation.ColorRes
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R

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

class ReDisasmAdapter(
    private val onClick: (DisasmRow) -> Unit,
    private val onLongClick: (DisasmRow) -> Unit,
) : RecyclerView.Adapter<ReDisasmAdapter.Holder>() {

    private val rows = ArrayList<DisasmRow>()
    private val branchTargets = HashSet<Long>()
    private var highlightVa: Long = 0L
    private var showBytes: Boolean = false

    fun submitWindow(newRows: List<DisasmRow>, targetHighlightVa: Long = 0L) {
        rows.clear()
        rows.addAll(newRows)
        highlightVa = targetHighlightVa
        rebuildBranchTargets()
        notifyDataSetChanged()
    }

    fun appendWindow(moreRows: List<DisasmRow>) {
        if (moreRows.isEmpty()) return
        val start = rows.size
        rows.addAll(moreRows)
        for (row in moreRows) {
            if (row.kind == 3 && row.targetVa != 0L) {
                branchTargets.add(row.targetVa)
            }
        }
        notifyItemRangeInserted(start, moreRows.size)
    }

    fun setShowBytes(enabled: Boolean) {
        if (showBytes == enabled) return
        showBytes = enabled
        notifyDataSetChanged()
    }

    private fun rebuildBranchTargets() {
        branchTargets.clear()
        for (row in rows) {
            if (row.kind == 3 && row.targetVa != 0L) {
                branchTargets.add(row.targetVa)
            }
        }
    }

    fun lastRow(): DisasmRow? = rows.lastOrNull()

    override fun getItemCount(): Int = rows.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_disasm_row, parent, false)
        return Holder(view)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val row = rows[position]
        val prevKind = if (position > 0) rows[position - 1].kind else -1
        val isBlockStart = position > 0 && (prevKind == 2 || prevKind == 3 || branchTargets.contains(row.va))
        val isBranchTarget = position > 0 && branchTargets.contains(row.va)
        holder.bind(
            row = row,
            position = position,
            isHighlighted = row.va == highlightVa,
            isBlockStart = isBlockStart,
            isBranchTarget = isBranchTarget,
            showBytes = showBytes,
            onClick = onClick,
            onLongClick = onLongClick,
        )
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        private val llBlockBreak: View = view.findViewById(R.id.llAsmBlockBreak)
        private val tvBlockLabel: TextView = view.findViewById(R.id.tvAsmBlockLabel)
        private val viewAccent: View = view.findViewById(R.id.viewAsmAccent)
        private val tvVa: TextView = view.findViewById(R.id.tvAsmVa)
        private val tvBytes: TextView = view.findViewById(R.id.tvAsmBytes)
        private val tvFollowTag: TextView = view.findViewById(R.id.tvAsmFollowTag)
        private val tvMnemonic: TextView = view.findViewById(R.id.tvAsmMnemonic)
        private val tvOperands: TextView = view.findViewById(R.id.tvAsmOperands)
        private val tvComment: TextView = view.findViewById(R.id.tvAsmComment)

        fun bind(
            row: DisasmRow,
            position: Int,
            isHighlighted: Boolean,
            isBlockStart: Boolean,
            isBranchTarget: Boolean,
            showBytes: Boolean,
            onClick: (DisasmRow) -> Unit,
            onLongClick: (DisasmRow) -> Unit,
        ) {
            val ctx = itemView.context
            llBlockBreak.visibility = if (isBlockStart) View.VISIBLE else View.GONE
            if (isBranchTarget) {
                tvBlockLabel.visibility = View.VISIBLE
                tvBlockLabel.text = "loc_${row.vaHex.removePrefix("0x")}:"
            } else {
                tvBlockLabel.visibility = View.GONE
            }

            tvVa.text = row.vaHex.removePrefix("0x")
            tvMnemonic.text = row.mnemonic
            tvOperands.text = row.operands

            if (row.comment.isNotEmpty()) {
                tvComment.text = "; ${row.comment}"
                tvComment.visibility = View.VISIBLE
            } else {
                tvComment.visibility = View.GONE
            }

            if (showBytes && row.rawBytesHex.isNotEmpty()) {
                tvBytes.text = row.rawBytesHex
                tvBytes.visibility = View.VISIBLE
            } else {
                tvBytes.visibility = View.GONE
            }

            val mnemColor = when (row.kind) {
                1 -> R.color.teal
                2 -> R.color.pink
                3 -> R.color.orange
                4 -> R.color.text_ascii
                else -> R.color.text_primary
            }
            tvMnemonic.setTextColor(ContextCompat.getColor(ctx, mnemColor))

            if (row.isFollowable) {
                tvFollowTag.visibility = View.VISIBLE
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
                tvFollowTag.visibility = View.GONE
            }

            viewAccent.setBackgroundColor(
                when {
                    isHighlighted -> ContextCompat.getColor(ctx, R.color.teal)
                    row.kind == 1 -> 0x6619D3C5
                    row.kind == 3 -> 0x66FFB35C
                    row.kind == 2 -> 0x66FF5C8D
                    else -> 0x00000000
                }
            )

            itemView.setBackgroundColor(
                when {
                    isHighlighted -> 0x2419D3C5
                    position % 2 == 1 -> 0x08FFFFFF
                    else -> 0x00000000
                }
            )

            itemView.setOnClickListener { onClick(row) }
            itemView.setOnLongClickListener {
                onLongClick(row)
                true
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
