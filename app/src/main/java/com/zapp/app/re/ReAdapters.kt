package com.zapp.app.re

import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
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

class ReRowListAdapter(
    private val onClick: (ReRowUi) -> Unit,
    private val onLongClick: ((ReRowUi) -> Unit)? = null,
) : RecyclerView.Adapter<ReRowListAdapter.Holder>() {

    private var items: List<ReRowUi> = emptyList()

    fun submitList(newItems: List<ReRowUi>) {
        items = newItems
        notifyDataSetChanged()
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

    private var rows: List<DisasmRow> = emptyList()
    private var highlightVa: Long = 0L

    fun submitWindow(newRows: List<DisasmRow>, targetHighlightVa: Long = 0L) {
        rows = newRows
        highlightVa = targetHighlightVa
        notifyDataSetChanged()
    }

    override fun getItemCount(): Int = rows.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_re_disasm_row, parent, false)
        return Holder(view)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(rows[position], rows[position].va == highlightVa, onClick, onLongClick)
    }

    class Holder(view: View) : RecyclerView.ViewHolder(view) {
        private val tvVa: TextView = view.findViewById(R.id.tvAsmVa)
        private val tvBytes: TextView = view.findViewById(R.id.tvAsmBytes)
        private val tvFollowTag: TextView = view.findViewById(R.id.tvAsmFollowTag)
        private val tvMnemonic: TextView = view.findViewById(R.id.tvAsmMnemonic)
        private val tvOperands: TextView = view.findViewById(R.id.tvAsmOperands)
        private val tvComment: TextView = view.findViewById(R.id.tvAsmComment)

        fun bind(
            row: DisasmRow,
            isHighlighted: Boolean,
            onClick: (DisasmRow) -> Unit,
            onLongClick: (DisasmRow) -> Unit,
        ) {
            val ctx = itemView.context
            tvVa.text = row.vaHex
            tvBytes.text = row.rawBytesHex
            tvMnemonic.text = row.mnemonic
            tvOperands.text = row.operands
            tvComment.text = if (row.comment.isNotEmpty()) "; ${row.comment}" else ""
            tvComment.visibility = if (row.comment.isNotEmpty()) View.VISIBLE else View.GONE

            val mnemColor = when (row.kind) {
                1 -> R.color.teal
                2 -> R.color.pink
                3 -> R.color.orange
                4 -> R.color.text_ascii
                else -> R.color.text_primary
            }
            tvMnemonic.setTextColor(ContextCompat.getColor(ctx, mnemColor))

            tvFollowTag.text = when {
                !row.isFollowable -> ""
                row.kind == 4 -> "DATA ->"
                row.kind == 1 -> "CALL ->"
                else -> "JUMP ->"
            }

            if (isHighlighted) {
                itemView.backgroundTintList = ColorStateList.valueOf(0x2819D3C5)
            } else {
                itemView.backgroundTintList = null
            }

            itemView.setOnClickListener { onClick(row) }
            itemView.setOnLongClickListener {
                onLongClick(row)
                true
            }
        }
    }
}
