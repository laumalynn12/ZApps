package com.zapp.app.terminal

import android.graphics.Typeface
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageButton
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R

class TerminalDrawerSessionAdapter(
    private val onSelect: (String) -> Unit,
    private val onKill: (String) -> Unit,
    private val onRename: (String, String) -> Unit,
) : RecyclerView.Adapter<TerminalDrawerSessionAdapter.ViewHolder>() {

    private var sessions: List<TerminalSessionInfo> = emptyList()
    private var currentHandle: String? = null

    fun submit(sessions: List<TerminalSessionInfo>, currentHandle: String?) {
        this.sessions = sessions
        this.currentHandle = currentHandle
        notifyDataSetChanged()
    }

    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val name: TextView = view.findViewById(R.id.session_name)
        val subtitle: TextView = view.findViewById(R.id.session_subtitle)
        val dot: View = view.findViewById(R.id.active_dot)
        val badge: TextView = view.findViewById(R.id.active_badge)
        val kill: ImageButton = view.findViewById(R.id.btn_kill_session)
        val rename: ImageButton = view.findViewById(R.id.btn_rename_session)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_terminal_session, parent, false)
        return ViewHolder(view)
    }

    override fun getItemCount(): Int = sessions.size

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val info = sessions[position]
        val active = info.handle == currentHandle
        holder.subtitle.text = info.subtitle
        holder.name.text = info.displayName
        holder.name.setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
        holder.dot.visibility = if (active) View.VISIBLE else View.INVISIBLE
        holder.badge.visibility = if (active) View.VISIBLE else View.GONE
        holder.itemView.setBackgroundResource(
            if (active) R.drawable.bg_session_row_active else R.drawable.bg_session_row
        )
        holder.itemView.setOnClickListener { onSelect(info.handle) }
        holder.kill.setOnClickListener { onKill(info.handle) }
        holder.rename.setOnClickListener { onRename(info.handle, info.name) }
    }
}
