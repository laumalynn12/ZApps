package com.zapp.app.terminal

import android.app.AlertDialog
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageButton
import android.graphics.Typeface
import android.widget.TextView
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomsheet.BottomSheetDialogFragment
import com.zapp.app.R
import com.zapp.app.databinding.BottomSheetTerminalSessionsBinding

class TerminalSessionListSheet : BottomSheetDialogFragment() {

    var onSelect: ((String) -> Unit)? = null
    var onKill: ((String) -> Unit)? = null
    var onRename: ((String, String) -> Unit)? = null

    private var sessions: MutableList<TerminalSessionInfo> = mutableListOf()
    private var adapter: SessionAdapter? = null
    private var currentHandle: String? = null
    private var binding: BottomSheetTerminalSessionsBinding? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        sessions = pendingSessions.toMutableList()
        currentHandle = arguments?.getString(ARG_CURRENT_HANDLE)
        pendingSessions = emptyList()
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        val viewBinding = BottomSheetTerminalSessionsBinding.inflate(inflater, container, false)
        binding = viewBinding
        viewBinding.sessionList.layoutManager = LinearLayoutManager(requireContext())
        viewBinding.sessionList.itemAnimator = null
        val sessionAdapter = SessionAdapter(sessions, currentHandle,
            onSelect = { handle ->
                onSelect?.invoke(handle)
                dismiss()
            },
            onKill = { handle -> killRow(handle) },
            onRename = { handle, name -> showRenameDialog(handle, name) },
        )
        adapter = sessionAdapter
        viewBinding.sessionList.adapter = sessionAdapter
        updateHeader()
        return viewBinding.root
    }

    override fun onStart() {
        super.onStart()
        (view?.parent as? View)?.setBackgroundResource(android.R.color.transparent)
    }

    override fun onDestroyView() {
        adapter = null
        binding = null
        super.onDestroyView()
    }

    private fun updateHeader() {
        val b = binding ?: return
        b.sessionCountText.text = getString(R.string.terminal_session_count, sessions.size)
        b.emptyText.visibility = if (sessions.isEmpty()) View.VISIBLE else View.GONE
        b.sessionList.visibility = if (sessions.isEmpty()) View.GONE else View.VISIBLE
    }

    private fun killRow(handle: String) {
        val index = sessions.indexOfFirst { it.handle == handle }
        onKill?.invoke(handle)
        if (index >= 0) {
            sessions.removeAt(index)
            adapter?.notifyItemRemoved(index)
            updateHeader()
        }
    }

    private fun showRenameDialog(handle: String, currentName: String) {
        val input = EditText(requireContext()).apply {
            setText(currentName)
            setSingleLine()
            selectAll()
        }
        AlertDialog.Builder(requireContext())
            .setTitle(R.string.terminal_rename_title)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val name = input.text.toString().trim()
                if (name.isNotEmpty()) {
                    onRename?.invoke(handle, name)
                    val index = sessions.indexOfFirst { it.handle == handle }
                    if (index >= 0) {
                        sessions[index] = sessions[index].copy(name = name, title = null)
                        adapter?.notifyItemChanged(index)
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private class SessionAdapter(
        private val sessions: List<TerminalSessionInfo>,
        private val currentHandle: String?,
        private val onSelect: (String) -> Unit,
        private val onKill: (String) -> Unit,
        private val onRename: (String, String) -> Unit,
    ) : RecyclerView.Adapter<SessionAdapter.ViewHolder>() {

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

    companion object {
        private const val ARG_CURRENT_HANDLE = "current_handle"

        private var pendingSessions: List<TerminalSessionInfo> = emptyList()

        fun newInstance(
            sessions: List<TerminalSessionInfo>,
            currentHandle: String?,
        ): TerminalSessionListSheet {
            pendingSessions = sessions
            return TerminalSessionListSheet().apply {
                arguments = Bundle().apply {
                    putString(ARG_CURRENT_HANDLE, currentHandle)
                }
            }
        }
    }
}
