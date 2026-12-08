package com.zapp.app.terminal

import android.app.AlertDialog
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ImageButton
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

    private var sessions: List<TerminalSessionInfo> = emptyList()
    private var currentHandle: String? = null
    private var binding: BottomSheetTerminalSessionsBinding? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        sessions = pendingSessions
        currentHandle = arguments?.getString(ARG_CURRENT_HANDLE)
        pendingSessions = emptyList()
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        val viewBinding = BottomSheetTerminalSessionsBinding.inflate(inflater, container, false)
        binding = viewBinding
        viewBinding.sessionList.layoutManager = LinearLayoutManager(requireContext())
        viewBinding.sessionList.adapter = SessionAdapter(sessions, currentHandle,
            onSelect = { handle ->
                onSelect?.invoke(handle)
                dismiss()
            },
            onKill = { handle -> onKill?.invoke(handle) },
            onRename = { handle, name -> showRenameDialog(handle, name) },
        )
        viewBinding.emptyText.visibility = if (sessions.isEmpty()) View.VISIBLE else View.GONE
        return viewBinding.root
    }

    override fun onDestroyView() {
        binding = null
        super.onDestroyView()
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
                onRename?.invoke(handle, input.text.toString())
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
            holder.subtitle.text = info.subtitle
            // Current session row is marked by a leading dot, no extra drawable needed.
            holder.name.text = (if (info.handle == currentHandle) "• " else "") + info.displayName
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
