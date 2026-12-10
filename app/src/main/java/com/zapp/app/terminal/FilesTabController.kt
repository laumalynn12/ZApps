package com.zapp.app.terminal

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Typeface
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.zapp.app.R
import com.zapp.app.databinding.FragmentTerminalBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Locale

/** Controller for the terminal right-drawer Files tab: browses the current distro rootfs read-only. */
class FilesTabController(
    private val fragment: Fragment,
    private val scope: CoroutineScope,
    private val getBinding: () -> FragmentTerminalBinding?,
    private val getCurrentSession: () -> TerminalSessionInfo?,
    private val runCommand: (String) -> Boolean,
) {

    private var segments: List<String> = emptyList()
    private var distroId: String? = null
    private var rootfsDir: File? = null
    private var adapter: FileAdapter? = null

    fun setup() {
        val b = getBinding() ?: return
        val fileAdapter = FileAdapter(
            onClick = { entry -> onEntryTap(entry) },
            onLongClick = { entry -> showDetails(entry) },
        )
        adapter = fileAdapter
        b.filesList.layoutManager = LinearLayoutManager(fragment.requireContext())
        b.filesList.itemAnimator = null
        b.filesList.adapter = fileAdapter
        b.btnFilesUp.setOnClickListener {
            if (segments.isNotEmpty()) {
                segments = segments.dropLast(1)
                refresh()
            }
        }
        b.btnFilesRefresh.setOnClickListener { refresh() }
    }

    fun refresh() {
        val ctx = fragment.context ?: return
        if (getBinding() == null) return
        val current = getCurrentSession()
        scope.launch {
            val (distro, entries) = withContext(Dispatchers.IO) {
                // Failsafe session has no distro; do not borrow the active one.
                val resolved = if (current != null && current.distroId == null) {
                    null
                } else {
                    ZappDistroSessions.resolveDistro(ctx, current?.distroId)
                }
                if (resolved == null || resolved.id != distroId) segments = emptyList()
                distroId = resolved?.id
                rootfsDir = resolved?.let { ProotConfig.rootfsDir(ctx, it) }
                    ?.takeIf { it.isDirectory }
                val list = rootfsDir?.let { RootfsFiles.list(it, segments) } ?: emptyList()
                resolved to list
            }
            if (!fragment.isAdded) return@launch
            val b = getBinding() ?: return@launch
            b.filesEmpty.text = fragment.getString(
                if (distro == null) R.string.terminal_files_no_distro else R.string.terminal_files_empty,
            )
            b.filesEmpty.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
            b.filesList.visibility = if (entries.isEmpty()) View.GONE else View.VISIBLE
            b.filesPath.text = if (distro != null) {
                "${distro.name}  ${RootfsFiles.guestPath(segments)}"
            } else {
                fragment.getString(R.string.terminal_files_no_distro)
            }
            b.btnFilesUp.isEnabled = segments.isNotEmpty() && distro != null
            adapter?.submit(entries)
        }
    }

    private fun onEntryTap(entry: RootfsFiles.Entry) {
        if (entry.isDir) {
            val rootfs = rootfsDir ?: return
            scope.launch {
                val entered = withContext(Dispatchers.IO) { RootfsFiles.enterDir(rootfs, entry) }
                if (entered == null) {
                    if (fragment.isAdded) refresh()
                    return@launch
                }
                segments = entered
                refresh()
            }
        } else {
            showDetails(entry)
        }
    }

    private fun showDetails(entry: RootfsFiles.Entry) {
        val ctx = fragment.context ?: return
        val baseType = if (entry.isDir) {
            ctx.getString(R.string.terminal_files_folder)
        } else {
            ctx.getString(R.string.terminal_files_file)
        }
        val type = if (entry.isSymlink) "$baseType (link)" else baseType
        val lines = mutableListOf(
            "${ctx.getString(R.string.terminal_files_path_label)}: ${entry.guestPath}",
            "${ctx.getString(R.string.terminal_files_type)}: $type",
        )
        entry.linkTarget?.let { lines.add("${ctx.getString(R.string.terminal_files_link)}: $it") }
        entry.size?.let {
            lines.add("${ctx.getString(R.string.terminal_files_size)}: ${RootfsFiles.formatSize(it)}")
        }
        if (entry.modified > 0L) {
            val date = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                .format(java.util.Date(entry.modified))
            lines.add("${ctx.getString(R.string.terminal_files_modified)}: $date")
        }
        val terminalAction = if (entry.isDir) {
            ctx.getString(R.string.terminal_files_cd) to "cd -- ${RootfsFiles.shellQuote(entry.guestPath)}"
        } else {
            ctx.getString(R.string.terminal_files_ls) to "ls -l -- ${RootfsFiles.shellQuote(entry.guestPath)}"
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle(entry.name)
            .setMessage(lines.joinToString("\n"))
            .setPositiveButton(R.string.terminal_files_copy_path) { _, _ -> copyPath(entry.guestPath) }
            .setNegativeButton(terminalAction.first) { _, _ -> runCommand(terminalAction.second) }
            .setNeutralButton(R.string.terminal_rename_cancel, null)
            .show()
    }

    private fun copyPath(path: String) {
        val ctx = fragment.context ?: return
        val clipboard = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText("path", path))
        Toast.makeText(ctx, R.string.terminal_copied, Toast.LENGTH_SHORT).show()
    }

    private class FileAdapter(
        private val onClick: (RootfsFiles.Entry) -> Unit,
        private val onLongClick: (RootfsFiles.Entry) -> Unit,
    ) : RecyclerView.Adapter<FileAdapter.ViewHolder>() {

        private var entries: List<RootfsFiles.Entry> = emptyList()

        fun submit(entries: List<RootfsFiles.Entry>) {
            this.entries = entries
            notifyDataSetChanged()
        }

        class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
            val icon: ImageView = view.findViewById(R.id.file_icon)
            val name: TextView = view.findViewById(R.id.file_name)
            val subtitle: TextView = view.findViewById(R.id.file_subtitle)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_terminal_file, parent, false)
            return ViewHolder(view)
        }

        override fun getItemCount(): Int = entries.size

        override fun onBindViewHolder(holder: ViewHolder, position: Int) {
            val entry = entries[position]
            val ctx = holder.itemView.context
            holder.icon.setImageResource(
                if (entry.isDir) R.drawable.ic_folder_open else R.drawable.ic_hex_file,
            )
            holder.icon.setColorFilter(
                ContextCompat.getColor(
                    ctx,
                    if (entry.isDir) R.color.text_primary else R.color.text_secondary,
                ),
            )
            holder.name.text = entry.name
            holder.name.setTypeface(null, if (entry.isDir) Typeface.BOLD else Typeface.NORMAL)
            holder.subtitle.text = when {
                entry.linkTarget != null -> "${entry.linkTarget}  ·  ${subtitleOf(entry, ctx)}"
                else -> subtitleOf(entry, ctx)
            }
            holder.itemView.setOnClickListener { onClick(entry) }
            holder.itemView.setOnLongClickListener { onLongClick(entry); true }
        }

        private fun subtitleOf(entry: RootfsFiles.Entry, ctx: Context): String = when {
            entry.isDir -> ctx.getString(R.string.terminal_files_folder)
            entry.size != null -> RootfsFiles.formatSize(entry.size)
            else -> ""
        }
    }
}
