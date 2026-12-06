package com.zapp.app.re

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** Controller for the RE Studio PSEUDO tab (lazy decompile, Copy/Save/Share, Export all). */
class PseudoTabController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler = Handler(Looper.getMainLooper()),
    private val getBinding: () -> FragmentReStudioBinding?,
    private val getSession: () -> ReSession?,
    private val getFallbackVa: () -> Long,
    private val launchSaveDocument: (suggestedName: String) -> Unit,
    private val launchExportDocument: (suggestedName: String) -> Unit,
    private val onJumpToVa: (Long, String) -> Unit,
) {
    val adapter = PseudoAdapter(onJumpToVa = onJumpToVa)

    private val exportExecutor: ExecutorService = Executors.newSingleThreadExecutor()

    private val state = ReStudioStore.pseudoState

    private var activeGen: Int
        get() = state.activeGen
        set(v) { state.activeGen = v }
    private var currentVa: Long
        get() = state.currentVa
        set(v) { state.currentVa = v }
    private var currentName: String
        get() = state.currentName
        set(v) { state.currentName = v }
    private var currentCode: String
        get() = state.currentCode
        set(v) { state.currentCode = v }
    private var currentFlags: Int
        get() = state.currentFlags
        set(v) { state.currentFlags = v }
    private var cachedVa: Long
        get() = state.cachedVa
        set(v) { state.cachedVa = v }
    private var cachedFuncStart: Long
        get() = state.cachedFuncStart
        set(v) { state.cachedFuncStart = v }
    private var cachedFuncEnd: Long
        get() = state.cachedFuncEnd
        set(v) { state.cachedFuncEnd = v }
    private var cachedFlags: Int
        get() = state.cachedFlags
        set(v) { state.cachedFlags = v }
    private var cachedTargets: Map<String, Long>
        get() = state.cachedTargets
        set(v) { state.cachedTargets = v }
    private var addrCommentsEnabled: Boolean
        get() = state.addrCommentsEnabled
        set(v) { state.addrCommentsEnabled = v }

    // Pending export configuration captured when choosing SAF output URI
    private var pendingExportFilterKind = 0
    private var pendingExportRangeStart = 0L
    private var pendingExportRangeEnd = 0L
    private var pendingExportFlags = 0

    private var activeExportDialog: AlertDialog? = null
    private var exportRunning = false

    fun bindHeaderActions(binding: FragmentReStudioBinding) {
        binding.btnPseudoAddrCmt.setOnClickListener {
            addrCommentsEnabled = !addrCommentsEnabled
            updateAddrCommentButtonUi(binding)
            val target = currentVa.takeIf { it != 0L } ?: getFallbackVa()
            if (target != 0L) {
                loadPseudo(target, currentName, force = true)
            }
        }
        binding.btnPseudoCopy.setOnClickListener { copyCurrent() }
        binding.btnPseudoSave.setOnClickListener { triggerSave() }
        binding.btnPseudoShare.setOnClickListener { shareCurrent() }
        binding.btnPseudoExportAll.setOnClickListener { showExportAllDialog() }
        updateAddrCommentButtonUi(binding)
    }

    fun onSessionChanged() {
        state.reset()
        adapter.submitCode("")
    }

    fun loadOrRestore(targetVa: Long? = null, label: String? = null) {
        val activeSession = getSession()
        val binding = getBinding() ?: return
        if (activeSession == null || !activeSession.isOpen) return

        val va = targetVa?.takeIf { it != 0L }
            ?: getFallbackVa().takeIf { it != 0L }
            ?: currentVa

        if (va == 0L) {
            binding.tvPseudoFuncTitle.text = ""
            binding.tvResultStatus.text = ""
            adapter.submitCode("")
            binding.tvEmptyState.setText(R.string.re_pseudo_empty_hint)
            binding.tvEmptyState.visibility = View.VISIBLE
            return
        }

        val expectedFlags = if (addrCommentsEnabled) 1 else 0
        val sameCachedFunc = va == cachedVa ||
            (cachedFuncStart != 0L && cachedFuncEnd > cachedFuncStart && va in cachedFuncStart until cachedFuncEnd)

        if (sameCachedFunc && expectedFlags == cachedFlags && currentCode.isNotEmpty()) {
            currentFlags = expectedFlags
            adapter.submitCode(currentCode, cachedTargets)
            binding.tvEmptyState.visibility = View.GONE
            binding.tvPseudoFuncTitle.text = currentName.ifBlank { ReTsvParser.formatHex(va) }
            updateStatusText(va)
            return
        }

        loadPseudo(va, label ?: "", force = false)
    }

    private fun loadPseudo(va: Long, displayNameHint: String, force: Boolean) {
        val activeSession = getSession() ?: return
        val binding = getBinding() ?: return
        val flags = if (addrCommentsEnabled) 1 else 0
        val sameCachedFunc = va == cachedVa ||
            (cachedFuncStart != 0L && cachedFuncEnd > cachedFuncStart && va in cachedFuncStart until cachedFuncEnd)
        if (!force && sameCachedFunc && flags == cachedFlags && currentCode.isNotEmpty()) {
            return
        }

        activeGen++
        val genSnapshot = activeGen
        currentVa = va
        currentFlags = flags
        currentName = displayNameHint.ifBlank { ReTsvParser.formatHex(va) }

        binding.tvEmptyState.visibility = View.GONE
        binding.progressLoading.visibility = View.VISIBLE
        binding.tvPseudoFuncTitle.text = currentName
        binding.tvResultStatus.text = "Decompiling ${ReTsvParser.formatHex(va)}…"

        worker.execute {
            val res = activeSession.decompileFunction(va, flags)
            val targets = HashMap<String, Long>()
            var resolvedStart = 0L
            var resolvedEnd = 0L
            if (res.isSuccess) {
                val flow = activeSession.inspectFunction(va)
                if (flow != null) {
                    resolvedStart = flow.startVa
                    resolvedEnd = flow.endVa
                    if (flow.funcName.isNotBlank()) {
                        targets[sanitizeIdent(flow.funcName)] = flow.startVa
                    }
                    for (c in flow.callees) {
                        if (c.targetVa != 0L && c.label.isNotBlank()) {
                            targets[sanitizeIdent(c.label)] = c.targetVa
                        }
                    }
                }
            }
            mainHandler.post {
                val b = getBinding() ?: return@post
                if (!fragment.isAdded || getSession() !== activeSession || activeGen != genSnapshot) {
                    return@post
                }
                b.progressLoading.visibility = View.GONE
                res.onSuccess { code ->
                    currentCode = code
                    cachedVa = va
                    cachedFuncStart = resolvedStart
                    cachedFuncEnd = resolvedEnd
                    cachedFlags = flags
                    cachedTargets = targets
                    val firstHeaderName = extractHeaderName(code)
                    if (firstHeaderName.isNotBlank()) {
                        currentName = firstHeaderName
                    }
                    b.tvPseudoFuncTitle.text = currentName.ifBlank { ReTsvParser.formatHex(va) }
                    adapter.submitCode(code, targets)
                    b.rvContent.scrollToPosition(0)
                    b.tvEmptyState.visibility = View.GONE
                    updateStatusText(if (resolvedStart != 0L) resolvedStart else va)
                }.onFailure { err ->
                    currentCode = ""
                    cachedVa = 0L
                    cachedFuncStart = 0L
                    cachedFuncEnd = 0L
                    adapter.submitCode("")
                    b.tvResultStatus.text = err.message ?: "Decompile failed"
                    b.tvEmptyState.text = err.message ?: fragment.getString(R.string.re_pseudo_empty_hint)
                    b.tvEmptyState.visibility = View.VISIBLE
                }
            }
        }
    }

    private fun updateAddrCommentButtonUi(binding: FragmentReStudioBinding) {
        val ctx = fragment.context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)
        binding.btnPseudoAddrCmt.setBackgroundResource(
            if (addrCommentsEnabled) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
        )
        binding.btnPseudoAddrCmt.setTextColor(if (addrCommentsEnabled) teal else muted)
    }

    private fun updateStatusText(va: Long) {
        val b = getBinding() ?: return
        val bytes = currentCode.toByteArray(Charsets.UTF_8).size.toLong()
        val lineCount = if (currentCode.isEmpty()) 0 else currentCode.count { it == '\n' }
        b.tvResultStatus.text =
            "${ReTsvParser.formatHex(va)} • $lineCount lines (${ReTsvParser.formatCompactSize(bytes)}) • tap callee to jump"
    }

    private fun copyCurrent() {
        val ctx = fragment.context ?: return
        if (currentCode.isBlank()) {
            Toast.makeText(ctx, R.string.re_pseudo_empty_hint, Toast.LENGTH_SHORT).show()
            return
        }
        val byteLen = currentCode.toByteArray(Charsets.UTF_8).size
        if (byteLen > MAX_COPY_BYTES) {
            AlertDialog.Builder(ctx)
                .setTitle(R.string.re_pseudo_too_large_title)
                .setMessage(fragment.getString(R.string.re_pseudo_too_large_msg, ReTsvParser.formatCompactSize(byteLen.toLong())))
                .setPositiveButton(R.string.re_pseudo_save_btn) { _, _ -> triggerSave() }
                .setNeutralButton(R.string.re_pseudo_share_btn) { _, _ -> shareCurrent() }
                .setNegativeButton(R.string.re_pseudo_cancel, null)
                .show()
            return
        }
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("ZApps Pseudo-code", currentCode))
        Toast.makeText(ctx, fragment.getString(R.string.re_copied, "pseudo-code"), Toast.LENGTH_SHORT).show()
    }

    private fun triggerSave() {
        val ctx = fragment.context ?: return
        if (currentCode.isBlank()) {
            Toast.makeText(ctx, R.string.re_pseudo_empty_hint, Toast.LENGTH_SHORT).show()
            return
        }
        launchSaveDocument("${suggestBaseFileName()}.c")
    }

    fun onSaveUriChosen(uri: Uri?) {
        if (uri == null || currentCode.isBlank()) return
        val ctx = fragment.context ?: return
        val payload = currentCode
        worker.execute {
            val res = runCatching {
                ctx.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(payload.toByteArray(Charsets.UTF_8))
                } ?: error("Cannot open output stream")
            }
            mainHandler.post {
                if (!fragment.isAdded) return@post
                res.onSuccess {
                    Toast.makeText(
                        ctx,
                        fragment.getString(R.string.re_pseudo_saved, ReTsvParser.formatCompactSize(payload.toByteArray(Charsets.UTF_8).size.toLong())),
                        Toast.LENGTH_SHORT,
                    ).show()
                }.onFailure { err ->
                    Toast.makeText(ctx, err.message ?: "Save failed", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun shareCurrent() {
        val ctx = fragment.context ?: return
        if (currentCode.isBlank()) {
            Toast.makeText(ctx, R.string.re_pseudo_empty_hint, Toast.LENGTH_SHORT).show()
            return
        }
        val payload = currentCode
        val fileName = "${suggestBaseFileName()}.c"
        worker.execute {
            val res = runCatching {
                val shareDir = File(ctx.cacheDir, "pseudo_share").apply { mkdirs() }
                val outFile = File(shareDir, fileName)
                outFile.writeText(payload, Charsets.UTF_8)
                FileProvider.getUriForFile(ctx, "${ctx.packageName}.provider", outFile)
            }
            mainHandler.post {
                if (!fragment.isAdded) return@post
                res.onSuccess { uri ->
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_STREAM, uri)
                        putExtra(Intent.EXTRA_SUBJECT, fileName)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    fragment.startActivity(Intent.createChooser(intent, fragment.getString(R.string.re_pseudo_share)))
                }.onFailure { err ->
                    Toast.makeText(ctx, err.message ?: "Share failed", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    fun showExportAllDialog() {
        val ctx = fragment.context ?: return
        val activeSession = getSession()
        if (activeSession == null || !activeSession.isOpen) {
            Toast.makeText(ctx, R.string.re_no_library, Toast.LENGTH_SHORT).show()
            return
        }

        val view = LayoutInflater.from(ctx).inflate(R.layout.dialog_re_export_pseudo, null)
        val btnAll = view.findViewById<TextView>(R.id.btnExportFilterAll)
        val btnNamed = view.findViewById<TextView>(R.id.btnExportFilterNamed)
        val btnRange = view.findViewById<TextView>(R.id.btnExportFilterRange)
        val rowRange = view.findViewById<View>(R.id.rowExportRange)
        val etStart = view.findViewById<EditText>(R.id.etExportStartVa)
        val etEnd = view.findViewById<EditText>(R.id.etExportEndVa)
        val btnAddr = view.findViewById<TextView>(R.id.btnExportAddrComments)
        val rowProgress = view.findViewById<View>(R.id.rowExportProgress)
        val tvProgress = view.findViewById<TextView>(R.id.tvExportProgress)
        val pbExport = view.findViewById<ProgressBar>(R.id.pbExportAll)
        val btnCancel = view.findViewById<TextView>(R.id.btnExportCancel)
        val btnStart = view.findViewById<TextView>(R.id.btnExportStart)

        var selectedFilter = pendingExportFilterKind
        var includeAddr = addrCommentsEnabled
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)

        val renderFilter = {
            val pills = listOf(btnAll to 0, btnNamed to 1, btnRange to 2)
            for ((btn, fIdx) in pills) {
                val active = fIdx == selectedFilter
                btn.setBackgroundResource(if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
                btn.setTextColor(if (active) teal else muted)
            }
            rowRange.visibility = if (selectedFilter == 2) View.VISIBLE else View.GONE
            btnAddr.setText(if (includeAddr) R.string.re_pseudo_addr_comments_on else R.string.re_pseudo_addr_comments_off)
            btnAddr.setBackgroundResource(if (includeAddr) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
            btnAddr.setTextColor(if (includeAddr) teal else muted)
        }
        renderFilter()

        btnAll.setOnClickListener { if (!exportRunning) { selectedFilter = 0; renderFilter() } }
        btnNamed.setOnClickListener { if (!exportRunning) { selectedFilter = 1; renderFilter() } }
        btnRange.setOnClickListener { if (!exportRunning) { selectedFilter = 2; renderFilter() } }
        btnAddr.setOnClickListener { if (!exportRunning) { includeAddr = !includeAddr; renderFilter() } }

        val dialog = AlertDialog.Builder(ctx).setView(view).create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.setCanceledOnTouchOutside(false)
        activeExportDialog = dialog

        btnCancel.setOnClickListener {
            if (exportRunning) {
                activeSession.exportCancel()
                tvProgress.text = "Cancelling…"
            } else {
                dialog.dismiss()
            }
        }

        btnStart.setOnClickListener {
            if (exportRunning) return@setOnClickListener
            var rStart = 0L
            var rEnd = 0L
            if (selectedFilter == 2) {
                rStart = ReTsvParser.parseHexAddress(etStart.text.toString()) ?: run {
                    Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                rEnd = ReTsvParser.parseHexAddress(etEnd.text.toString()) ?: run {
                    Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
            }
            pendingExportFilterKind = selectedFilter
            pendingExportRangeStart = rStart
            pendingExportRangeEnd = rEnd
            pendingExportFlags = if (includeAddr) 1 else 0

            val libStem = activeSession.displayName
                .substringBeforeLast('.')
                .replace(Regex("[^A-Za-z0-9._-]"), "_")
                .ifBlank { "export" }
            rowProgress.visibility = View.VISIBLE
            pbExport.isIndeterminate = true
            tvProgress.text = "Waiting for destination file…"
            launchExportDocument("${libStem}_pseudo.c")
        }

        dialog.setOnDismissListener {
            if (activeExportDialog === dialog) {
                activeExportDialog = null
            }
        }
        dialog.show()
    }

    fun onExportUriChosen(uri: Uri?) {
        val ctx = fragment.context ?: return
        val activeSession = getSession()
        val dlg = activeExportDialog
        if (uri == null || activeSession == null || !activeSession.isOpen) {
            dlg?.findViewById<View>(R.id.rowExportProgress)?.visibility = View.GONE
            return
        }

        val pfd = runCatching { ctx.contentResolver.openFileDescriptor(uri, "w") }.getOrNull()
        if (pfd == null) {
            Toast.makeText(ctx, "Unable to open destination file descriptor", Toast.LENGTH_LONG).show()
            return
        }

        val detachedFd = pfd.detachFd()
        exportRunning = true
        val btnStart = dlg?.findViewById<TextView>(R.id.btnExportStart)
        val tvProgress = dlg?.findViewById<TextView>(R.id.tvExportProgress)
        btnStart?.alpha = 0.4f

        val pollRunnable = object : Runnable {
            override fun run() {
                if (!exportRunning || !fragment.isAdded) return
                val count = activeSession.exportProgress()
                tvProgress?.text = fragment.getString(R.string.re_pseudo_exporting, count)
                mainHandler.postDelayed(this, 200L)
            }
        }
        mainHandler.post(pollRunnable)

        exportExecutor.execute {
            val rc = activeSession.exportAll(
                detachedFd = detachedFd,
                flags = pendingExportFlags,
                filterKind = pendingExportFilterKind,
                rangeStart = pendingExportRangeStart,
                rangeEnd = pendingExportRangeEnd,
            )
            val totalDone = activeSession.exportProgress()
            mainHandler.post {
                exportRunning = false
                mainHandler.removeCallbacks(pollRunnable)
                btnStart?.alpha = 1f
                if (!fragment.isAdded) return@post
                if (rc == 0) {
                    Toast.makeText(ctx, fragment.getString(R.string.re_pseudo_export_done, totalDone), Toast.LENGTH_LONG).show()
                    dlg?.dismiss()
                } else {
                    tvProgress?.text = fragment.getString(R.string.re_pseudo_export_failed, rc)
                    Toast.makeText(ctx, fragment.getString(R.string.re_pseudo_export_failed, rc), Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    fun shutdown() {
        exportExecutor.shutdown()
    }

    private fun suggestBaseFileName(): String {
        val raw = currentName.ifBlank { ReTsvParser.formatHex(currentVa) }
        return sanitizeIdent(raw).take(48).ifBlank { "func" }
    }

    private fun extractHeaderName(code: String): String {
        val firstLine = code.lineSequence().firstOrNull()?.trim().orEmpty()
        if (!firstLine.startsWith("//")) return ""
        val after = firstLine.removePrefix("//").trim()
        val parts = after.split(Regex("\\s+"), limit = 2)
        return parts.getOrNull(1)?.trim().orEmpty()
    }

    companion object {
        private const val MAX_COPY_BYTES = 400 * 1024

        private fun sanitizeIdent(raw: String): String {
            val head = raw.substringBefore('(').trim()
                .removeSuffix("@plt")
                .removeSuffix("@got")
                .substringAfterLast(' ')
                .replace("::", "_")
                .replace("$$", "_")
            val out = StringBuilder(head.length.coerceAtMost(72))
            for (ch in head) {
                if (out.length >= 72) break
                if (ch.isLetterOrDigit() || ch == '_' || ch == '$') {
                    out.append(ch)
                } else if (ch == '.' || ch == '~') {
                    out.append('_')
                }
            }
            return out.toString()
        }
    }
}
