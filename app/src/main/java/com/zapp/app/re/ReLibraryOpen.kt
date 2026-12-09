package com.zapp.app.re

import android.content.Context
import android.content.Intent
import android.widget.Toast
import java.util.Locale
import android.net.Uri
import android.os.Handler
import android.os.ParcelFileDescriptor
import android.view.View
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Opening ELF/APK libraries into RE Studio: URI intake, APK .so picking, session init. */
class LibraryOpenController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val listDialog: ReListDialogController,
    private val setLoadingCb: (Boolean) -> Unit,
    private val startTimer: (String) -> Unit,
    private val stopTimer: () -> Unit,
    private val syncSearchCb: (Tab) -> Unit,
    private val getLoadStartNs: () -> Long,
    private val removeSearchCallbacks: () -> Unit,
    private val incQueryGeneration: () -> Unit,
    private val setIsFetchingMore: (Boolean) -> Unit,
    private val onSessionChanged: () -> Unit,
    private val refreshTab: () -> Unit,
) {
    fun onBinaryUriPicked(uri: Uri) {
        val b = getBinding() ?: return
        val ctx = fragment.context ?: return
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        setLoadingCb(true)
        val pickedName = ReLibraryLoader.resolveFileName(ctx, uri)
        startTimer(pickedName)
        val inspectStartNs = System.nanoTime()

        val appCtx = ctx.applicationContext
        worker.execute {
            val inspected = ReLibraryLoader.inspectPickedUri(appCtx, uri)
            val ioMs = ((System.nanoTime() - inspectStartNs) / 1_000_000L).coerceAtLeast(0L)
            mainHandler.post {
                val ready = inspected.getOrNull() as? ReLibraryLoader.PickInspection.ReadyElf
                if (ready != null) {
                    openCachedElf(
                        displayName = ready.displayName,
                        cachedPath = ready.cachedPath,
                        pfd = ready.pfd,
                        fallbackUri = uri,
                        initialIoMs = ioMs,
                        mmapOffset = ready.mmapOffset,
                        mmapLen = ready.mmapLen,
                        sourceUri = uri,
                        appContext = appCtx,
                    )
                    return@post
                }
                if (!fragment.isAdded || getBinding() == null) return@post
                inspected.onSuccess { result ->
                    if (result is ReLibraryLoader.PickInspection.ApkWithLibs) {
                        stopTimer()
                        setLoadingCb(false)
                        if (ReStudioStore.summary == null) {
                            b.tvLibName.setText(R.string.re_no_library)
                            b.tvLibSubtext.setText(R.string.re_no_library_sub)
                        } else {
                            updateLibInfoHeader(ReStudioStore.session?.displayName ?: "", ReStudioStore.summary)
                        }
                        showApkSoPickerDialog(uri, result.apkName, result.entries)
                    }
                }.onFailure { err ->
                    stopTimer()
                    setLoadingCb(false)
                    resetLibHeaderOnError(err.message ?: "Error")
                }
            }
        }
    }

    fun showApkSoPickerDialog(
        apkUri: Uri,
        apkName: String,
        entries: List<ReLibraryLoader.ApkSoEntry>,
    ) {
        val b = getBinding() ?: return
        val ctx = fragment.context ?: return
        val options = entries.map { entry ->
            val sizeBadge = if (entry.sizeBytes > 0L) ReTsvParser.formatCompactSize(entry.sizeBytes) else ""
            val abi = entry.zipEntryPath.removePrefix("lib/").substringBefore('/', "")
            val accent = if (abi.contains("64")) R.color.teal else R.color.orange
            ReDialogOption(
                title = entry.displayLabel.substringAfterLast('/'),
                subtitle = entry.zipEntryPath,
                badge = sizeBadge,
                accentColorRes = accent,
            )
        }

        listDialog.showCustomListDialog(
            title = fragment.getString(R.string.re_pick_so_title),
            subtitle = "$apkName • ${entries.size} libraries",
            options = options,
            onCancel = {
                if (ReStudioStore.summary == null) {
                    b.tvLibName.setText(R.string.re_no_library)
                    b.tvLibSubtext.setText(R.string.re_no_library_sub)
                }
            },
        ) { which ->
            val chosen = entries[which]
            setLoadingCb(true)
            startTimer(chosen.displayLabel)
            val extractStartNs = System.nanoTime()
            val appCtx = ctx.applicationContext
            worker.execute {
                val extracted = ReLibraryLoader.extractApkEntry(appCtx, apkUri, chosen)
                val ioMs = ((System.nanoTime() - extractStartNs) / 1_000_000L).coerceAtLeast(0L)
                mainHandler.post {
                    val ready = extracted.getOrNull()
                    if (ready != null) {
                        openCachedElf(
                            displayName = ready.displayName,
                            cachedPath = ready.cachedPath,
                            pfd = ready.pfd,
                            mmapOffset = ready.mmapOffset,
                            mmapLen = ready.mmapLen,
                            fallbackUri = null,
                            fallbackApkEntry = apkUri to chosen,
                            initialIoMs = ioMs,
                            sourceUri = apkUri,
                            appContext = appCtx,
                        )
                        return@post
                    }
                    if (!fragment.isAdded || getBinding() == null) return@post
                    extracted.onFailure { err ->
                        stopTimer()
                        setLoadingCb(false)
                        resetLibHeaderOnError(err.message ?: "Error")
                    }
                }
            }
        }
    }

    fun openCachedElf(
        displayName: String,
        cachedPath: String,
        pfd: ParcelFileDescriptor? = null,
        fallbackUri: Uri? = null,
        initialIoMs: Long = 0L,
        mmapOffset: Long = 0L,
        mmapLen: Long = -1L,
        fallbackApkEntry: Pair<Uri, ReLibraryLoader.ApkSoEntry>? = null,
        sourceUri: Uri? = fallbackUri ?: fallbackApkEntry?.first,
        appContext: Context? = null,
    ) {
        val appCtx = appContext ?: fragment.context?.applicationContext
        if (getBinding() != null) {
            setLoadingCb(true)
        }
        worker.execute {
            ReStudioStore.session?.close()
            ReStudioStore.session = null
            var ioMs = initialIoMs
            var parseStartNs = System.nanoTime()
            var opened: Result<ReSession> = try {
                if (pfd != null) {
                    if (mmapLen > 0L) {
                        ReSession.openFdRange(displayName, cachedPath, pfd.fd, mmapOffset, mmapLen)
                    } else {
                        ReSession.openFd(displayName, cachedPath, pfd.fd)
                    }
                } else {
                    ReSession.open(displayName, cachedPath)
                }
            } finally {
                runCatching { pfd?.close() }
            }
            if (opened.isFailure && pfd != null && appCtx != null) {
                if (fallbackApkEntry != null) {
                    val copyStart = System.nanoTime()
                    val copied = ReLibraryLoader.extractApkEntry(
                        appCtx,
                        fallbackApkEntry.first,
                        fallbackApkEntry.second,
                        allowZeroCopy = false,
                    ).getOrNull()
                    ioMs += ((System.nanoTime() - copyStart) / 1_000_000L).coerceAtLeast(0L)
                    if (copied != null) {
                        parseStartNs = System.nanoTime()
                        opened = ReSession.open(displayName, copied.cachedPath)
                    }
                } else if (fallbackUri != null) {
                    val copyStart = System.nanoTime()
                    val copied = runCatching { ReLibraryLoader.copyUriToCache(appCtx, fallbackUri) }.getOrNull()
                    ioMs += ((System.nanoTime() - copyStart) / 1_000_000L).coerceAtLeast(0L)
                    if (copied != null) {
                        parseStartNs = System.nanoTime()
                        opened = ReSession.open(displayName, copied.absolutePath)
                    }
                }
            }
            val parseMs = ((System.nanoTime() - parseStartNs) / 1_000_000L).coerceAtLeast(0L)
            val newSession = opened.getOrNull()
            val newSummary = newSession?.getSummary()
            val newDwarf = newSession?.getDwarfSummary()
            val totalMs = ((System.nanoTime() - getLoadStartNs()) / 1_000_000L).coerceAtLeast(ioMs + parseMs)

            mainHandler.post {
                opened.onSuccess { sess ->
                    ReStudioStore.session = sess
                    ReStudioStore.summary = newSummary
                    ReStudioStore.lastOpenedCachedPath = if (ReStudioStore.isDurableFilePath(sess.filePath)) sess.filePath else ""
                    ReStudioStore.lastOpenedDisplayName = sess.displayName
                    ReStudioStore.lastSourceUri = sourceUri?.toString().orEmpty()
                    val apkEntry = fallbackApkEntry?.second
                    ReStudioStore.lastApkEntryPath = apkEntry?.zipEntryPath.orEmpty()
                    ReStudioStore.lastApkEntryLabel = apkEntry?.displayLabel.orEmpty()
                    ReStudioStore.lastApkEntrySize = apkEntry?.sizeBytes ?: 0L
                    ReStudioStore.lastApkEntryZipMethod = apkEntry?.zipMethod ?: -1
                    ReMcpController.attachSession(sess)
                    ReStudioStore.lastLoadTimingBadge = String.format(
                        Locale.US,
                        "%.2fs (io %dms + open %dms)",
                        totalMs / 1000.0,
                        ioMs,
                        parseMs,
                    )
                    resetSessionViewState()
                    onSessionChanged()
                    if (fragment.isAdded && getBinding() != null) {
                        stopTimer()
                        updateLibInfoHeader(sess.displayName, newSummary, newDwarf)
                        refreshTab()
                    }
                }.onFailure { err ->
                    if (fragment.isAdded && getBinding() != null) {
                        stopTimer()
                        setLoadingCb(false)
                        resetLibHeaderOnError(err.message ?: "Unsupported ELF")
                    }
                }
            }
        }
    }

    fun resetSessionViewState() {
        val b = getBinding() ?: return
        removeSearchCallbacks()
        incQueryGeneration()
        setIsFetchingMore(false)
        ReStudioStore.resetViewStateForSession(ReStudioStore.summary?.entryVa ?: 0L)
        if (getBinding() != null) {
            syncSearchCb(ReStudioStore.currentTab)
            b.flowDrawer.visibility = View.GONE
        }
    }

    fun updateLibInfoHeader(displayName: String, s: LibrarySummary?, dwarf: DwarfSummary? = null) {
        val b = getBinding() ?: return
        b.tvLibName.text = displayName
        if (s == null) {
            b.tvLibSubtext.text = ""
            return
        }
        val sizeStr = ReTsvParser.formatCompactSize(s.fileSize)
        val dwarfSuffix = if (dwarf?.hasDwarf == true) " • DWARF ${dwarf.functionCount} fn/${dwarf.lineRowCount} lines" else ""
        val timingSuffix = if (ReStudioStore.lastLoadTimingBadge.isNotEmpty()) " • $ReStudioStore.lastLoadTimingBadge" else ""
        b.tvLibSubtext.text =
            "ELF${s.bits} • ${s.arch} • ${s.strippedLabel} • $sizeStr • ${s.functionCount} fn / ${s.stringCount} str$dwarfSuffix$timingSuffix"
        b.panelLibInfo.post {
            getBinding()?.root?.requestLayout()
            getBinding()?.tabBar?.invalidate()
        }
    }

    fun resetLibHeaderOnError(msg: String) {
        val b = getBinding() ?: return
        if (ReStudioStore.summary == null) {
            b.tvLibName.setText(R.string.re_no_library)
            b.tvLibSubtext.setText(R.string.re_no_library_sub)
        } else {
            updateLibInfoHeader(ReStudioStore.session?.displayName ?: "", ReStudioStore.summary)
        }
        Toast.makeText(fragment.context, fragment.getString(R.string.re_pick_error, msg), Toast.LENGTH_LONG).show()
    }

}
