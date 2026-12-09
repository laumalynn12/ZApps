package com.zapp.app.re

import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.widget.Toast
import androidx.core.net.toUri
import com.zapp.app.hex.ui.editor.HexEditorActivity
import java.io.File
import java.util.Locale
import androidx.fragment.app.Fragment
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Disasm/xref navigation, nav-history buttons, and saved-state reopen. */
class NavController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val hideKeyboard: () -> Unit,
    private val removeSearchCallbacks: () -> Unit,
    private val saveScrollCb: () -> Unit,
    private val incQueryGeneration: () -> Unit,
    private val getQueryGeneration: () -> Int,
    private val setIsFetchingMore: (Boolean) -> Unit,
    private val setLoadingCb: (Boolean) -> Unit,
    private val applyChromeCb: () -> Unit,
    private val restoreTabCb: () -> Unit,
    private val invalidateCacheCb: (Tab) -> Unit,
    private val refreshTabCb: () -> Unit,
    private val restoreDisasmCb: (startVa: Long, highlightVa: Long, gen: Int, restoreCachedScroll: Boolean) -> Unit,
    private val startTimer: (String) -> Unit,
    private val stopTimer: () -> Unit,
    private val updateHeaderCb: (String, LibrarySummary?, DwarfSummary?) -> Unit,
    private val resetViewCb: () -> Unit,
    private val renderEmptyCb: () -> Unit,
    private val onBinaryPickedCb: (Uri) -> Unit,
) {
    fun openPseudoFor(va: Long, label: String) {
        if (va == 0L) return
        ReStudioStore.isDisasmPseudoMode = true
        navigateToDisasm(va, va, label, true)
    }

    fun openXrefsForTarget(targetVa: Long, label: String) {
        hideKeyboard()
        removeSearchCallbacks()
        saveScrollCb()
        val sameTarget = ReStudioStore.xrefTargetVa == targetVa && ReStudioStore.tabListCache[Tab.XREFS]?.xrefTargetVa == targetVa
        ReStudioStore.xrefTargetVa = targetVa
        ReStudioStore.xrefTargetLabel = label
        incQueryGeneration()
        setIsFetchingMore(false)
        setLoadingCb(false)
        ReStudioStore.currentTab = Tab.XREFS
        applyChromeCb()
        if (sameTarget || ReStudioStore.xrefHistoryCache.containsKey(targetVa)) {
            restoreTabCb()
        } else {
            invalidateCacheCb(Tab.XREFS)
            refreshTabCb()
        }
    }

    fun navigateToDisasm(startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) {
        if (startVa == 0L) return
        hideKeyboard()
        removeSearchCallbacks()
        saveScrollCb()
        val isBackForward = !pushHistory
        if (pushHistory) {
            while (ReStudioStore.navHistory.size > ReStudioStore.navIndex + 1) {
                ReStudioStore.navHistory.removeAt(ReStudioStore.navHistory.lastIndex)
            }
            val top = ReStudioStore.navHistory.lastOrNull()
            if (top == null || top.va != startVa || top.highlightVa != highlightVa) {
                ReStudioStore.navHistory.add(NavSpot(startVa, highlightVa, label))
                ReStudioStore.navIndex = ReStudioStore.navHistory.lastIndex
            }
        }
        ReStudioStore.disasmStartVa = startVa
        ReStudioStore.disasmHighlightVa = highlightVa
        ReStudioStore.currentTab = Tab.DISASM
        applyChromeCb()
        updateNavButtonsUi()
        incQueryGeneration()
        restoreDisasmCb(startVa, highlightVa, getQueryGeneration(), isBackForward)
    }

    fun updateNavButtonsUi() {
        val b = getBinding() ?: return
        b.btnNavBack.alpha = if (ReStudioStore.navIndex > 0) 1f else 0.35f
        b.btnNavForward.alpha = if (ReStudioStore.navIndex + 1 < ReStudioStore.navHistory.size) 1f else 0.35f
    }


    fun reopenFromSavedState(
        cachedPath: String,
        sourceUri: String,
        apkEntry: ReLibraryLoader.ApkSoEntry?,
        displayName: String,
        restoredTab: Tab,
        savedDisasmVa: Long,
        savedDisasmHl: Long,
        savedScope: Boolean,
        savedXrefVa: Long,
        savedXrefLabel: String,
    ) {
        val appCtx = fragment.context?.applicationContext
        startTimer(displayName)
        setLoadingCb(true)
        val t0 = System.nanoTime()
        worker.execute {
            var opened: Result<ReSession> = if (cachedPath.isNotEmpty() && ReStudioStore.isDurableFilePath(cachedPath)) {
                ReSession.open(displayName, cachedPath)
            } else {
                Result.failure(IllegalStateException("No cached path"))
            }
            if (opened.isFailure && sourceUri.isNotEmpty() && appCtx != null) {
                val parsedUri = Uri.parse(sourceUri)
                if (apkEntry != null) {
                    val extracted = ReLibraryLoader.extractApkEntry(appCtx, parsedUri, apkEntry)
                    val ready = extracted.getOrNull()
                    if (ready != null) {
                        opened = try {
                            if (ready.pfd != null) {
                                if (ready.mmapLen > 0L) {
                                    ReSession.openFdRange(displayName, ready.cachedPath, ready.pfd.fd, ready.mmapOffset, ready.mmapLen)
                                } else {
                                    ReSession.openFd(displayName, ready.cachedPath, ready.pfd.fd)
                                }
                            } else {
                                ReSession.open(displayName, ready.cachedPath)
                            }
                        } finally {
                            runCatching { ready.pfd?.close() }
                        }
                    }
                } else {
                    val inspected = ReLibraryLoader.inspectPickedUri(appCtx, parsedUri).getOrNull()
                    if (inspected is ReLibraryLoader.PickInspection.ReadyElf) {
                        opened = try {
                            if (inspected.pfd != null) {
                                ReSession.openFd(displayName, inspected.cachedPath, inspected.pfd.fd)
                            } else {
                                ReSession.open(displayName, inspected.cachedPath)
                            }
                        } finally {
                            runCatching { inspected.pfd?.close() }
                        }
                    }
                }
            }
            val openMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(0L)
            val newSession = opened.getOrNull()
            val newSummary = newSession?.getSummary()
            val newDwarf = newSession?.getDwarfSummary()
            mainHandler.post {
                opened.onSuccess { sess ->
                    ReStudioStore.session = sess
                    ReStudioStore.summary = newSummary
                    ReStudioStore.lastOpenedCachedPath = if (ReStudioStore.isDurableFilePath(sess.filePath)) sess.filePath else ""
                    ReStudioStore.lastOpenedDisplayName = sess.displayName
                    ReStudioStore.lastSourceUri = sourceUri
                    ReStudioStore.lastApkEntryPath = apkEntry?.zipEntryPath.orEmpty()
                    ReStudioStore.lastApkEntryLabel = apkEntry?.displayLabel.orEmpty()
                    ReStudioStore.lastApkEntrySize = apkEntry?.sizeBytes ?: 0L
                    ReStudioStore.lastApkEntryZipMethod = apkEntry?.zipMethod ?: -1
                    ReMcpController.attachSession(sess)
                    ReStudioStore.lastLoadTimingBadge = String.format(Locale.US, "%.2fs (restored)", openMs / 1000.0)
                    resetViewCb()
                    if (savedDisasmVa != 0L) {
                        ReStudioStore.disasmStartVa = savedDisasmVa
                        ReStudioStore.disasmHighlightVa = if (savedDisasmHl != 0L) savedDisasmHl else savedDisasmVa
                    }
                    ReStudioStore.disasmScopeFunc = savedScope
                    ReStudioStore.xrefTargetVa = savedXrefVa
                    ReStudioStore.xrefTargetLabel = savedXrefLabel
                    ReStudioStore.currentTab = restoredTab
                    if (fragment.isAdded && getBinding() != null) {
                        stopTimer()
                        setLoadingCb(false)
                        updateHeaderCb(sess.displayName, newSummary, newDwarf)
                        applyChromeCb()
                        restoreTabCb()
                    }
                }.onFailure {
                    if (fragment.isAdded && getBinding() != null) {
                        stopTimer()
                        setLoadingCb(false)
                        applyChromeCb()
                        renderEmptyCb()
                    }
                }
            }
        }
    }
    fun requestOpen(uri: Uri) {
        ReStudioStore.pendingOpenUri = uri.toString()
        consumePendingOpen()
    }

    fun consumePendingOpen(): Boolean {
        if (getBinding() == null) return false
        val raw = ReStudioStore.pendingOpenUri
        if (raw.isEmpty()) return false
        ReStudioStore.pendingOpenUri = ""
        onBinaryPickedCb(Uri.parse(raw))
        return true
    }

    private fun launchHex(uri: Uri, offset: Long) {
        val ctx = fragment.context ?: return
        val intent = Intent(ctx, HexEditorActivity::class.java)
        intent.data = uri
        intent.putExtra(HexEditorActivity.EXTRA_OFFSET, offset)
        intent.addFlags(
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        )
        fragment.startActivity(intent)
    }

    fun openInHex(offset: Long) {
        val sess = ReStudioStore.session ?: return
        if (offset < 0L) return
        if (ReStudioStore.lastApkEntryPath.isEmpty()) {
            val src = ReStudioStore.lastSourceUri
            when {
                src.isNotEmpty() -> launchHex(Uri.parse(src), offset)
                ReStudioStore.isDurableFilePath(sess.filePath) ->
                    launchHex(File(sess.filePath).toUri(), offset)
                else -> Toast.makeText(
                    fragment.requireContext(), "Hex target unavailable", Toast.LENGTH_SHORT
                ).show()
            }
            return
        }
        if (ReStudioStore.isDurableFilePath(sess.filePath)) {
            launchHex(File(sess.filePath).toUri(), offset)
            return
        }
        val ctx = fragment.context ?: return
        if (ReStudioStore.lastSourceUri.isEmpty()) return
        val apkUri = Uri.parse(ReStudioStore.lastSourceUri)
        val entry = ReLibraryLoader.ApkSoEntry(
            zipEntryPath = ReStudioStore.lastApkEntryPath,
            displayLabel = ReStudioStore.lastApkEntryLabel,
            sizeBytes = ReStudioStore.lastApkEntrySize,
            zipMethod = ReStudioStore.lastApkEntryZipMethod,
        )
        val appCtx = ctx.applicationContext
        worker.execute {
            val ready = ReLibraryLoader
                .extractApkEntry(appCtx, apkUri, entry, allowZeroCopy = false)
                .getOrNull()
            mainHandler.post {
                if (!fragment.isAdded) return@post
                if (ready != null) {
                    launchHex(File(ready.cachedPath).toUri(), offset)
                } else {
                    Toast.makeText(
                        fragment.requireContext(), "Hex target unavailable", Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

}
