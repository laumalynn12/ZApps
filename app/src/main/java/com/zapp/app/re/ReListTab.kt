package com.zapp.app.re

import android.os.Handler
import android.view.View
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Paged list-tab loading (sections/strings/functions/symbols/xrefs) for RE Studio. */
class ListTabController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val getSession: () -> ReSession?,
    private val getListAdapter: () -> ReRowListAdapter,
    private val getQueryGeneration: () -> Int,
    private val incQueryGeneration: () -> Unit,
    private val getIsFetchingMore: () -> Boolean,
    private val setIsFetchingMore: (Boolean) -> Unit,
    private val getSearchQuery: (Tab) -> String,
    private val getTabFilter: (Tab) -> Int,
    private val getSummary: () -> LibrarySummary?,
    private val setLoading: (Boolean) -> Unit,
    private val renderEmpty: () -> Unit,
    private val loadDisasmInitialCb: (startVa: Long, highlightVa: Long, gen: Int) -> Unit,
) {
    fun refreshActiveTab() {
        val b = getBinding() ?: return
        val activeSession = getSession()
        if (activeSession == null || !activeSession.isOpen) {
            renderEmpty()
            return
        }

        incQueryGeneration()
        val genSnapshot = getQueryGeneration()
        ReStudioStore.loadedCount = 0
        ReStudioStore.totalCount = 0
        setIsFetchingMore(false)

        if (ReStudioStore.currentTab == Tab.DISASM) {
            val target = if (ReStudioStore.disasmStartVa != 0L) ReStudioStore.disasmStartVa else (getSummary()?.entryVa ?: 0L)
            loadDisasmInitialCb(target, ReStudioStore.disasmHighlightVa, genSnapshot)
            return
        }

        if (ReStudioStore.currentTab == Tab.XREFS && ReStudioStore.xrefTargetVa == 0L) {
            b.tvXrefTarget.setText(R.string.re_xrefs_empty_hint)
            b.btnJumpXrefTarget.visibility = View.GONE
            getListAdapter().submitList(emptyList())
            b.tvResultStatus.text = ""
            b.tvEmptyState.setText(R.string.re_xrefs_empty_hint)
            b.tvEmptyState.visibility = View.VISIBLE
            return
        }

        val tabSnapshot = ReStudioStore.currentTab
        val qSnapshot = getSearchQuery(tabSnapshot)
        val fFilter = ReStudioStore.functionFilter
        val sFilter = ReStudioStore.symbolFilter
        val filterForTab = getTabFilter(tabSnapshot)
        val xTargetSnapshot = ReStudioStore.xrefTargetVa
        val xLabelSnapshot = ReStudioStore.xrefTargetLabel

        setLoading(true)
        worker.execute {
            val (total, rows) = queryTabChunk(
                activeSession, tabSnapshot, qSnapshot, fFilter, sFilter, xTargetSnapshot, 0
            )
            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession || getQueryGeneration() != genSnapshot) return@post
                setLoading(false)
                ReStudioStore.totalCount = total
                ReStudioStore.loadedCount = rows.size
                getListAdapter().submitList(rows)
                b.rvContent.scrollToPosition(0)

                if (tabSnapshot == Tab.XREFS) {
                    b.tvXrefTarget.text = "Xrefs to $xLabelSnapshot (${ReTsvParser.formatHex(xTargetSnapshot)})"
                    b.btnJumpXrefTarget.visibility = View.VISIBLE
                }

                updateStatusLabel(tabSnapshot, total)
                val emptyText = if (rows.isEmpty()) {
                    if (tabSnapshot == Tab.XREFS) {
                        "No code cross-references found for ${ReTsvParser.formatHex(xTargetSnapshot)}"
                    } else {
                        "No matching entries found."
                    }
                } else {
                    ""
                }
                b.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                if (rows.isEmpty()) {
                    b.tvEmptyState.text = emptyText
                }

                val entry = TabListCache(
                    rows = ArrayList(rows),
                    totalCount = total,
                    loadedCount = rows.size,
                    query = qSnapshot,
                    filter = filterForTab,
                    xrefTargetVa = xTargetSnapshot,
                    xrefTargetLabel = xLabelSnapshot,
                    emptyText = emptyText,
                )
                ReStudioStore.tabListCache[tabSnapshot] = entry
                if (tabSnapshot == Tab.XREFS && xTargetSnapshot != 0L) {
                    xrefHistoryCache[xTargetSnapshot] = entry
                }
            }
        }
    }

    fun loadMoreListChunk() {
        val b = getBinding() ?: return
        val activeSession = getSession() ?: return
        val genSnapshot = getQueryGeneration()
        val tabSnapshot = ReStudioStore.currentTab
        val qSnapshot = getSearchQuery(tabSnapshot)
        val fFilter = ReStudioStore.functionFilter
        val sFilter = ReStudioStore.symbolFilter
        val offsetSnapshot = ReStudioStore.loadedCount
        setIsFetchingMore(true)

        worker.execute {
            val (_, moreRows) = queryTabChunk(
                activeSession, tabSnapshot, qSnapshot, fFilter, sFilter, ReStudioStore.xrefTargetVa, offsetSnapshot
            )
            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession || getQueryGeneration() != genSnapshot) return@post
                setIsFetchingMore(false)
                if (moreRows.isNotEmpty()) {
                    ReStudioStore.loadedCount += moreRows.size
                    getListAdapter().appendList(moreRows)
                    ReStudioStore.tabListCache[tabSnapshot]?.let { cached ->
                        cached.rows.addAll(moreRows)
                        cached.loadedCount = ReStudioStore.loadedCount
                        if (tabSnapshot == Tab.XREFS && cached.ReStudioStore.xrefTargetVa != 0L) {
                            xrefHistoryCache[cached.ReStudioStore.xrefTargetVa] = cached
                        }
                    }
                }
            }
        }
    }

    fun queryTabChunk(
        activeSession: ReSession,
        tab: Tab,
        query: String,
        fFilter: Int,
        sFilter: Int,
        xTarget: Long,
        offset: Int,
    ): Pair<Int, List<ReRowUi>> = when (tab) {
        Tab.SECTIONS -> {
            val res = activeSession.querySections()
            val rows = res.items.map { sec ->
                val sizeStr = ReTsvParser.formatCompactSize(sec.sizeBytes)
                val isExec = sec.permissions.contains('X')
                ReRowUi(
                    primary = sec.name,
                    meta = "${sec.permissions} • $sizeStr${if (isExec) " • tap to disasm" else ""}",
                    rightVa = sec.vaHex,
                    rightSub = "off ${sec.fileOffsetHex}",
                    va = sec.va,
                    fileOffset = ReTsvParser.parseHexAddress(sec.fileOffsetHex) ?: -1L,
                    tag = if (isExec) TAG_EXEC_SECTION else TAG_DATA_SECTION,
                )
            }
            res.ReStudioStore.totalCount to rows
        }
        Tab.STRINGS -> {
            val res = activeSession.queryStrings(query, offset, LIST_CHUNK_SIZE)
            val rows = res.items.map { str ->
                ReRowUi(
                    primary = str.preview,
                    meta = str.meta,
                    rightVa = str.vaHex,
                    rightSub = "off ${str.fileOffsetHex}",
                    va = str.va,
                    fileOffset = ReTsvParser.parseHexAddress(str.fileOffsetHex) ?: -1L,
                    tag = TAG_STRING,
                )
            }
            res.ReStudioStore.totalCount to rows
        }
        Tab.FUNCTIONS -> {
            val res = activeSession.queryFunctions(query, fFilter, offset, LIST_CHUNK_SIZE)
            val rows = res.items.map { fn ->
                ReRowUi(
                    primary = fn.name,
                    meta = fn.meta,
                    rightVa = fn.vaHex,
                    rightSub = "off ${fn.fileOffsetHex}",
                    va = fn.va,
                    fileOffset = ReTsvParser.parseHexAddress(fn.fileOffsetHex) ?: -1L,
                    tag = TAG_FUNCTION,
                )
            }
            res.ReStudioStore.totalCount to rows
        }
        Tab.SYMBOLS -> {
            val res = activeSession.querySymbols(query, sFilter, offset, LIST_CHUNK_SIZE)
            val rows = res.items.map { sym ->
                ReRowUi(
                    primary = sym.displayName,
                    meta = sym.kind,
                    rightVa = sym.vaHex,
                    rightSub = if (sym.va != 0L) "off ${sym.fileOffsetHex}" else "undef",
                    va = sym.va,
                    fileOffset = if (sym.va != 0L) {
                        ReTsvParser.parseHexAddress(sym.fileOffsetHex) ?: -1L
                    } else {
                        -1L
                    },
                    tag = if (sym.kind == "Export") TAG_EXPORT_SYMBOL else TAG_IMPORT_SYMBOL,
                )
            }
            res.ReStudioStore.totalCount to rows
        }
        Tab.XREFS -> {
            val res = activeSession.findXrefsTo(xTarget)
            val rows = res.items.map { xr ->
                ReRowUi(
                    primary = xr.label,
                    meta = xr.kindAndOp,
                    rightVa = xr.siteVaHex,
                    rightSub = "-> ${xr.targetVaHex}",
                    va = xr.siteVa,
                    secondaryVa = xr.targetVa,
                    tag = TAG_XREF,
                )
            }
            res.ReStudioStore.totalCount to rows
        }
        Tab.DISASM -> 0 to emptyList()
    }

    fun updateStatusLabel(tab: Tab, total: Int) {
        val b = getBinding() ?: return
        b.tvResultStatus.text = when (tab) {
            Tab.SECTIONS -> "$total sections • tap executable section to disassemble"
            Tab.STRINGS -> "$total strings • tap to find xrefs"
            Tab.FUNCTIONS -> "$total functions • tap to follow flow & disasm"
            Tab.SYMBOLS -> "$total symbols • tap to inspect xrefs or disasm"
            Tab.XREFS -> "$total references • tap site to open disassembly"
            Tab.DISASM -> if (disasmScopeFunc && currentFlow != null) {
                "$total instructions in function • tap Func/Linear to switch"
            } else {
                "Linear disasm • tap call / branch / data refs to follow"
            }
        }
    }

}
