package com.zapp.app.re

import android.os.Handler
import android.view.View
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Disassembly loading/caching/paging for the Disasm tab. */
class DisasmLoaderController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val getSession: () -> ReSession?,
    private val getDisasmAdapter: () -> ReDisasmAdapter,
    private val getQueryGeneration: () -> Int,
    private val incQueryGeneration: () -> Unit,
    private val getIsFetchingMore: () -> Boolean,
    private val setIsFetchingMore: (Boolean) -> Unit,
    private val loadPseudo: (targetVa: Long, title: String?) -> Unit,
    private val populateDrawer: (FlowKind) -> Unit,
    private val updateNavButtons: () -> Unit,
    private val setLoading: (Boolean) -> Unit,
    private val restoreScroll: (pos: Int, topOffset: Int) -> Unit,
    private val updateStatus: (Tab, Int) -> Unit,
) {
    fun restoreOrLoadDisasm(
        startVa: Long,
        highlightVa: Long,
        genSnapshot: Int,
        restoreCachedScroll: Boolean,
    ) {
        val b = getBinding() ?: return
        if (ReStudioStore.isDisasmPseudoMode && startVa != 0L) {
            loadPseudo(startVa, ReStudioStore.currentFlow?.funcName)
        }
        val key = DisasmCacheKey(startVa, ReStudioStore.disasmScopeFunc)
        val cached = ReStudioStore.disasmCache[key]
        if (cached != null) {
            applyDisasmFromCache(cached, highlightVa, genSnapshot, restoreCachedScroll)
            return
        }
        loadDisasmInitial(startVa, highlightVa, genSnapshot)
    }

    fun applyDisasmFromCache(
        cached: DisasmSpotCache,
        highlightVa: Long,
        genSnapshot: Int,
        restoreCachedScroll: Boolean,
    ) {
        val b = getBinding() ?: return
        val activeSession = getSession() ?: return
        setLoading(false)
        setIsFetchingMore(false)

        val flowBundle = cached.flow?.let { ReStudioStore.flowCache[it.startVa] }
        val resolvedCallers = flowBundle?.callers ?: cached.callers
        val callersReady = flowBundle?.callers != null || cached.callersLoaded

        ReStudioStore.currentFlow = cached.flow
        ReStudioStore.currentCallers = resolvedCallers
        ReStudioStore.hasMoreDisasm = cached.hasMoreDisasm
        cached.callers = resolvedCallers
        cached.callersLoaded = callersReady

        getDisasmAdapter().submitWindow(cached.rows, highlightVa)
        if (!ReStudioStore.isDisasmPseudoMode) {
            if (restoreCachedScroll && (highlightVa == cached.highlightVa || cached.scrollPos > 0)) {
                restoreScroll(cached.scrollPos, cached.scrollOffset)
            } else {
                val hlIdx = cached.rows.indexOfFirst { it.va == highlightVa }
                if (hlIdx > 0) {
                    restoreScroll(hlIdx, 0)
                } else {
                    b.rvContent.scrollToPosition(0)
                }
            }
        }
        cached.highlightVa = highlightVa

        val funcTitle = cached.flow?.let {
            "${it.funcName}  (${it.startVaHex}..${it.endVaHex})"
        } ?: ReTsvParser.formatHex(cached.startVa)
        b.tvDisasmFuncTitle.text = funcTitle

        val calleeCount = cached.flow?.calleesCount ?: 0
        val dataCount = cached.flow?.dataRefsCount ?: 0
        b.btnFlowCallers.text = if (cached.flow == null) {
            fragment.getString(R.string.re_flow_callers, 0)
        } else if (callersReady) {
            fragment.getString(R.string.re_flow_callers, resolvedCallers.size)
        } else {
            fragment.getString(R.string.re_flow_callers_loading)
        }
        b.btnFlowCallees.text = fragment.getString(R.string.re_flow_callees, calleeCount)
        b.btnFlowData.text = fragment.getString(R.string.re_flow_data, dataCount)

        if (ReStudioStore.activeFlowDrawer != null) {
            populateDrawer(ReStudioStore.activeFlowDrawer!!)
        }

        if (ReStudioStore.isDisasmPseudoMode) {
            val pVa = cached.flow?.startVa?.takeIf { it != 0L } ?: cached.startVa
            val pName = cached.flow?.funcName ?: ReTsvParser.formatHex(pVa)
            loadPseudo(pVa, pName)
        } else {
            updateStatus(Tab.DISASM, cached.rows.size)
            b.tvEmptyState.visibility = if (cached.rows.isEmpty()) View.VISIBLE else View.GONE
            if (cached.rows.isEmpty()) {
                b.tvEmptyState.text = "No mapped instructions at ${ReTsvParser.formatHex(cached.startVa)}"
            }
        }
        updateNavButtons()

        val flowStart = cached.flow?.startVa ?: 0L
        if (cached.flow != null && flowStart != 0L && !callersReady) {
            worker.execute {
                val callers = activeSession.findXrefsTo(flowStart).items
                mainHandler.post {
                    if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession) return@post
                    ReStudioStore.flowCache.getOrPut(flowStart) { CachedFlowBundle(cached.flow, callers) }.callers = callers
                    cached.callers = callers
                    cached.callersLoaded = true
                    if (getQueryGeneration() == genSnapshot) {
                        ReStudioStore.currentCallers = callers
                        b.btnFlowCallers.text = fragment.getString(R.string.re_flow_callers, callers.size)
                        if (ReStudioStore.activeFlowDrawer == FlowKind.CALLERS) {
                            populateDrawer(FlowKind.CALLERS)
                        }
                    }
                }
            }
        }
    }

    fun findCachedFlowContaining(va: Long): CachedFlowBundle? {
        for (bundle in ReStudioStore.flowCache.values) {
            val f = bundle.flow
            if (f.endVa > f.startVa && va in f.startVa until f.endVa) {
                return bundle
            }
            if (f.startVa == va) {
                return bundle
            }
        }
        return null
    }

    fun loadDisasmInitial(startVa: Long, highlightVa: Long, genSnapshot: Int) {
        val b = getBinding() ?: return
        val activeSession = getSession() ?: return
        val scopeSnapshot = ReStudioStore.disasmScopeFunc
        val existingBundle = findCachedFlowContaining(startVa)
        setLoading(true)
        setIsFetchingMore(true)
        worker.execute {
            val window = activeSession.disasmWindow(startVa, DISASM_CHUNK_INSNS)
            val flow = existingBundle?.flow ?: activeSession.inspectFunction(startVa)
            val flowStart = flow?.startVa ?: 0L
            val cachedCallersList = existingBundle?.callers ?: if (flowStart != 0L) ReStudioStore.flowCache[flowStart]?.callers else null
            val callersReady = cachedCallersList != null
            val initialCallers = cachedCallersList ?: emptyList()

            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession) return@post
                if (flow != null && flowStart != 0L) {
                    val b = ReStudioStore.flowCache[flowStart]
                    if (b == null) {
                        ReStudioStore.flowCache[flowStart] = CachedFlowBundle(flow, cachedCallersList)
                    } else if (b.callers == null && cachedCallersList != null) {
                        b.callers = cachedCallersList
                    }
                }

                val scopedEnd = if (
                    scopeSnapshot && flow != null && flow.endVa > flow.startVa &&
                    startVa in flow.startVa until flow.endVa
                ) {
                    flow.endVa
                } else {
                    0L
                }
                val rows = if (scopedEnd != 0L) {
                    window.items.filter { it.va in flow!!.startVa until scopedEnd }
                } else {
                    window.items
                }
                val moreAvailable = if (scopedEnd != 0L) {
                    val last = rows.lastOrNull()
                    if (last != null) {
                        val lastLen = last.rawBytesHex.split(' ').count { it.isNotEmpty() }.coerceIn(1, 16).toLong()
                        rows.size >= DISASM_CHUNK_INSNS && (last.va + lastLen) < scopedEnd
                    } else {
                        false
                    }
                } else {
                    rows.size >= DISASM_CHUNK_INSNS
                }

                val spotCache = DisasmSpotCache(
                    startVa = startVa,
                    scopeFunc = scopeSnapshot,
                    rows = ArrayList(rows),
                    hasMoreDisasm = moreAvailable,
                    flow = flow,
                    callers = initialCallers,
                    callersLoaded = callersReady,
                    highlightVa = highlightVa,
                )
                ReStudioStore.disasmCache[DisasmCacheKey(startVa, scopeSnapshot)] = spotCache

                if (getQueryGeneration() != genSnapshot) return@post

                setLoading(false)
                setIsFetchingMore(false)
                ReStudioStore.currentFlow = flow
                ReStudioStore.currentCallers = initialCallers
                ReStudioStore.hasMoreDisasm = moreAvailable
                getDisasmAdapter().submitWindow(rows, highlightVa)
                if (!ReStudioStore.isDisasmPseudoMode) {
                    b.rvContent.scrollToPosition(0)
                }

                val funcTitle = flow?.let {
                    "${it.funcName}  (${it.startVaHex}..${it.endVaHex})"
                } ?: ReTsvParser.formatHex(startVa)
                b.tvDisasmFuncTitle.text = funcTitle

                val calleeCount = flow?.calleesCount ?: 0
                val dataCount = flow?.dataRefsCount ?: 0
                b.btnFlowCallers.text = if (flow == null) {
                    fragment.getString(R.string.re_flow_callers, 0)
                } else if (callersReady) {
                    fragment.getString(R.string.re_flow_callers, initialCallers.size)
                } else {
                    fragment.getString(R.string.re_flow_callers_loading)
                }
                b.btnFlowCallees.text = fragment.getString(R.string.re_flow_callees, calleeCount)
                b.btnFlowData.text = fragment.getString(R.string.re_flow_data, dataCount)

                if (ReStudioStore.activeFlowDrawer != null) {
                    populateDrawer(ReStudioStore.activeFlowDrawer!!)
                }

                if (ReStudioStore.isDisasmPseudoMode) {
                    val pVa = flow?.startVa?.takeIf { it != 0L } ?: startVa
                    val pName = flow?.funcName ?: ReTsvParser.formatHex(pVa)
                    loadPseudo(pVa, pName)
                } else {
                    updateStatus(Tab.DISASM, rows.size)
                    b.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                    if (rows.isEmpty()) {
                        b.tvEmptyState.text = "No mapped instructions at ${ReTsvParser.formatHex(startVa)}"
                    }
                }
                updateNavButtons()
            }

            if (flow != null && flowStart != 0L && !callersReady) {
                val callers = activeSession.findXrefsTo(flowStart).items
                mainHandler.post {
                    if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession) return@post
                    ReStudioStore.flowCache.getOrPut(flowStart) { CachedFlowBundle(flow, callers) }.callers = callers
                    ReStudioStore.disasmCache[DisasmCacheKey(startVa, scopeSnapshot)]?.let {
                        it.callers = callers
                        it.callersLoaded = true
                    }
                    if (getQueryGeneration() != genSnapshot) return@post
                    ReStudioStore.currentCallers = callers
                    b.btnFlowCallers.text = fragment.getString(R.string.re_flow_callers, callers.size)
                    if (ReStudioStore.activeFlowDrawer == FlowKind.CALLERS) {
                        populateDrawer(FlowKind.CALLERS)
                    }
                }
            }
        }
    }

    fun loadMoreDisasmChunk() {
        val b = getBinding() ?: return
        val activeSession = getSession() ?: return
        val last = getDisasmAdapter().lastRow() ?: return
        val insnBytes = last.rawBytesHex.split(' ').count { it.isNotEmpty() }.coerceIn(1, 16).toLong()
        val nextVa = last.va + insnBytes
        val flow = ReStudioStore.currentFlow
        val scopeSnapshot = ReStudioStore.disasmScopeFunc
        val startSnapshot = ReStudioStore.disasmStartVa
        val scopedEnd = if (
            scopeSnapshot && flow != null && flow.endVa > flow.startVa &&
            startSnapshot in flow.startVa until flow.endVa
        ) {
            flow.endVa
        } else {
            0L
        }
        if (scopedEnd != 0L && nextVa >= scopedEnd) {
            ReStudioStore.hasMoreDisasm = false
            ReStudioStore.disasmCache[DisasmCacheKey(startSnapshot, scopeSnapshot)]?.hasMoreDisasm = false
            return
        }
        val genSnapshot = getQueryGeneration()
        setIsFetchingMore(true)

        worker.execute {
            val window = activeSession.disasmWindow(nextVa, DISASM_CHUNK_INSNS)
            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession || getQueryGeneration() != genSnapshot) return@post
                setIsFetchingMore(false)
                val moreRows = if (scopedEnd != 0L) {
                    window.items.filter { it.va in flow!!.startVa until scopedEnd }
                } else {
                    window.items
                }
                ReStudioStore.hasMoreDisasm = if (scopedEnd != 0L) {
                    val tail = moreRows.lastOrNull()
                    if (tail != null) {
                        val tailLen = tail.rawBytesHex.split(' ').count { it.isNotEmpty() }.coerceIn(1, 16).toLong()
                        moreRows.size >= DISASM_CHUNK_INSNS && (tail.va + tailLen) < scopedEnd
                    } else {
                        false
                    }
                } else {
                    moreRows.size >= DISASM_CHUNK_INSNS
                }
                if (moreRows.isNotEmpty()) {
                    getDisasmAdapter().appendWindow(moreRows)
                }
                ReStudioStore.disasmCache[DisasmCacheKey(startSnapshot, scopeSnapshot)]?.let { cached ->
                    cached.rows.addAll(moreRows)
                    cached.hasMoreDisasm = ReStudioStore.hasMoreDisasm
                }
            }
        }
    }

}
