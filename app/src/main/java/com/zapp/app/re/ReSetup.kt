package com.zapp.app.re

import android.os.Handler
import android.text.Editable
import android.view.inputmethod.EditorInfo
import android.view.KeyEvent
import android.text.TextWatcher
import android.view.View
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Listener wiring for RE Studio top controls, tabs, search, and xref/disasm bars. */
class SetupController(
    private val fragment: Fragment,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val switchTabCb: (Tab) -> Unit,
    private val toggleDrawerCb: (FlowKind) -> Unit,
    private val showGotoCb: () -> Unit,
    private val loadMoreListCb: () -> Unit,
    private val loadMoreDisasmCb: () -> Unit,
    private val invalidateCacheCb: (Tab) -> Unit,
    private val getSearchQuery: (Tab) -> String,
    private val getTabFilter: (Tab) -> Int,
    private val restoreDisasmCb: (startVa: Long, highlightVa: Long, gen: Int, restoreCachedScroll: Boolean) -> Unit,
    private val applyChromeCb: () -> Unit,
    private val updateScopeCb: () -> Unit,
    private val hideKeyboard: () -> Unit,
    private val loadPseudo: (targetVa: Long, title: String?) -> Unit,
    private val getSession: () -> ReSession?,
    private val getSearchRunnable: () -> Runnable,
    private val getQueryGeneration: () -> Int,
    private val incQueryGeneration: () -> Unit,
    private val getIsFetchingMore: () -> Boolean,
    private val supportsPagedCb: (Tab) -> Boolean,
    private val launchPicker: () -> Unit,
    private val navigateCb: (startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) -> Unit,
    private val showMcpDialog: () -> Unit,
    private val toggleMcpQuick: () -> Unit,
    private val getUpdatingSearchText: () -> Boolean,
    private val refreshTabCb: () -> Unit,
    private val updateFilterCb: () -> Unit,
    private val saveScrollCb: () -> Unit,
    private val getSummary: () -> LibrarySummary?,
    private val openXrefsCb: (va: Long, label: String) -> Unit,
) {
    fun setupInfiniteScroll(lm: LinearLayoutManager) {
        val b = getBinding() ?: return
        b.rvContent.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(recyclerView: RecyclerView, dx: Int, dy: Int) {
                if (dy <= 0 || getIsFetchingMore()) return
                val totalVisible = lm.itemCount
                val lastVisible = lm.findLastVisibleItemPosition()
                if (totalVisible == 0 || lastVisible < totalVisible - SCROLL_PREFETCH_THRESHOLD) return

                if (ReStudioStore.currentTab == Tab.DISASM) {
                    if (ReStudioStore.hasMoreDisasm) loadMoreDisasmCb()
                } else if (supportsPagedCb(ReStudioStore.currentTab) && ReStudioStore.loadedCount < ReStudioStore.totalCount) {
                    loadMoreListCb()
                }
            }
        })
    }

    fun setupTopControls() {
        val b = getBinding() ?: return
        b.btnPickLibrary.setOnClickListener {
            launchPicker()
        }
        b.btnMcpToggle.setOnClickListener {
            showMcpDialog()
        }
        b.btnMcpToggle.setOnLongClickListener {
            toggleMcpQuick()
            true
        }
    }

    fun setupTabs() {
        val b = getBinding() ?: return
        val tabPairs = listOf(
            b.btnTabSections to Tab.SECTIONS,
            b.btnTabStrings to Tab.STRINGS,
            b.btnTabFunctions to Tab.FUNCTIONS,
            b.btnTabSymbols to Tab.SYMBOLS,
            b.btnTabXrefs to Tab.XREFS,
            b.btnTabDisasm to Tab.DISASM,
        )
        for ((btn, tab) in tabPairs) {
            btn.setOnClickListener { switchTabCb(tab) }
        }
    }

    fun setupSearchAndFilters() {
        val b = getBinding() ?: return
        b.etSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                val nextQuery = s?.toString().orEmpty()
                b.btnClearSearch.visibility = if (nextQuery.isEmpty()) View.GONE else View.VISIBLE
                if (getUpdatingSearchText()) return
                if (nextQuery == getSearchQuery(ReStudioStore.currentTab)) return
                ReStudioStore.tabQueries[ReStudioStore.currentTab] = nextQuery
                mainHandler.removeCallbacks(getSearchRunnable())
                mainHandler.postDelayed(getSearchRunnable(), 220L)
            }
        })
        b.etSearch.setOnEditorActionListener { _, actionId, event ->
            val isSubmitAction = actionId == EditorInfo.IME_ACTION_SEARCH ||
                actionId == EditorInfo.IME_ACTION_DONE ||
                actionId == EditorInfo.IME_ACTION_GO ||
                actionId == EditorInfo.IME_ACTION_SEND ||
                (actionId == EditorInfo.IME_NULL && event?.keyCode == KeyEvent.KEYCODE_ENTER)
            if (isSubmitAction || event?.keyCode == KeyEvent.KEYCODE_ENTER) {
                if (event == null || event.action == KeyEvent.ACTION_DOWN) {
                    mainHandler.removeCallbacks(getSearchRunnable())
                    val q = b.etSearch.text?.toString().orEmpty()
                    val needsRefresh = q != getSearchQuery(ReStudioStore.currentTab) || ReStudioStore.tabListCache[ReStudioStore.currentTab]?.query != q
                    if (needsRefresh) {
                        ReStudioStore.tabQueries[ReStudioStore.currentTab] = q
                        invalidateCacheCb(ReStudioStore.currentTab)
                        refreshTabCb()
                    }
                    hideKeyboard()
                }
                true
            } else {
                false
            }
        }
        b.etSearch.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_UP) {
                hideKeyboard()
                true
            } else {
                false
            }
        }
        b.btnClearSearch.setOnClickListener {
            b.etSearch.setText("")
        }

        val selectFilter = { idx: Int ->
            val changed = when (ReStudioStore.currentTab) {
                Tab.FUNCTIONS -> (ReStudioStore.functionFilter != idx).also { ReStudioStore.functionFilter = idx }
                Tab.SYMBOLS -> (ReStudioStore.symbolFilter != idx).also { ReStudioStore.symbolFilter = idx }
                else -> false
            }
            if (changed) {
                updateFilterCb()
                invalidateCacheCb(ReStudioStore.currentTab)
                refreshTabCb()
            }
        }
        b.btnFilter0.setOnClickListener { selectFilter(0) }
        b.btnFilter1.setOnClickListener { selectFilter(1) }
        b.btnFilter2.setOnClickListener { selectFilter(2) }
    }

    fun setupXrefAndDisasmBars() {
        val b = getBinding() ?: return
        b.btnJumpXrefTarget.setOnClickListener {
            if (ReStudioStore.xrefTargetVa != 0L) {
                navigateCb(ReStudioStore.xrefTargetVa, ReStudioStore.xrefTargetVa, ReStudioStore.xrefTargetLabel, true)
            }
        }
        b.btnNavBack.setOnClickListener {
            if (ReStudioStore.navIndex > 0) {
                ReStudioStore.navIndex--
                val spot = ReStudioStore.navHistory[ReStudioStore.navIndex]
                navigateCb(spot.va, spot.highlightVa, spot.label, false)
            }
        }
        b.btnNavForward.setOnClickListener {
            if (ReStudioStore.navIndex + 1 < ReStudioStore.navHistory.size) {
                ReStudioStore.navIndex++
                val spot = ReStudioStore.navHistory[ReStudioStore.navIndex]
                navigateCb(spot.va, spot.highlightVa, spot.label, false)
            }
        }
        b.btnGotoVa.setOnClickListener { showGotoCb() }
        b.btnDisasmScope.setOnClickListener {
            saveScrollCb()
            if (ReStudioStore.isDisasmPseudoMode) {
                ReStudioStore.isDisasmPseudoMode = false
                applyChromeCb()
            } else {
                ReStudioStore.disasmScopeFunc = !ReStudioStore.disasmScopeFunc
                updateScopeCb()
            }
            if (ReStudioStore.currentTab == Tab.DISASM && ReStudioStore.disasmStartVa != 0L) {
                incQueryGeneration()
                restoreDisasmCb(ReStudioStore.disasmStartVa, ReStudioStore.disasmHighlightVa, getQueryGeneration(), false)
            }
        }

        b.btnFlowCallers.setOnClickListener { toggleDrawerCb(FlowKind.CALLERS) }
        b.btnFlowCallees.setOnClickListener { toggleDrawerCb(FlowKind.CALLEES) }
        b.btnFlowData.setOnClickListener { toggleDrawerCb(FlowKind.DATA_REFS) }
        b.btnFlowCfg.setOnClickListener { toggleDrawerCb(FlowKind.CFG_BLOCKS) }
        b.btnFlowDeep.setOnClickListener { toggleDrawerCb(FlowKind.DEEP_CALLS) }
        b.btnFlowPseudo.setOnClickListener {
            if (getSession() == null) return@setOnClickListener
            saveScrollCb()
            ReStudioStore.isDisasmPseudoMode = !ReStudioStore.isDisasmPseudoMode
            applyChromeCb()
            if (ReStudioStore.isDisasmPseudoMode) {
                val target = ReStudioStore.currentFlow?.startVa?.takeIf { it != 0L }
                    ?: ReStudioStore.disasmStartVa.takeIf { it != 0L }
                    ?: (getSummary()?.entryVa ?: 0L)
                val title = ReStudioStore.currentFlow?.funcName ?: ReTsvParser.formatHex(target)
                loadPseudo(target, title)
            } else {
                val target = ReStudioStore.disasmStartVa.takeIf { it != 0L } ?: (getSummary()?.entryVa ?: 0L)
                restoreDisasmCb(target, ReStudioStore.disasmHighlightVa, getQueryGeneration(), true)
            }
        }
        b.btnFlowAllXrefs.setOnClickListener {
            val target = ReStudioStore.currentFlow?.startVa?.takeIf { it != 0L } ?: ReStudioStore.disasmStartVa
            val name = ReStudioStore.currentFlow?.funcName ?: ReTsvParser.formatHex(target)
            openXrefsCb(target, name)
        }
        b.btnCloseFlowDrawer.setOnClickListener {
            ReStudioStore.activeFlowDrawer = null
            b.flowDrawer.visibility = View.GONE
        }
    }

}
