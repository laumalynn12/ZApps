package com.zapp.app.re

import android.view.View
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding

/** Tab switching, tab chrome (headers/filters/adapters), and scroll-state save/restore. */
class TabChromeController(
    private val fragment: Fragment,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val getSession: () -> ReSession?,
    private val getListAdapter: () -> ReRowListAdapter,
    private val getDisasmAdapter: () -> ReDisasmAdapter,
    private val getPseudoAdapter: () -> PseudoAdapter,
    private val getQueryGeneration: () -> Int,
    private val getUpdatingSearchText: () -> Boolean,
    private val setUpdatingSearchText: (Boolean) -> Unit,
    private val setIsFetchingMore: (Boolean) -> Unit,
    private val getSearchQuery: (Tab) -> String,
    private val getTabFilter: (Tab) -> Int,
    private val getSummary: () -> LibrarySummary?,
    private val refreshTabCb: () -> Unit,
    private val restoreDisasmCb: (startVa: Long, highlightVa: Long, gen: Int, restoreCachedScroll: Boolean) -> Unit,
    private val renderEmpty: () -> Unit,
    private val updateStatus: (Tab, Int) -> Unit,
    private val invalidateCache: (Tab) -> Unit,
    private val copyCb: (text: String, label: String) -> Unit,
    private val hideKeyboard: () -> Unit,
    private val removeSearchCallbacks: () -> Unit,
    private val incQueryGeneration: () -> Unit,
    private val setLoading: (Boolean) -> Unit,
) {
    fun switchTab(tab: Tab) {
        hideKeyboard()
        if (ReStudioStore.currentTab == tab) return
        removeSearchCallbacks()
        saveActiveTabScrollState()
        incQueryGeneration()
        setIsFetchingMore(false)
        setLoading(false)
        ReStudioStore.currentTab = tab
        syncSearchInputForTab(tab)
        applyTabChrome()
        restoreOrRefreshActiveTab()
    }

    fun syncSearchInputForTab(tab: Tab) {
        val b = getBinding() ?: return
        val q = ReStudioStore.tabQueries[tab].orEmpty()
        setUpdatingSearchText(true)
        if (b.etSearch.text?.toString().orEmpty() != q) {
            b.etSearch.setText(q)
            b.etSearch.setSelection(q.length)
        }
        b.btnClearSearch.visibility = if (q.isEmpty()) View.GONE else View.VISIBLE
        setUpdatingSearchText(false)
    }

    fun captureContentScroll(): Pair<Int, Int> {
        val lm = getBinding()?.rvContent?.layoutManager as? LinearLayoutManager ?: return 0 to 0
        val pos = lm.findFirstVisibleItemPosition()
        if (pos == RecyclerView.NO_POSITION) return 0 to 0
        val top = lm.findViewByPosition(pos)?.top ?: 0
        return pos to top
    }

    fun restoreContentScroll(pos: Int, topOffset: Int) {
        val b = getBinding() ?: return
        val lm = b.rvContent.layoutManager as? LinearLayoutManager ?: return
        val clamped = pos.coerceAtLeast(0)
        b.rvContent.post {
            if (getBinding() == null) return@post
            lm.scrollToPositionWithOffset(clamped, topOffset)
        }
    }

    fun saveActiveTabScrollState() {
        val (pos, top) = captureContentScroll()
        if (ReStudioStore.currentTab == Tab.DISASM) {
            val key = DisasmCacheKey(ReStudioStore.disasmStartVa, ReStudioStore.disasmScopeFunc)
            ReStudioStore.disasmCache[key]?.let {
                it.scrollPos = pos
                it.scrollOffset = top
            }
        } else {
            ReStudioStore.tabListCache[ReStudioStore.currentTab]?.let {
                it.scrollPos = pos
                it.scrollOffset = top
            }
        }
    }

    fun restoreOrRefreshActiveTab() {
        val b = getBinding() ?: return
        val activeSession = getSession()
        if (activeSession == null || !activeSession.isOpen) {
            renderEmpty()
            return
        }

        if (ReStudioStore.currentTab == Tab.DISASM) {
            val target = if (ReStudioStore.disasmStartVa != 0L) ReStudioStore.disasmStartVa else (getSummary()?.entryVa ?: 0L)
            ReStudioStore.disasmStartVa = target
            restoreDisasmCb(target, ReStudioStore.disasmHighlightVa, getQueryGeneration(), true)
            return
        }

        val cached = if (ReStudioStore.currentTab == Tab.XREFS) {
            ReStudioStore.xrefHistoryCache[ReStudioStore.xrefTargetVa]?.also { ReStudioStore.tabListCache[Tab.XREFS] = it }
        } else {
            ReStudioStore.tabListCache[ReStudioStore.currentTab]?.takeIf {
                it.query == getSearchQuery(ReStudioStore.currentTab) && it.filter == getTabFilter(ReStudioStore.currentTab)
            }
        }

        if (cached != null) {
            ReStudioStore.loadedCount = cached.ReStudioStore.loadedCount
            ReStudioStore.totalCount = cached.ReStudioStore.totalCount
            setIsFetchingMore(false)
            getListAdapter().submitList(cached.rows)
            restoreContentScroll(cached.scrollPos, cached.scrollOffset)

            if (ReStudioStore.currentTab == Tab.XREFS) {
                b.tvXrefTarget.text = "Xrefs to ${cached.xrefTargetLabel} (${ReTsvParser.formatHex(cached.ReStudioStore.xrefTargetVa)})"
                b.btnJumpXrefTarget.visibility = if (cached.ReStudioStore.xrefTargetVa != 0L) View.VISIBLE else View.GONE
            }

            updateStatus(ReStudioStore.currentTab, cached.ReStudioStore.totalCount)
            b.tvEmptyState.visibility = if (cached.rows.isEmpty()) View.VISIBLE else View.GONE
            if (cached.rows.isEmpty()) {
                b.tvEmptyState.text = cached.emptyText
            }
            return
        }

        refreshTabCb()
    }

    fun applyTabChrome() {
        val b = getBinding() ?: return
        val ctx = fragment.context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)

        val tabs = listOf(
            b.btnTabSections to Tab.SECTIONS,
            b.btnTabStrings to Tab.STRINGS,
            b.btnTabFunctions to Tab.FUNCTIONS,
            b.btnTabSymbols to Tab.SYMBOLS,
            b.btnTabXrefs to Tab.XREFS,
            b.btnTabDisasm to Tab.DISASM,
        )
        for ((btn, t) in tabs) {
            val active = t == ReStudioStore.currentTab
            btn.setBackgroundResource(if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
            btn.setTextColor(if (active) teal else muted)
        }

        val showSearch = ReStudioStore.currentTab == Tab.STRINGS || ReStudioStore.currentTab == Tab.FUNCTIONS || ReStudioStore.currentTab == Tab.SYMBOLS
        b.rowSearch.visibility = if (showSearch) View.VISIBLE else View.GONE
        b.rowFilters.visibility =
            if (ReStudioStore.currentTab == Tab.FUNCTIONS || ReStudioStore.currentTab == Tab.SYMBOLS) View.VISIBLE else View.GONE
        b.rowXrefHeader.visibility = if (ReStudioStore.currentTab == Tab.XREFS) View.VISIBLE else View.GONE
        b.panelDisasmHeader.visibility = if (ReStudioStore.currentTab == Tab.DISASM) View.VISIBLE else View.GONE
        b.panelPseudoHeader.visibility =
            if (ReStudioStore.currentTab == Tab.DISASM && ReStudioStore.isDisasmPseudoMode) View.VISIBLE else View.GONE

        val magenta = ContextCompat.getColor(ctx, R.color.magenta)
        b.btnFlowPseudo.setBackgroundResource(
            if (ReStudioStore.isDisasmPseudoMode) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
        )
        b.btnFlowPseudo.setTextColor(if (ReStudioStore.isDisasmPseudoMode) teal else magenta)

        b.etSearch.hint = when (ReStudioStore.currentTab) {
            Tab.STRINGS -> getString(R.string.re_search_strings)
            Tab.FUNCTIONS -> getString(R.string.re_search_functions)
            Tab.SYMBOLS -> getString(R.string.re_search_symbols)
            else -> ""
        }

        updateFilterButtons()
        updateDisasmScopeUi()

        val targetAdapter = if (ReStudioStore.currentTab == Tab.DISASM) {
            if (ReStudioStore.isDisasmPseudoMode) getPseudoAdapter() else getDisasmAdapter()
        } else {
            getListAdapter()
        }
        if (b.rvContent.adapter !== targetAdapter) {
            b.rvContent.adapter = targetAdapter
        }
    }

    fun updateFilterButtons() {
        val b = getBinding() ?: return
        val ctx = fragment.context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)

        val selected = when (ReStudioStore.currentTab) {
            Tab.FUNCTIONS -> functionFilter
            Tab.SYMBOLS -> symbolFilter
            else -> 0
        }
        val labels = when (ReStudioStore.currentTab) {
            Tab.SYMBOLS -> listOf(R.string.re_filter_all, R.string.re_filter_imports, R.string.re_filter_exports)
            else -> listOf(R.string.re_filter_all, R.string.re_filter_named, R.string.re_filter_sub)
        }
        val buttons = listOf(b.btnFilter0, b.btnFilter1, b.btnFilter2)
        buttons.forEachIndexed { idx, btn ->
            btn.setText(labels[idx])
            val active = idx == selected
            btn.setBackgroundResource(if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
            btn.setTextColor(if (active) teal else muted)
        }
    }

    fun updateDisasmScopeUi() {
        val b = getBinding() ?: return
        val ctx = fragment.context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)
        b.btnDisasmScope.setText(
            if (ReStudioStore.disasmScopeFunc) R.string.re_disasm_mode_func else R.string.re_disasm_mode_linear
        )
        b.btnDisasmScope.setBackgroundResource(
            if (ReStudioStore.disasmScopeFunc) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
        )
        b.btnDisasmScope.setTextColor(if (ReStudioStore.disasmScopeFunc) teal else muted)
    }

}
