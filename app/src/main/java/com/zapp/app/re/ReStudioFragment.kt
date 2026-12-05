package com.zapp.app.re

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.Executors

/**
 * RE Studio: fast mmap-backed mini radare2 / Ghidra browser & disassembler.
 * Keeps heavy scanning inside native Rust (r2sr in libTools.so) and renders windowed pages.
 */
class ReStudioFragment : Fragment() {

    private enum class Tab { SECTIONS, STRINGS, FUNCTIONS, SYMBOLS, XREFS, DISASM }
    private enum class FlowKind { CALLERS, CALLEES, DATA_REFS }

    private data class NavSpot(val va: Long, val highlightVa: Long, val label: String)

    private var _binding: FragmentReStudioBinding? = null
    private val binding get() = _binding!!

    private val worker = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    private var session: ReSession? = null
    private var summary: LibrarySummary? = null

    private var currentTab = Tab.SECTIONS
    private var functionFilter = 0
    private var symbolFilter = 0
    private var searchQuery = ""
    private var pageOffset = 0
    private var lastTotalCount = 0

    // Xref state
    private var xrefTargetVa = 0L
    private var xrefTargetLabel = ""

    // Disassembly & full flow state
    private var disasmStartVa = 0L
    private var disasmHighlightVa = 0L
    private var disasmLastNextVa = 0L
    private val disasmPageHistory = ArrayDeque<Long>()
    private var currentFlow: FunctionFlowInfo? = null
    private var currentCallers: List<XrefItem> = emptyList()
    private var activeFlowDrawer: FlowKind? = null

    // Back / Forward VA navigation stack
    private val navHistory = ArrayList<NavSpot>()
    private var navIndex = -1

    private val listAdapter = ReRowListAdapter(
        onClick = { row -> handleListRowClick(row) },
        onLongClick = { row -> showRowContextActions(row) },
    )
    private val flowAdapter = ReRowListAdapter(
        onClick = { row -> handleFlowRowClick(row) },
        onLongClick = { row -> showRowContextActions(row) },
    )
    private val disasmAdapter = ReDisasmAdapter(
        onClick = { row -> handleDisasmRowClick(row) },
        onLongClick = { row -> showDisasmContextActions(row) },
    )

    private val searchRunnable = Runnable {
        pageOffset = 0
        refreshActiveTab()
    }

    private val pickFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onBinaryUriPicked(uri)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?,
    ): View {
        _binding = FragmentReStudioBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        binding.rvContent.layoutManager = LinearLayoutManager(requireContext())
        binding.rvFlowItems.layoutManager = LinearLayoutManager(requireContext())
        binding.rvFlowItems.adapter = flowAdapter

        setupTopControls()
        setupTabs()
        setupSearchAndFilters()
        setupXrefAndDisasmBars()
        applyTabChrome()
        renderEmptyState()
    }

    override fun onDestroyView() {
        mainHandler.removeCallbacks(searchRunnable)
        super.onDestroyView()
        _binding = null
    }

    override fun onDestroy() {
        super.onDestroy()
        worker.execute { session?.close(); session = null }
        worker.shutdown()
    }

    private fun setupTopControls() {
        binding.btnPickLibrary.setOnClickListener {
            pickFileLauncher.launch(arrayOf("*/*"))
        }

        binding.btnPrevPage.setOnClickListener {
            if (currentTab == Tab.DISASM) {
                if (disasmPageHistory.isNotEmpty()) {
                    disasmStartVa = disasmPageHistory.removeLast()
                    loadDisasmWindow(disasmStartVa, disasmHighlightVa, inspectFunc = false)
                } else if (disasmStartVa > 0L) {
                    val stepBack = if (summary?.bits == 32) 128L * 4L else 128L * 4L
                    disasmStartVa = (disasmStartVa - stepBack).coerceAtLeast(0L)
                    loadDisasmWindow(disasmStartVa, disasmHighlightVa, inspectFunc = false)
                }
            } else if (pageOffset > 0) {
                pageOffset = (pageOffset - PAGE_SIZE).coerceAtLeast(0)
                refreshActiveTab()
            }
        }

        binding.btnNextPage.setOnClickListener {
            if (currentTab == Tab.DISASM) {
                if (disasmLastNextVa > disasmStartVa) {
                    disasmPageHistory.addLast(disasmStartVa)
                    disasmStartVa = disasmLastNextVa
                    loadDisasmWindow(disasmStartVa, 0L, inspectFunc = false)
                }
            } else if (pageOffset + PAGE_SIZE < lastTotalCount) {
                pageOffset += PAGE_SIZE
                refreshActiveTab()
            }
        }
    }

    private fun setupTabs() {
        val tabPairs = listOf(
            binding.btnTabSections to Tab.SECTIONS,
            binding.btnTabStrings to Tab.STRINGS,
            binding.btnTabFunctions to Tab.FUNCTIONS,
            binding.btnTabSymbols to Tab.SYMBOLS,
            binding.btnTabXrefs to Tab.XREFS,
            binding.btnTabDisasm to Tab.DISASM,
        )
        for ((btn, tab) in tabPairs) {
            btn.setOnClickListener { switchTab(tab) }
        }
    }

    private fun setupSearchAndFilters() {
        binding.etSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                searchQuery = s?.toString().orEmpty()
                binding.btnClearSearch.visibility = if (searchQuery.isEmpty()) View.GONE else View.VISIBLE
                mainHandler.removeCallbacks(searchRunnable)
                mainHandler.postDelayed(searchRunnable, 220L)
            }
        })
        binding.etSearch.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                mainHandler.removeCallbacks(searchRunnable)
                pageOffset = 0
                refreshActiveTab()
                true
            } else false
        }
        binding.btnClearSearch.setOnClickListener {
            binding.etSearch.setText("")
        }

        val selectFilter = { idx: Int ->
            when (currentTab) {
                Tab.FUNCTIONS -> functionFilter = idx
                Tab.SYMBOLS -> symbolFilter = idx
                else -> Unit
            }
            pageOffset = 0
            updateFilterButtons()
            refreshActiveTab()
        }
        binding.btnFilter0.setOnClickListener { selectFilter(0) }
        binding.btnFilter1.setOnClickListener { selectFilter(1) }
        binding.btnFilter2.setOnClickListener { selectFilter(2) }
    }

    private fun setupXrefAndDisasmBars() {
        binding.btnJumpXrefTarget.setOnClickListener {
            if (xrefTargetVa != 0L) {
                navigateToDisasm(xrefTargetVa, xrefTargetVa, xrefTargetLabel, pushHistory = true)
            }
        }
        binding.btnNavBack.setOnClickListener {
            if (navIndex > 0) {
                navIndex--
                val spot = navHistory[navIndex]
                navigateToDisasm(spot.va, spot.highlightVa, spot.label, pushHistory = false)
            }
        }
        binding.btnNavForward.setOnClickListener {
            if (navIndex + 1 < navHistory.size) {
                navIndex++
                val spot = navHistory[navIndex]
                navigateToDisasm(spot.va, spot.highlightVa, spot.label, pushHistory = false)
            }
        }
        binding.btnGotoVa.setOnClickListener { showGotoDialog() }

        binding.btnFlowCallers.setOnClickListener { toggleFlowDrawer(FlowKind.CALLERS) }
        binding.btnFlowCallees.setOnClickListener { toggleFlowDrawer(FlowKind.CALLEES) }
        binding.btnFlowData.setOnClickListener { toggleFlowDrawer(FlowKind.DATA_REFS) }
        binding.btnFlowAllXrefs.setOnClickListener {
            val target = currentFlow?.startVa?.takeIf { it != 0L } ?: disasmStartVa
            val name = currentFlow?.funcName ?: ReTsvParser.formatHex(target)
            openXrefsForTarget(target, name)
        }
        binding.btnCloseFlowDrawer.setOnClickListener {
            activeFlowDrawer = null
            binding.flowDrawer.visibility = View.GONE
        }
    }

    private fun onBinaryUriPicked(uri: android.net.Uri) {
        val ctx = context ?: return
        setLoading(true)
        binding.tvLibName.text = ReLibraryLoader.resolveFileName(ctx, uri)
        binding.tvLibSubtext.text = getString(R.string.re_loading_library)

        worker.execute {
            val inspected = ReLibraryLoader.inspectPickedUri(ctx.applicationContext, uri)
            mainHandler.post {
                if (!isAdded || _binding == null) return@post
                inspected.onSuccess { result ->
                    when (result) {
                        is ReLibraryLoader.PickInspection.ReadyElf -> {
                            openCachedElf(result.displayName, result.cachedPath)
                        }
                        is ReLibraryLoader.PickInspection.ApkWithLibs -> {
                            setLoading(false)
                            showApkSoPickerDialog(uri, result.entries)
                        }
                    }
                }.onFailure { err ->
                    setLoading(false)
                    resetLibHeaderOnError(err.message ?: "Error")
                }
            }
        }
    }

    private fun showApkSoPickerDialog(
        apkUri: android.net.Uri,
        entries: List<ReLibraryLoader.ApkSoEntry>,
    ) {
        val ctx = context ?: return
        val labels = entries.map { entry ->
            if (entry.sizeBytes > 0L) {
                "${entry.displayLabel}  (${ReTsvParser.formatCompactSize(entry.sizeBytes)})"
            } else {
                entry.displayLabel
            }
        }.toTypedArray()

        AlertDialog.Builder(ctx)
            .setTitle(R.string.re_pick_so_title)
            .setItems(labels) { _, which ->
                val chosen = entries[which]
                setLoading(true)
                binding.tvLibName.text = chosen.displayLabel
                binding.tvLibSubtext.text = getString(R.string.re_loading_library)
                worker.execute {
                    val extracted = ReLibraryLoader.extractApkEntry(ctx.applicationContext, apkUri, chosen)
                    mainHandler.post {
                        if (!isAdded || _binding == null) return@post
                        extracted.onSuccess { ready ->
                            openCachedElf(ready.displayName, ready.cachedPath)
                        }.onFailure { err ->
                            setLoading(false)
                            resetLibHeaderOnError(err.message ?: "Error")
                        }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel) { _, _ ->
                if (summary == null) {
                    binding.tvLibName.setText(R.string.re_no_library)
                    binding.tvLibSubtext.setText(R.string.re_no_library_sub)
                }
            }
            .show()
    }

    private fun openCachedElf(displayName: String, cachedPath: String) {
        setLoading(true)
        worker.execute {
            session?.close()
            session = null
            val opened = ReSession.open(displayName, cachedPath)
            val newSession = opened.getOrNull()
            val newSummary = newSession?.getSummary()

            mainHandler.post {
                if (!isAdded || _binding == null) {
                    worker.execute { newSession?.close() }
                    return@post
                }
                opened.onSuccess { sess ->
                    session = sess
                    summary = newSummary
                    resetSessionViewState()
                    updateLibInfoHeader(sess.displayName, newSummary)
                    refreshActiveTab()
                }.onFailure { err ->
                    setLoading(false)
                    resetLibHeaderOnError(err.message ?: "Unsupported ELF")
                }
            }
        }
    }

    private fun resetSessionViewState() {
        pageOffset = 0
        lastTotalCount = 0
        xrefTargetVa = 0L
        xrefTargetLabel = ""
        disasmStartVa = summary?.entryVa ?: 0L
        disasmHighlightVa = disasmStartVa
        disasmPageHistory.clear()
        currentFlow = null
        currentCallers = emptyList()
        activeFlowDrawer = null
        navHistory.clear()
        navIndex = -1
        binding.flowDrawer.visibility = View.GONE
    }

    private fun updateLibInfoHeader(displayName: String, s: LibrarySummary?) {
        binding.tvLibName.text = displayName
        if (s == null) {
            binding.tvLibSubtext.text = ""
            return
        }
        val sizeStr = ReTsvParser.formatCompactSize(s.fileSize)
        binding.tvLibSubtext.text =
            "ELF${s.bits} • ${s.arch} • ${s.strippedLabel} • $sizeStr • ${s.functionCount} fn / ${s.stringCount} str"
    }

    private fun resetLibHeaderOnError(msg: String) {
        if (summary == null) {
            binding.tvLibName.setText(R.string.re_no_library)
            binding.tvLibSubtext.setText(R.string.re_no_library_sub)
        } else {
            updateLibInfoHeader(session?.displayName ?: "", summary)
        }
        Toast.makeText(context, getString(R.string.re_pick_error, msg), Toast.LENGTH_LONG).show()
    }

    private fun switchTab(tab: Tab) {
        if (currentTab == tab) return
        currentTab = tab
        pageOffset = 0
        applyTabChrome()
        refreshActiveTab()
    }

    private fun applyTabChrome() {
        val ctx = context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)

        val tabs = listOf(
            binding.btnTabSections to Tab.SECTIONS,
            binding.btnTabStrings to Tab.STRINGS,
            binding.btnTabFunctions to Tab.FUNCTIONS,
            binding.btnTabSymbols to Tab.SYMBOLS,
            binding.btnTabXrefs to Tab.XREFS,
            binding.btnTabDisasm to Tab.DISASM,
        )
        for ((btn, t) in tabs) {
            val active = t == currentTab
            btn.setBackgroundResource(if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
            btn.setTextColor(if (active) teal else muted)
        }

        val showSearch = currentTab == Tab.STRINGS || currentTab == Tab.FUNCTIONS || currentTab == Tab.SYMBOLS
        binding.rowSearch.visibility = if (showSearch) View.VISIBLE else View.GONE
        binding.rowFilters.visibility =
            if (currentTab == Tab.FUNCTIONS || currentTab == Tab.SYMBOLS) View.VISIBLE else View.GONE
        binding.rowXrefHeader.visibility = if (currentTab == Tab.XREFS) View.VISIBLE else View.GONE
        binding.panelDisasmHeader.visibility = if (currentTab == Tab.DISASM) View.VISIBLE else View.GONE

        binding.etSearch.hint = when (currentTab) {
            Tab.STRINGS -> getString(R.string.re_search_strings)
            Tab.FUNCTIONS -> getString(R.string.re_search_functions)
            Tab.SYMBOLS -> getString(R.string.re_search_symbols)
            else -> ""
        }

        updateFilterButtons()

        binding.rvContent.adapter = if (currentTab == Tab.DISASM) disasmAdapter else listAdapter
    }

    private fun updateFilterButtons() {
        val ctx = context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)

        val selected = when (currentTab) {
            Tab.FUNCTIONS -> functionFilter
            Tab.SYMBOLS -> symbolFilter
            else -> 0
        }
        val labels = when (currentTab) {
            Tab.SYMBOLS -> listOf(R.string.re_filter_all, R.string.re_filter_imports, R.string.re_filter_exports)
            else -> listOf(R.string.re_filter_all, R.string.re_filter_named, R.string.re_filter_sub)
        }
        val buttons = listOf(binding.btnFilter0, binding.btnFilter1, binding.btnFilter2)
        buttons.forEachIndexed { idx, btn ->
            btn.setText(labels[idx])
            val active = idx == selected
            btn.setBackgroundResource(if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive)
            btn.setTextColor(if (active) teal else muted)
        }
    }

    private fun refreshActiveTab() {
        val activeSession = session
        if (activeSession == null || !activeSession.isOpen) {
            renderEmptyState()
            return
        }

        if (currentTab == Tab.DISASM) {
            val target = if (disasmStartVa != 0L) disasmStartVa else (summary?.entryVa ?: 0L)
            loadDisasmWindow(target, disasmHighlightVa, inspectFunc = true)
            return
        }

        if (currentTab == Tab.XREFS && xrefTargetVa == 0L) {
            binding.tvXrefTarget.setText(R.string.re_xrefs_empty_hint)
            binding.btnJumpXrefTarget.visibility = View.GONE
            listAdapter.submitList(emptyList())
            binding.rowPagerButtons.visibility = View.GONE
            binding.tvResultStatus.text = ""
            binding.tvEmptyState.setText(R.string.re_xrefs_empty_hint)
            binding.tvEmptyState.visibility = View.VISIBLE
            return
        }

        val tabSnapshot = currentTab
        val qSnapshot = searchQuery
        val fFilter = functionFilter
        val sFilter = symbolFilter
        val offsetSnapshot = pageOffset
        val xTargetSnapshot = xrefTargetVa

        setLoading(true)
        worker.execute {
            val rows: List<ReRowUi>
            val total: Int

            when (tabSnapshot) {
                Tab.SECTIONS -> {
                    val res = activeSession.querySections()
                    total = res.totalCount
                    rows = res.items.map { sec ->
                        val sizeStr = ReTsvParser.formatCompactSize(sec.sizeBytes)
                        val isExec = sec.permissions.contains('X')
                        ReRowUi(
                            primary = sec.name,
                            meta = "${sec.permissions} • $sizeStr${if (isExec) " • tap to disasm" else ""}",
                            rightVa = sec.vaHex,
                            rightSub = "off ${sec.fileOffsetHex}",
                            va = sec.va,
                            tag = if (isExec) TAG_EXEC_SECTION else TAG_DATA_SECTION,
                        )
                    }
                }
                Tab.STRINGS -> {
                    val res = activeSession.queryStrings(qSnapshot, offsetSnapshot, PAGE_SIZE)
                    total = res.totalCount
                    rows = res.items.map { str ->
                        ReRowUi(
                            primary = str.preview,
                            meta = str.meta,
                            rightVa = str.vaHex,
                            rightSub = "off ${str.fileOffsetHex}",
                            va = str.va,
                            tag = TAG_STRING,
                        )
                    }
                }
                Tab.FUNCTIONS -> {
                    val res = activeSession.queryFunctions(qSnapshot, fFilter, offsetSnapshot, PAGE_SIZE)
                    total = res.totalCount
                    rows = res.items.map { fn ->
                        ReRowUi(
                            primary = fn.name,
                            meta = fn.meta,
                            rightVa = fn.vaHex,
                            rightSub = "off ${fn.fileOffsetHex}",
                            va = fn.va,
                            tag = TAG_FUNCTION,
                        )
                    }
                }
                Tab.SYMBOLS -> {
                    val res = activeSession.querySymbols(qSnapshot, sFilter, offsetSnapshot, PAGE_SIZE)
                    total = res.totalCount
                    rows = res.items.map { sym ->
                        ReRowUi(
                            primary = sym.displayName,
                            meta = sym.kind,
                            rightVa = sym.vaHex,
                            rightSub = if (sym.va != 0L) "off ${sym.fileOffsetHex}" else "undef",
                            va = sym.va,
                            tag = if (sym.kind == "Export") TAG_EXPORT_SYMBOL else TAG_IMPORT_SYMBOL,
                        )
                    }
                }
                Tab.XREFS -> {
                    val res = activeSession.findXrefsTo(xTargetSnapshot)
                    total = res.totalCount
                    rows = res.items.map { xr ->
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
                }
                Tab.DISASM -> {
                    total = 0
                    rows = emptyList()
                }
            }

            mainHandler.post {
                if (!isAdded || _binding == null || currentTab != tabSnapshot) return@post
                setLoading(false)
                lastTotalCount = total
                listAdapter.submitList(rows)
                binding.rvContent.scrollToPosition(0)

                if (tabSnapshot == Tab.XREFS) {
                    binding.tvXrefTarget.text = "Xrefs to $xrefTargetLabel (${ReTsvParser.formatHex(xTargetSnapshot)})"
                    binding.btnJumpXrefTarget.visibility = View.VISIBLE
                }

                updatePagerUi(tabSnapshot, offsetSnapshot, rows.size, total)
                binding.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                if (rows.isEmpty()) {
                    binding.tvEmptyState.text = if (tabSnapshot == Tab.XREFS) {
                        "No code cross-references found for ${ReTsvParser.formatHex(xTargetSnapshot)}"
                    } else {
                        "No matching entries found."
                    }
                }
            }
        }
    }

    private fun updatePagerUi(tab: Tab, offset: Int, shownCount: Int, total: Int) {
        val paged = (tab == Tab.STRINGS || tab == Tab.FUNCTIONS || tab == Tab.SYMBOLS)
        if (!paged || total <= PAGE_SIZE) {
            binding.rowPagerButtons.visibility = View.GONE
            binding.tvResultStatus.text = when (tab) {
                Tab.SECTIONS -> "$total ELF sections • tap executable section to disassemble"
                Tab.XREFS -> "$total references (tap any site to jump to disassembly)"
                else -> "$total items"
            }
            return
        }
        val startNum = if (shownCount == 0) 0 else offset + 1
        val endNum = offset + shownCount
        val pageIdx = (offset / PAGE_SIZE) + 1
        val totalPages = ((total + PAGE_SIZE - 1) / PAGE_SIZE).coerceAtLeast(1)
        binding.tvResultStatus.text = "$startNum–$endNum of $total"
        binding.rowPagerButtons.visibility = View.VISIBLE
        binding.tvPageNum.text = "$pageIdx/$totalPages"
        binding.btnPrevPage.alpha = if (offset > 0) 1f else 0.4f
        binding.btnNextPage.alpha = if (offset + PAGE_SIZE < total) 1f else 0.4f
    }

    private fun handleListRowClick(row: ReRowUi) {
        when (row.tag) {
            TAG_EXEC_SECTION -> if (row.va != 0L) {
                navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
            }
            TAG_DATA_SECTION -> if (row.va != 0L) {
                openXrefsForTarget(row.va, row.primary)
            }
            TAG_STRING -> openXrefsForTarget(row.va, row.primary.take(40))
            TAG_FUNCTION -> navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
            TAG_EXPORT_SYMBOL -> if (row.va != 0L) {
                navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
            }
            TAG_IMPORT_SYMBOL -> if (row.va != 0L) {
                openXrefsForTarget(row.va, row.primary)
            } else {
                Toast.makeText(context, "External dynamic symbol has no local PLT stub", Toast.LENGTH_SHORT).show()
            }
            TAG_XREF -> navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
        }
    }

    private fun handleFlowRowClick(row: ReRowUi) {
        when (row.tag) {
            TAG_FLOW_CALLER, TAG_FLOW_CALLEE -> {
                if (row.va != 0L) {
                    navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
                }
            }
            TAG_FLOW_DATA -> {
                if (row.secondaryVa != 0L) {
                    openXrefsForTarget(row.secondaryVa, row.primary)
                }
            }
        }
    }

    private fun handleDisasmRowClick(row: DisasmRow) {
        if (!row.isFollowable) return
        if (row.kind == 1 || row.kind == 3) {
            val label = row.comment.ifBlank { row.targetVaHex }
            navigateToDisasm(row.targetVa, row.targetVa, label, pushHistory = true)
        } else if (row.kind == 4) {
            val label = row.comment.ifBlank { row.targetVaHex }
            openXrefsForTarget(row.targetVa, label)
        }
    }

    private fun openXrefsForTarget(targetVa: Long, label: String) {
        xrefTargetVa = targetVa
        xrefTargetLabel = label
        currentTab = Tab.XREFS
        pageOffset = 0
        applyTabChrome()
        refreshActiveTab()
    }

    private fun navigateToDisasm(startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) {
        if (startVa == 0L) return
        if (pushHistory) {
            while (navHistory.size > navIndex + 1) {
                navHistory.removeAt(navHistory.lastIndex)
            }
            val top = navHistory.lastOrNull()
            if (top == null || top.va != startVa || top.highlightVa != highlightVa) {
                navHistory.add(NavSpot(startVa, highlightVa, label))
                navIndex = navHistory.lastIndex
            }
            disasmPageHistory.clear()
        }
        disasmStartVa = startVa
        disasmHighlightVa = highlightVa
        currentTab = Tab.DISASM
        applyTabChrome()
        updateNavButtonsUi()
        loadDisasmWindow(startVa, highlightVa, inspectFunc = true)
    }

    private fun loadDisasmWindow(startVa: Long, highlightVa: Long, inspectFunc: Boolean) {
        val activeSession = session ?: return
        setLoading(true)
        worker.execute {
            val window = activeSession.disasmWindow(startVa, DISASM_WINDOW_INSNS)
            val flow = if (inspectFunc) activeSession.inspectFunction(startVa) else currentFlow
            val callers = if (inspectFunc && flow != null) {
                activeSession.findXrefsTo(flow.startVa).items
            } else {
                currentCallers
            }

            mainHandler.post {
                if (!isAdded || _binding == null || currentTab != Tab.DISASM) return@post
                setLoading(false)
                currentFlow = flow
                currentCallers = callers

                val rows = window.items
                disasmLastNextVa = rows.lastOrNull()?.let { it.va + 4L } ?: 0L
                disasmAdapter.submitWindow(rows, highlightVa)
                binding.rvContent.scrollToPosition(0)

                val funcTitle = flow?.let {
                    "${it.funcName}  (${it.startVaHex}..${it.endVaHex})"
                } ?: ReTsvParser.formatHex(startVa)
                binding.tvDisasmFuncTitle.text = funcTitle

                val callerCount = flow?.callersCount ?: callers.size
                val calleeCount = flow?.calleesCount ?: 0
                val dataCount = flow?.dataRefsCount ?: 0
                binding.btnFlowCallers.text = getString(R.string.re_flow_callers, callerCount)
                binding.btnFlowCallees.text = getString(R.string.re_flow_callees, calleeCount)
                binding.btnFlowData.text = getString(R.string.re_flow_data, dataCount)

                if (activeFlowDrawer != null) {
                    populateFlowDrawer(activeFlowDrawer!!)
                }

                binding.rowPagerButtons.visibility = View.VISIBLE
                binding.tvPageNum.text = ReTsvParser.formatHex(startVa)
                binding.tvResultStatus.text = "${rows.size} insns • tap call/branch/data to follow"
                binding.btnPrevPage.alpha = if (disasmPageHistory.isNotEmpty() || startVa > 0L) 1f else 0.4f
                binding.btnNextPage.alpha = if (rows.size >= DISASM_WINDOW_INSNS) 1f else 0.4f
                binding.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                if (rows.isEmpty()) {
                    binding.tvEmptyState.text = "No mapped instructions at ${ReTsvParser.formatHex(startVa)}"
                }
                updateNavButtonsUi()
            }
        }
    }

    private fun toggleFlowDrawer(kind: FlowKind) {
        if (activeFlowDrawer == kind && binding.flowDrawer.visibility == View.VISIBLE) {
            activeFlowDrawer = null
            binding.flowDrawer.visibility = View.GONE
            return
        }
        activeFlowDrawer = kind
        populateFlowDrawer(kind)
    }

    private fun populateFlowDrawer(kind: FlowKind) {
        val flow = currentFlow
        val rows = when (kind) {
            FlowKind.CALLERS -> {
                binding.tvFlowDrawerTitle.text = "Called By (${currentCallers.size} shown)"
                currentCallers.map { xr ->
                    ReRowUi(
                        primary = xr.label,
                        meta = xr.kindAndOp,
                        rightVa = xr.siteVaHex,
                        rightSub = "caller",
                        va = xr.siteVa,
                        tag = TAG_FLOW_CALLER,
                    )
                }
            }
            FlowKind.CALLEES -> {
                val list = flow?.callees.orEmpty()
                binding.tvFlowDrawerTitle.text = "Calls To (${list.size})"
                list.map { c ->
                    ReRowUi(
                        primary = c.label,
                        meta = "${c.op} @ ${c.siteVaHex}",
                        rightVa = c.targetVaHex,
                        rightSub = "callee",
                        va = c.targetVa,
                        tag = TAG_FLOW_CALLEE,
                    )
                }
            }
            FlowKind.DATA_REFS -> {
                val list = flow?.dataRefs.orEmpty()
                binding.tvFlowDrawerTitle.text = "Data & String Refs (${list.size})"
                list.map { d ->
                    ReRowUi(
                        primary = d.label,
                        meta = "${d.op} @ ${d.siteVaHex}",
                        rightVa = d.targetVaHex,
                        rightSub = "data xrefs",
                        va = d.siteVa,
                        secondaryVa = d.targetVa,
                        tag = TAG_FLOW_DATA,
                    )
                }
            }
        }
        flowAdapter.submitList(rows)
        binding.flowDrawer.visibility = View.VISIBLE
    }

    private fun updateNavButtonsUi() {
        binding.btnNavBack.alpha = if (navIndex > 0) 1f else 0.35f
        binding.btnNavForward.alpha = if (navIndex + 1 < navHistory.size) 1f else 0.35f
    }

    private fun showGotoDialog() {
        val ctx = context ?: return
        val input = EditText(ctx).apply {
            hint = getString(R.string.re_goto_hint)
            setText(ReTsvParser.formatHex(disasmStartVa))
            setSelection(text.length)
            setSingleLine(true)
        }
        AlertDialog.Builder(ctx)
            .setTitle(R.string.re_goto_va)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val raw = input.text.toString().trim()
                val activeSession = session ?: return@setPositiveButton
                if (raw.startsWith("file:", ignoreCase = true) || raw.startsWith("+")) {
                    val hexPart = raw.removePrefix("file:").removePrefix("FILE:").removePrefix("+")
                    val off = ReTsvParser.parseHexAddress(hexPart)
                    if (off == null) {
                        Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                        return@setPositiveButton
                    }
                    worker.execute {
                        val mappedVa = activeSession.offsetToVa(off)
                        mainHandler.post {
                            if (!isAdded) return@post
                            if (mappedVa == null) {
                                Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                            } else {
                                navigateToDisasm(mappedVa, mappedVa, ReTsvParser.formatHex(mappedVa), true)
                            }
                        }
                    }
                } else {
                    val va = ReTsvParser.parseHexAddress(raw)
                    if (va == null) {
                        Toast.makeText(ctx, R.string.re_invalid_address, Toast.LENGTH_SHORT).show()
                    } else {
                        navigateToDisasm(va, va, ReTsvParser.formatHex(va), true)
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun showRowContextActions(row: ReRowUi) {
        val ctx = context ?: return
        val actions = arrayOf(
            "Open in Disassembly",
            "Find Xrefs To ${row.rightVa}",
            "Copy Name / Value",
            "Copy VA (${row.rightVa})",
        )
        AlertDialog.Builder(ctx)
            .setTitle(row.primary.take(48))
            .setItems(actions) { _, which ->
                when (which) {
                    0 -> if (row.va != 0L) navigateToDisasm(row.va, row.va, row.primary, true)
                    1 -> {
                        val target = if (row.secondaryVa != 0L) row.secondaryVa else row.va
                        if (target != 0L) openXrefsForTarget(target, row.primary)
                    }
                    2 -> copyToClipboard(row.primary, "value")
                    3 -> copyToClipboard(row.rightVa, "VA")
                }
            }
            .show()
    }

    private fun showDisasmContextActions(row: DisasmRow) {
        val ctx = context ?: return
        val options = ArrayList<String>()
        if (row.targetVa != 0L) {
            options.add("Follow Target (${row.targetVaHex})")
            options.add("Find Xrefs To Target (${row.targetVaHex})")
        }
        options.add("Find Xrefs To This Instruction (${row.vaHex})")
        options.add("Copy Instruction (${row.mnemonic} ${row.operands})")
        options.add("Copy VA (${row.vaHex})")
        options.add("Copy File Offset (${row.fileOffsetHex})")

        AlertDialog.Builder(ctx)
            .setTitle("${row.vaHex}  ${row.mnemonic}")
            .setItems(options.toTypedArray()) { _, idx ->
                val picked = options[idx]
                when {
                    picked.startsWith("Follow Target") -> {
                        val lbl = row.comment.ifBlank { row.targetVaHex }
                        navigateToDisasm(row.targetVa, row.targetVa, lbl, true)
                    }
                    picked.startsWith("Find Xrefs To Target") -> {
                        openXrefsForTarget(row.targetVa, row.comment.ifBlank { row.targetVaHex })
                    }
                    picked.startsWith("Find Xrefs To This") -> {
                        openXrefsForTarget(row.va, "${row.mnemonic} @ ${row.vaHex}")
                    }
                    picked.startsWith("Copy Instruction") -> {
                        copyToClipboard("${row.mnemonic} ${row.operands}".trim(), "instruction")
                    }
                    picked.startsWith("Copy VA") -> copyToClipboard(row.vaHex, "VA")
                    picked.startsWith("Copy File Offset") -> copyToClipboard(row.fileOffsetHex, "offset")
                }
            }
            .show()
    }

    private fun copyToClipboard(text: String, label: String) {
        val ctx = context ?: return
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(ctx, getString(R.string.re_copied, label), Toast.LENGTH_SHORT).show()
    }

    private fun renderEmptyState() {
        listAdapter.submitList(emptyList())
        disasmAdapter.submitWindow(emptyList())
        binding.rowPagerButtons.visibility = View.GONE
        binding.tvResultStatus.text = ""
        binding.tvEmptyState.setText(R.string.re_no_library_sub)
        binding.tvEmptyState.visibility = View.VISIBLE
    }

    private fun setLoading(loading: Boolean) {
        binding.progressLoading.visibility = if (loading) View.VISIBLE else View.GONE
    }

    companion object {
        private const val PAGE_SIZE = 120
        private const val DISASM_WINDOW_INSNS = 160

        private const val TAG_EXEC_SECTION = 1
        private const val TAG_DATA_SECTION = 2
        private const val TAG_STRING = 3
        private const val TAG_FUNCTION = 4
        private const val TAG_EXPORT_SYMBOL = 5
        private const val TAG_IMPORT_SYMBOL = 6
        private const val TAG_XREF = 7
        private const val TAG_FLOW_CALLER = 8
        private const val TAG_FLOW_CALLEE = 9
        private const val TAG_FLOW_DATA = 10
    }
}
