package com.zapp.app.re

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.text.Editable
import android.text.TextWatcher
import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding
import com.zapp.app.hex.ui.editor.HexEditorActivity
import java.io.File
import java.util.Locale

private typealias Tab = ReStudioStore.Tab
private typealias FlowKind = ReStudioStore.FlowKind
private typealias NavSpot = ReStudioStore.NavSpot
private typealias TabListCache = ReStudioStore.TabListCache
private typealias DisasmCacheKey = ReStudioStore.DisasmCacheKey
private typealias CachedFlowBundle = ReStudioStore.CachedFlowBundle
private typealias DisasmSpotCache = ReStudioStore.DisasmSpotCache

/**
 * RE Studio: fast mmap-backed mini radare2 / Ghidra browser & disassembler.
 * Uses seamless scroll windowing in native Rust (r2sr in libTools.so) without page controls.
 */
class ReStudioFragment : Fragment() {

    private var _binding: FragmentReStudioBinding? = null
    private val binding get() = _binding!!

    private val worker get() = ReStudioStore.worker
    private val mainHandler = Handler(Looper.getMainLooper())

    private var session: ReSession?
        get() = ReStudioStore.session
        set(value) { ReStudioStore.session = value }
    private var summary: LibrarySummary?
        get() = ReStudioStore.summary
        set(value) { ReStudioStore.summary = value }

    private var currentTab: Tab
        get() = ReStudioStore.currentTab
        set(value) { ReStudioStore.currentTab = value }
    private var functionFilter: Int
        get() = ReStudioStore.functionFilter
        set(value) { ReStudioStore.functionFilter = value }
    private var symbolFilter: Int
        get() = ReStudioStore.symbolFilter
        set(value) { ReStudioStore.symbolFilter = value }
    private val tabQueries get() = ReStudioStore.tabQueries
    private var isUpdatingSearchText = false

    // Per-tab & per-VA in-memory caches stored in ReStudioStore so drawer switches / view recreation never reload
    private val tabListCache get() = ReStudioStore.tabListCache
    private val xrefHistoryCache get() = ReStudioStore.xrefHistoryCache
    private val flowCache get() = ReStudioStore.flowCache
    private val disasmCache get() = ReStudioStore.disasmCache
    private val cfgInfoCache get() = ReStudioStore.cfgInfoCache
    private val dataflowInfoCache get() = ReStudioStore.dataflowInfoCache

    // Seamless infinite-scroll state (no manual page 1/2/3 buttons)
    private var queryGeneration = 0
    private var loadedCount: Int
        get() = ReStudioStore.loadedCount
        set(value) { ReStudioStore.loadedCount = value }
    private var totalCount: Int
        get() = ReStudioStore.totalCount
        set(value) { ReStudioStore.totalCount = value }
    private var isFetchingMore = false
    private var hasMoreDisasm: Boolean
        get() = ReStudioStore.hasMoreDisasm
        set(value) { ReStudioStore.hasMoreDisasm = value }

    // Xref state
    private var xrefTargetVa: Long
        get() = ReStudioStore.xrefTargetVa
        set(value) { ReStudioStore.xrefTargetVa = value }
    private var xrefTargetLabel: String
        get() = ReStudioStore.xrefTargetLabel
        set(value) { ReStudioStore.xrefTargetLabel = value }

    // Disassembly & full flow state
    private var disasmStartVa: Long
        get() = ReStudioStore.disasmStartVa
        set(value) { ReStudioStore.disasmStartVa = value }
    private var disasmHighlightVa: Long
        get() = ReStudioStore.disasmHighlightVa
        set(value) { ReStudioStore.disasmHighlightVa = value }
    private var disasmScopeFunc: Boolean
        get() = ReStudioStore.disasmScopeFunc
        set(value) { ReStudioStore.disasmScopeFunc = value }
    private var isDisasmPseudoMode: Boolean
        get() = ReStudioStore.isDisasmPseudoMode
        set(value) { ReStudioStore.isDisasmPseudoMode = value }
    private var currentFlow: FunctionFlowInfo?
        get() = ReStudioStore.currentFlow
        set(value) { ReStudioStore.currentFlow = value }
    private var currentCallers: List<XrefItem>
        get() = ReStudioStore.currentCallers
        set(value) { ReStudioStore.currentCallers = value }
    private var activeFlowDrawer: FlowKind?
        get() = ReStudioStore.activeFlowDrawer
        set(value) { ReStudioStore.activeFlowDrawer = value }
    private val mcpStatusListener: (ReMcpServer.McpServerStatus) -> Unit = { st ->
        mainHandler.post {
            if (_binding != null && isAdded) {
                mcpController.updateMcpChipUi(st)
            }
        }
    }

    // Library load timing indicator state
    private var loadStartNs = 0L
    private var isLoadingLibrary = false
    private var lastLoadTimingBadge: String
        get() = ReStudioStore.lastLoadTimingBadge
        set(value) { ReStudioStore.lastLoadTimingBadge = value }
    private val loadTimerRunnable = object : Runnable {
        override fun run() {
            if (!isAdded || _binding == null || !isLoadingLibrary) return
            val elapsedSec = ((System.nanoTime() - loadStartNs).coerceAtLeast(0L)) / 1_000_000_000.0
            binding.tvLibSubtext.text = String.format(
                Locale.US,
                "%s (%.1fs)",
                getString(R.string.re_loading_library),
                elapsedSec,
            )
            mainHandler.postDelayed(this, 100L)
        }
    }

    // Back / Forward VA navigation stack
    private val navHistory get() = ReStudioStore.navHistory
    private var navIndex: Int
        get() = ReStudioStore.navIndex
        set(value) { ReStudioStore.navIndex = value }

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
        invalidateTabCache(currentTab)
        refreshActiveTab()
    }

    private val pickFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onBinaryUriPicked(uri)
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val pseudoSaveLauncher: ActivityResultLauncher<String> = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri -> pseudoController.onSaveUriChosen(uri) }

    private val pseudoExportLauncher: ActivityResultLauncher<String> = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri -> pseudoController.onExportUriChosen(uri) }

    private val pseudoController: PseudoTabController by lazy {
        PseudoTabController(
            fragment = this,
            worker = worker,
            mainHandler = mainHandler,
            getBinding = { _binding },
            getSession = { session },
            getFallbackVa = { if (disasmStartVa != 0L) disasmStartVa else (summary?.entryVa ?: 0L) },
            launchSaveDocument = { name -> pseudoSaveLauncher.launch(name) },
            launchExportDocument = { name -> pseudoExportLauncher.launch(name) },
            onJumpToVa = { targetVa, name -> openPseudoFor(targetVa, name) },
        )
    }

    private val mcpController: ReMcpTabController by lazy {
        ReMcpTabController(
            fragment = this,
            mainHandler = mainHandler,
            getBinding = { _binding },
            launchNotificationPermission = {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            },
            onCopyText = { text, label -> copyToClipboard(text, label) },
        )
    }

    private val listDialogController: ReListDialogController by lazy {
        ReListDialogController(this)
    }

    private val flowDrawerController: FlowDrawerController by lazy {
        FlowDrawerController(
            fragment = this,
            worker = worker,
            mainHandler = mainHandler,
            getBinding = { _binding },
            getSession = { session },
            getFlowAdapter = { flowAdapter },
            setLoading = { setLoading(it) },
        )
    }

    private val gotoController: GotoDialogController by lazy {
        GotoDialogController(
            fragment = this,
            worker = worker,
            mainHandler = mainHandler,
            getSession = { session },
            navigate = { va, hl, lbl, push -> navigateToDisasm(va, hl, lbl, push) },
        )
    }

    private val contextActionsController: ContextActionsController by lazy {
        ContextActionsController(
            listDialog = listDialogController,
            navigate = { va, hl, lbl, push -> navigateToDisasm(va, hl, lbl, push) },
            openPseudo = { va, lbl -> openPseudoFor(va, lbl) },
            openXrefs = { va, lbl -> openXrefsForTarget(va, lbl) },
            copy = { text, label -> copyToClipboard(text, label) },
            openInHex = { off -> openInHex(off) },
        )
    }

    private fun toggleFlowDrawer(kind: FlowKind) = flowDrawerController.toggle(kind)

    private fun showGotoDialog() = gotoController.show()

    private fun showRowContextActions(row: ReRowUi) = contextActionsController.showRow(row)

    private fun showDisasmContextActions(row: DisasmRow) = contextActionsController.showDisasm(row)

    private fun showCustomListDialog(
        title: String,
        subtitle: String,
        options: List<ReDialogOption>,
        onCancel: (() -> Unit)? = null,
        onSelect: (Int) -> Unit,
    ) = listDialogController.showCustomListDialog(title, subtitle, options, onCancel, onSelect)

    private var lastOpenedCachedPath: String
        get() = ReStudioStore.lastOpenedCachedPath
        set(value) { ReStudioStore.lastOpenedCachedPath = value }
    private var lastOpenedDisplayName: String
        get() = ReStudioStore.lastOpenedDisplayName
        set(value) { ReStudioStore.lastOpenedDisplayName = value }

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

        val contentLm = LinearLayoutManager(requireContext())
        binding.rvContent.layoutManager = contentLm
        binding.rvFlowItems.layoutManager = LinearLayoutManager(requireContext())
        binding.rvFlowItems.adapter = flowAdapter

        setupInfiniteScroll(contentLm)
        setupTopControls()
        setupTabs()
        setupSearchAndFilters()
        setupXrefAndDisasmBars()
        pseudoController.bindHeaderActions(binding)
        ReMcpController.addListener(mcpStatusListener)
        mcpController.updateMcpChipUi(ReMcpController.server.status())

        if (consumePendingOpen()) return

        val liveSession = session
        if (liveSession != null && liveSession.isOpen) {
            ReMcpController.attachSession(liveSession)
            syncSearchInputForTab(currentTab)
            updateLibInfoHeader(liveSession.displayName, summary)
            applyTabChrome()
            updateNavButtonsUi()
            restoreOrRefreshActiveTab()
            return
        }

        if (savedInstanceState != null) {
            val savedPath = savedInstanceState.getString(STATE_CACHED_PATH).orEmpty()
            val savedName = savedInstanceState.getString(STATE_DISPLAY_NAME).orEmpty()
            val savedUri = savedInstanceState.getString(STATE_SOURCE_URI).orEmpty()
            val savedApkPath = savedInstanceState.getString(STATE_APK_ENTRY_PATH).orEmpty()
            val savedApkLabel = savedInstanceState.getString(STATE_APK_ENTRY_LABEL).orEmpty()
            val savedApkSize = savedInstanceState.getLong(STATE_APK_ENTRY_SIZE, 0L)
            val savedApkMethod = savedInstanceState.getInt(STATE_APK_ENTRY_METHOD, -1)
            val savedTabName = savedInstanceState.getString(STATE_TAB)
            val savedDisasmVa = savedInstanceState.getLong(STATE_DISASM_START, 0L)
            val savedDisasmHl = savedInstanceState.getLong(STATE_DISASM_HIGHLIGHT, 0L)
            val savedScope = savedInstanceState.getBoolean(STATE_DISASM_SCOPE, true)
            val savedXrefVa = savedInstanceState.getLong(STATE_XREF_VA, 0L)
            val savedXrefLabel = savedInstanceState.getString(STATE_XREF_LABEL).orEmpty()
            val canOpenPath = ReStudioStore.isDurableFilePath(savedPath)
            val canOpenUri = savedUri.isNotEmpty()
            if (canOpenPath || canOpenUri) {
                val restoredTab = runCatching { Tab.valueOf(savedTabName ?: "SECTIONS") }
                    .getOrDefault(Tab.SECTIONS)
                val apkEntry = if (savedApkPath.isNotEmpty()) {
                    ReLibraryLoader.ApkSoEntry(
                        zipEntryPath = savedApkPath,
                        displayLabel = savedApkLabel.ifBlank { savedName },
                        sizeBytes = savedApkSize,
                        zipMethod = savedApkMethod,
                    )
                } else null
                reopenFromSavedState(
                    cachedPath = if (canOpenPath) savedPath else "",
                    sourceUri = savedUri,
                    apkEntry = apkEntry,
                    displayName = savedName.ifBlank { File(savedPath).name.ifBlank { "binary.so" } },
                    restoredTab = restoredTab,
                    savedDisasmVa = savedDisasmVa,
                    savedDisasmHl = savedDisasmHl,
                    savedScope = savedScope,
                    savedXrefVa = savedXrefVa,
                    savedXrefLabel = savedXrefLabel,
                )
                return
            }
        }

        applyTabChrome()
        renderEmptyState()
    }

    override fun onHiddenChanged(hidden: Boolean) {
        super.onHiddenChanged(hidden)
        if (_binding == null) return
        if (hidden) {
            saveActiveTabScrollState()
            hideSearchKeyboard()
        } else {
            if (consumePendingOpen()) return
            mcpController.updateMcpChipUi(ReMcpController.server.status())
            val liveSession = session
            if (liveSession != null && liveSession.isOpen) {
                binding.tvEmptyState.visibility = View.GONE
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (_binding != null) {
            saveActiveTabScrollState()
        }
        val rawPath = session?.filePath.orEmpty().ifBlank { lastOpenedCachedPath }
        val curPath = if (ReStudioStore.isDurableFilePath(rawPath)) rawPath else ""
        val curName = session?.displayName.orEmpty().ifBlank { lastOpenedDisplayName }
        if (curPath.isNotEmpty()) {
            outState.putString(STATE_CACHED_PATH, curPath)
        }
        if (curName.isNotEmpty()) {
            outState.putString(STATE_DISPLAY_NAME, curName)
        }
        if (ReStudioStore.lastSourceUri.isNotEmpty()) {
            outState.putString(STATE_SOURCE_URI, ReStudioStore.lastSourceUri)
        }
        if (ReStudioStore.lastApkEntryPath.isNotEmpty()) {
            outState.putString(STATE_APK_ENTRY_PATH, ReStudioStore.lastApkEntryPath)
            outState.putString(STATE_APK_ENTRY_LABEL, ReStudioStore.lastApkEntryLabel)
            outState.putLong(STATE_APK_ENTRY_SIZE, ReStudioStore.lastApkEntrySize)
            outState.putInt(STATE_APK_ENTRY_METHOD, ReStudioStore.lastApkEntryZipMethod)
        }
        outState.putString(STATE_TAB, currentTab.name)
        outState.putLong(STATE_DISASM_START, disasmStartVa)
        outState.putLong(STATE_DISASM_HIGHLIGHT, disasmHighlightVa)
        outState.putBoolean(STATE_DISASM_SCOPE, disasmScopeFunc)
        outState.putLong(STATE_XREF_VA, xrefTargetVa)
        outState.putString(STATE_XREF_LABEL, xrefTargetLabel)
    }

    override fun onDestroyView() {
        if (_binding != null) {
            saveActiveTabScrollState()
        }
        mainHandler.removeCallbacks(searchRunnable)
        ReMcpController.removeListener(mcpStatusListener)
        stopLoadTimer()
        super.onDestroyView()
        _binding = null
    }

    override fun onDestroy() {
        super.onDestroy()
        // Keep ReStudioStore.session and ReMcpController alive across Fragment/Activity recreation.
        pseudoController.shutdown()
    }

    private fun setupInfiniteScroll(lm: LinearLayoutManager) {
        binding.rvContent.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(recyclerView: RecyclerView, dx: Int, dy: Int) {
                if (dy <= 0 || isFetchingMore) return
                val totalVisible = lm.itemCount
                val lastVisible = lm.findLastVisibleItemPosition()
                if (totalVisible == 0 || lastVisible < totalVisible - SCROLL_PREFETCH_THRESHOLD) return

                if (currentTab == Tab.DISASM) {
                    if (hasMoreDisasm) loadMoreDisasmChunk()
                } else if (supportsPagedScroll(currentTab) && loadedCount < totalCount) {
                    loadMoreListChunk()
                }
            }
        })
    }

    private fun setupTopControls() {
        binding.btnPickLibrary.setOnClickListener {
            pickFileLauncher.launch(arrayOf("*/*"))
        }
        binding.btnMcpToggle.setOnClickListener {
            mcpController.showMcpServerDialog()
        }
        binding.btnMcpToggle.setOnLongClickListener {
            mcpController.toggleMcpQuick()
            true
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
                val nextQuery = s?.toString().orEmpty()
                binding.btnClearSearch.visibility = if (nextQuery.isEmpty()) View.GONE else View.VISIBLE
                if (isUpdatingSearchText) return
                if (nextQuery == currentSearchQuery()) return
                tabQueries[currentTab] = nextQuery
                mainHandler.removeCallbacks(searchRunnable)
                mainHandler.postDelayed(searchRunnable, 220L)
            }
        })
        binding.etSearch.setOnEditorActionListener { _, actionId, event ->
            val isSubmitAction = actionId == EditorInfo.IME_ACTION_SEARCH ||
                actionId == EditorInfo.IME_ACTION_DONE ||
                actionId == EditorInfo.IME_ACTION_GO ||
                actionId == EditorInfo.IME_ACTION_SEND ||
                (actionId == EditorInfo.IME_NULL && event?.keyCode == KeyEvent.KEYCODE_ENTER)
            if (isSubmitAction || event?.keyCode == KeyEvent.KEYCODE_ENTER) {
                if (event == null || event.action == KeyEvent.ACTION_DOWN) {
                    mainHandler.removeCallbacks(searchRunnable)
                    val q = binding.etSearch.text?.toString().orEmpty()
                    val needsRefresh = q != currentSearchQuery() || tabListCache[currentTab]?.query != q
                    if (needsRefresh) {
                        tabQueries[currentTab] = q
                        invalidateTabCache(currentTab)
                        refreshActiveTab()
                    }
                    hideSearchKeyboard()
                }
                true
            } else {
                false
            }
        }
        binding.etSearch.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_UP) {
                hideSearchKeyboard()
                true
            } else {
                false
            }
        }
        binding.btnClearSearch.setOnClickListener {
            binding.etSearch.setText("")
        }

        val selectFilter = { idx: Int ->
            val changed = when (currentTab) {
                Tab.FUNCTIONS -> (functionFilter != idx).also { functionFilter = idx }
                Tab.SYMBOLS -> (symbolFilter != idx).also { symbolFilter = idx }
                else -> false
            }
            if (changed) {
                updateFilterButtons()
                invalidateTabCache(currentTab)
                refreshActiveTab()
            }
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
        binding.btnDisasmScope.setOnClickListener {
            saveActiveTabScrollState()
            if (isDisasmPseudoMode) {
                isDisasmPseudoMode = false
                applyTabChrome()
            } else {
                disasmScopeFunc = !disasmScopeFunc
                updateDisasmScopeUi()
            }
            if (currentTab == Tab.DISASM && disasmStartVa != 0L) {
                queryGeneration++
                restoreOrLoadDisasm(disasmStartVa, disasmHighlightVa, queryGeneration, restoreCachedScroll = false)
            }
        }

        binding.btnFlowCallers.setOnClickListener { toggleFlowDrawer(FlowKind.CALLERS) }
        binding.btnFlowCallees.setOnClickListener { toggleFlowDrawer(FlowKind.CALLEES) }
        binding.btnFlowData.setOnClickListener { toggleFlowDrawer(FlowKind.DATA_REFS) }
        binding.btnFlowCfg.setOnClickListener { toggleFlowDrawer(FlowKind.CFG_BLOCKS) }
        binding.btnFlowDeep.setOnClickListener { toggleFlowDrawer(FlowKind.DEEP_CALLS) }
        binding.btnFlowPseudo.setOnClickListener {
            if (session == null) return@setOnClickListener
            saveActiveTabScrollState()
            isDisasmPseudoMode = !isDisasmPseudoMode
            applyTabChrome()
            if (isDisasmPseudoMode) {
                val target = currentFlow?.startVa?.takeIf { it != 0L }
                    ?: disasmStartVa.takeIf { it != 0L }
                    ?: (summary?.entryVa ?: 0L)
                val title = currentFlow?.funcName ?: ReTsvParser.formatHex(target)
                pseudoController.loadOrRestore(target, title)
            } else {
                val target = disasmStartVa.takeIf { it != 0L } ?: (summary?.entryVa ?: 0L)
                restoreOrLoadDisasm(target, disasmHighlightVa, queryGeneration, restoreCachedScroll = true)
            }
        }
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

    private fun startLoadTimer(displayName: String) {
        loadStartNs = System.nanoTime()
        isLoadingLibrary = true
        binding.tvLibName.text = displayName
        binding.tvLibSubtext.text = getString(R.string.re_loading_library)
        mainHandler.removeCallbacks(loadTimerRunnable)
        mainHandler.postDelayed(loadTimerRunnable, 100L)
    }

    private fun stopLoadTimer() {
        isLoadingLibrary = false
        mainHandler.removeCallbacks(loadTimerRunnable)
    }

    private fun onBinaryUriPicked(uri: Uri) {
        val ctx = context ?: return
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        setLoading(true)
        val pickedName = ReLibraryLoader.resolveFileName(ctx, uri)
        startLoadTimer(pickedName)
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
                if (!isAdded || _binding == null) return@post
                inspected.onSuccess { result ->
                    if (result is ReLibraryLoader.PickInspection.ApkWithLibs) {
                        stopLoadTimer()
                        setLoading(false)
                        if (summary == null) {
                            binding.tvLibName.setText(R.string.re_no_library)
                            binding.tvLibSubtext.setText(R.string.re_no_library_sub)
                        } else {
                            updateLibInfoHeader(session?.displayName ?: "", summary)
                        }
                        showApkSoPickerDialog(uri, result.apkName, result.entries)
                    }
                }.onFailure { err ->
                    stopLoadTimer()
                    setLoading(false)
                    resetLibHeaderOnError(err.message ?: "Error")
                }
            }
        }
    }

    private fun showApkSoPickerDialog(
        apkUri: Uri,
        apkName: String,
        entries: List<ReLibraryLoader.ApkSoEntry>,
    ) {
        val ctx = context ?: return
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

        showCustomListDialog(
            title = getString(R.string.re_pick_so_title),
            subtitle = "$apkName • ${entries.size} libraries",
            options = options,
            onCancel = {
                if (summary == null) {
                    binding.tvLibName.setText(R.string.re_no_library)
                    binding.tvLibSubtext.setText(R.string.re_no_library_sub)
                }
            },
        ) { which ->
            val chosen = entries[which]
            setLoading(true)
            startLoadTimer(chosen.displayLabel)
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
                    if (!isAdded || _binding == null) return@post
                    extracted.onFailure { err ->
                        stopLoadTimer()
                        setLoading(false)
                        resetLibHeaderOnError(err.message ?: "Error")
                    }
                }
            }
        }
    }

    private fun openCachedElf(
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
        val appCtx = appContext ?: context?.applicationContext
        if (_binding != null) {
            setLoading(true)
        }
        worker.execute {
            session?.close()
            session = null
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
            val totalMs = ((System.nanoTime() - loadStartNs) / 1_000_000L).coerceAtLeast(ioMs + parseMs)

            mainHandler.post {
                opened.onSuccess { sess ->
                    session = sess
                    summary = newSummary
                    lastOpenedCachedPath = if (ReStudioStore.isDurableFilePath(sess.filePath)) sess.filePath else ""
                    lastOpenedDisplayName = sess.displayName
                    ReStudioStore.lastSourceUri = sourceUri?.toString().orEmpty()
                    val apkEntry = fallbackApkEntry?.second
                    ReStudioStore.lastApkEntryPath = apkEntry?.zipEntryPath.orEmpty()
                    ReStudioStore.lastApkEntryLabel = apkEntry?.displayLabel.orEmpty()
                    ReStudioStore.lastApkEntrySize = apkEntry?.sizeBytes ?: 0L
                    ReStudioStore.lastApkEntryZipMethod = apkEntry?.zipMethod ?: -1
                    ReMcpController.attachSession(sess)
                    lastLoadTimingBadge = String.format(
                        Locale.US,
                        "%.2fs (io %dms + open %dms)",
                        totalMs / 1000.0,
                        ioMs,
                        parseMs,
                    )
                    resetSessionViewState()
                    pseudoController.onSessionChanged()
                    if (isAdded && _binding != null) {
                        stopLoadTimer()
                        updateLibInfoHeader(sess.displayName, newSummary, newDwarf)
                        refreshActiveTab()
                    }
                }.onFailure { err ->
                    if (isAdded && _binding != null) {
                        stopLoadTimer()
                        setLoading(false)
                        resetLibHeaderOnError(err.message ?: "Unsupported ELF")
                    }
                }
            }
        }
    }

    private fun resetSessionViewState() {
        mainHandler.removeCallbacks(searchRunnable)
        queryGeneration++
        isFetchingMore = false
        ReStudioStore.resetViewStateForSession(summary?.entryVa ?: 0L)
        if (_binding != null) {
            syncSearchInputForTab(currentTab)
            binding.flowDrawer.visibility = View.GONE
        }
    }

    private fun updateLibInfoHeader(displayName: String, s: LibrarySummary?, dwarf: DwarfSummary? = null) {
        binding.tvLibName.text = displayName
        if (s == null) {
            binding.tvLibSubtext.text = ""
            return
        }
        val sizeStr = ReTsvParser.formatCompactSize(s.fileSize)
        val dwarfSuffix = if (dwarf?.hasDwarf == true) " • DWARF ${dwarf.functionCount} fn/${dwarf.lineRowCount} lines" else ""
        val timingSuffix = if (lastLoadTimingBadge.isNotEmpty()) " • $lastLoadTimingBadge" else ""
        binding.tvLibSubtext.text =
            "ELF${s.bits} • ${s.arch} • ${s.strippedLabel} • $sizeStr • ${s.functionCount} fn / ${s.stringCount} str$dwarfSuffix$timingSuffix"
        binding.panelLibInfo.post {
            _binding?.root?.requestLayout()
            _binding?.tabBar?.invalidate()
        }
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
        hideSearchKeyboard()
        if (currentTab == tab) return
        mainHandler.removeCallbacks(searchRunnable)
        saveActiveTabScrollState()
        queryGeneration++
        isFetchingMore = false
        setLoading(false)
        currentTab = tab
        syncSearchInputForTab(tab)
        applyTabChrome()
        restoreOrRefreshActiveTab()
    }

    private fun currentSearchQuery(tab: Tab = currentTab): String = tabQueries[tab].orEmpty()

    private fun currentTabFilter(tab: Tab = currentTab): Int = when (tab) {
        Tab.FUNCTIONS -> functionFilter
        Tab.SYMBOLS -> symbolFilter
        else -> 0
    }

    private fun syncSearchInputForTab(tab: Tab) {
        val q = tabQueries[tab].orEmpty()
        isUpdatingSearchText = true
        if (binding.etSearch.text?.toString().orEmpty() != q) {
            binding.etSearch.setText(q)
            binding.etSearch.setSelection(q.length)
        }
        binding.btnClearSearch.visibility = if (q.isEmpty()) View.GONE else View.VISIBLE
        isUpdatingSearchText = false
    }

    private fun invalidateTabCache(tab: Tab) {
        tabListCache.remove(tab)
    }

    private fun captureContentScroll(): Pair<Int, Int> {
        val lm = _binding?.rvContent?.layoutManager as? LinearLayoutManager ?: return 0 to 0
        val pos = lm.findFirstVisibleItemPosition()
        if (pos == RecyclerView.NO_POSITION) return 0 to 0
        val top = lm.findViewByPosition(pos)?.top ?: 0
        return pos to top
    }

    private fun restoreContentScroll(pos: Int, topOffset: Int) {
        val lm = _binding?.rvContent?.layoutManager as? LinearLayoutManager ?: return
        val clamped = pos.coerceAtLeast(0)
        binding.rvContent.post {
            if (_binding == null) return@post
            lm.scrollToPositionWithOffset(clamped, topOffset)
        }
    }

    private fun saveActiveTabScrollState() {
        val (pos, top) = captureContentScroll()
        if (currentTab == Tab.DISASM) {
            val key = DisasmCacheKey(disasmStartVa, disasmScopeFunc)
            disasmCache[key]?.let {
                it.scrollPos = pos
                it.scrollOffset = top
            }
        } else {
            tabListCache[currentTab]?.let {
                it.scrollPos = pos
                it.scrollOffset = top
            }
        }
    }

    private fun restoreOrRefreshActiveTab() {
        val activeSession = session
        if (activeSession == null || !activeSession.isOpen) {
            renderEmptyState()
            return
        }

        if (currentTab == Tab.DISASM) {
            val target = if (disasmStartVa != 0L) disasmStartVa else (summary?.entryVa ?: 0L)
            disasmStartVa = target
            restoreOrLoadDisasm(target, disasmHighlightVa, queryGeneration, restoreCachedScroll = true)
            return
        }

        val cached = if (currentTab == Tab.XREFS) {
            xrefHistoryCache[xrefTargetVa]?.also { tabListCache[Tab.XREFS] = it }
        } else {
            tabListCache[currentTab]?.takeIf {
                it.query == currentSearchQuery(currentTab) && it.filter == currentTabFilter(currentTab)
            }
        }

        if (cached != null) {
            loadedCount = cached.loadedCount
            totalCount = cached.totalCount
            isFetchingMore = false
            listAdapter.submitList(cached.rows)
            restoreContentScroll(cached.scrollPos, cached.scrollOffset)

            if (currentTab == Tab.XREFS) {
                binding.tvXrefTarget.text = "Xrefs to ${cached.xrefTargetLabel} (${ReTsvParser.formatHex(cached.xrefTargetVa)})"
                binding.btnJumpXrefTarget.visibility = if (cached.xrefTargetVa != 0L) View.VISIBLE else View.GONE
            }

            updateStatusLabel(currentTab, cached.totalCount)
            binding.tvEmptyState.visibility = if (cached.rows.isEmpty()) View.VISIBLE else View.GONE
            if (cached.rows.isEmpty()) {
                binding.tvEmptyState.text = cached.emptyText
            }
            return
        }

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
        binding.panelPseudoHeader.visibility =
            if (currentTab == Tab.DISASM && isDisasmPseudoMode) View.VISIBLE else View.GONE

        val magenta = ContextCompat.getColor(ctx, R.color.magenta)
        binding.btnFlowPseudo.setBackgroundResource(
            if (isDisasmPseudoMode) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
        )
        binding.btnFlowPseudo.setTextColor(if (isDisasmPseudoMode) teal else magenta)

        binding.etSearch.hint = when (currentTab) {
            Tab.STRINGS -> getString(R.string.re_search_strings)
            Tab.FUNCTIONS -> getString(R.string.re_search_functions)
            Tab.SYMBOLS -> getString(R.string.re_search_symbols)
            else -> ""
        }

        updateFilterButtons()
        updateDisasmScopeUi()

        val targetAdapter = if (currentTab == Tab.DISASM) {
            if (isDisasmPseudoMode) pseudoController.adapter else disasmAdapter
        } else {
            listAdapter
        }
        if (binding.rvContent.adapter !== targetAdapter) {
            binding.rvContent.adapter = targetAdapter
        }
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

        queryGeneration++
        val genSnapshot = queryGeneration
        loadedCount = 0
        totalCount = 0
        isFetchingMore = false

        if (currentTab == Tab.DISASM) {
            val target = if (disasmStartVa != 0L) disasmStartVa else (summary?.entryVa ?: 0L)
            loadDisasmInitial(target, disasmHighlightVa, genSnapshot)
            return
        }

        if (currentTab == Tab.XREFS && xrefTargetVa == 0L) {
            binding.tvXrefTarget.setText(R.string.re_xrefs_empty_hint)
            binding.btnJumpXrefTarget.visibility = View.GONE
            listAdapter.submitList(emptyList())
            binding.tvResultStatus.text = ""
            binding.tvEmptyState.setText(R.string.re_xrefs_empty_hint)
            binding.tvEmptyState.visibility = View.VISIBLE
            return
        }

        val tabSnapshot = currentTab
        val qSnapshot = currentSearchQuery(tabSnapshot)
        val fFilter = functionFilter
        val sFilter = symbolFilter
        val filterForTab = currentTabFilter(tabSnapshot)
        val xTargetSnapshot = xrefTargetVa
        val xLabelSnapshot = xrefTargetLabel

        setLoading(true)
        worker.execute {
            val (total, rows) = queryTabChunk(
                activeSession, tabSnapshot, qSnapshot, fFilter, sFilter, xTargetSnapshot, 0
            )
            mainHandler.post {
                if (!isAdded || _binding == null || session !== activeSession || queryGeneration != genSnapshot) return@post
                setLoading(false)
                totalCount = total
                loadedCount = rows.size
                listAdapter.submitList(rows)
                binding.rvContent.scrollToPosition(0)

                if (tabSnapshot == Tab.XREFS) {
                    binding.tvXrefTarget.text = "Xrefs to $xLabelSnapshot (${ReTsvParser.formatHex(xTargetSnapshot)})"
                    binding.btnJumpXrefTarget.visibility = View.VISIBLE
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
                binding.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                if (rows.isEmpty()) {
                    binding.tvEmptyState.text = emptyText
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
                tabListCache[tabSnapshot] = entry
                if (tabSnapshot == Tab.XREFS && xTargetSnapshot != 0L) {
                    xrefHistoryCache[xTargetSnapshot] = entry
                }
            }
        }
    }

    private fun loadMoreListChunk() {
        val activeSession = session ?: return
        val genSnapshot = queryGeneration
        val tabSnapshot = currentTab
        val qSnapshot = currentSearchQuery(tabSnapshot)
        val fFilter = functionFilter
        val sFilter = symbolFilter
        val offsetSnapshot = loadedCount
        isFetchingMore = true

        worker.execute {
            val (_, moreRows) = queryTabChunk(
                activeSession, tabSnapshot, qSnapshot, fFilter, sFilter, xrefTargetVa, offsetSnapshot
            )
            mainHandler.post {
                if (!isAdded || _binding == null || session !== activeSession || queryGeneration != genSnapshot) return@post
                isFetchingMore = false
                if (moreRows.isNotEmpty()) {
                    loadedCount += moreRows.size
                    listAdapter.appendList(moreRows)
                    tabListCache[tabSnapshot]?.let { cached ->
                        cached.rows.addAll(moreRows)
                        cached.loadedCount = loadedCount
                        if (tabSnapshot == Tab.XREFS && cached.xrefTargetVa != 0L) {
                            xrefHistoryCache[cached.xrefTargetVa] = cached
                        }
                    }
                }
            }
        }
    }

    private fun queryTabChunk(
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
            res.totalCount to rows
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
            res.totalCount to rows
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
            res.totalCount to rows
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
            res.totalCount to rows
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
            res.totalCount to rows
        }
        Tab.DISASM -> 0 to emptyList()
    }

    private fun updateStatusLabel(tab: Tab, total: Int) {
        binding.tvResultStatus.text = when (tab) {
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

    private fun updateDisasmScopeUi() {
        val ctx = context ?: return
        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)
        binding.btnDisasmScope.setText(
            if (disasmScopeFunc) R.string.re_disasm_mode_func else R.string.re_disasm_mode_linear
        )
        binding.btnDisasmScope.setBackgroundResource(
            if (disasmScopeFunc) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
        )
        binding.btnDisasmScope.setTextColor(if (disasmScopeFunc) teal else muted)
    }

    private fun handleListRowClick(row: ReRowUi) {
        hideSearchKeyboard()
        when (row.tag) {
            TAG_EXEC_SECTION -> if (row.va != 0L) {
                disasmScopeFunc = false
                navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
            }
            TAG_DATA_SECTION -> if (row.va != 0L) {
                openXrefsForTarget(row.va, row.primary)
            }
            TAG_STRING -> openXrefsForTarget(row.va, row.primary.take(40))
            TAG_FUNCTION -> {
                disasmScopeFunc = true
                navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
            }
            TAG_EXPORT_SYMBOL -> if (row.va != 0L) {
                disasmScopeFunc = true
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
            TAG_FLOW_BLOCK -> {
                if (row.va != 0L) {
                    navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
                }
            }
            TAG_FLOW_DEEP_CALL -> {
                val target = if (row.secondaryVa != 0L) row.secondaryVa else row.va
                if (target != 0L) {
                    navigateToDisasm(target, target, row.primary, pushHistory = true)
                }
            }
            TAG_FLOW_STRUCT_ACCESS -> {
                if (row.va != 0L) {
                    navigateToDisasm(row.va, row.va, row.primary, pushHistory = true)
                }
            }
            TAG_FLOW_INFO -> {
                copyToClipboard(row.rightVa, "value")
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

    private fun openPseudoFor(va: Long, label: String) {
        if (va == 0L) return
        isDisasmPseudoMode = true
        navigateToDisasm(va, va, label, pushHistory = true)
    }

    private fun openXrefsForTarget(targetVa: Long, label: String) {
        hideSearchKeyboard()
        mainHandler.removeCallbacks(searchRunnable)
        saveActiveTabScrollState()
        val sameTarget = xrefTargetVa == targetVa && tabListCache[Tab.XREFS]?.xrefTargetVa == targetVa
        xrefTargetVa = targetVa
        xrefTargetLabel = label
        queryGeneration++
        isFetchingMore = false
        setLoading(false)
        currentTab = Tab.XREFS
        applyTabChrome()
        if (sameTarget || xrefHistoryCache.containsKey(targetVa)) {
            restoreOrRefreshActiveTab()
        } else {
            invalidateTabCache(Tab.XREFS)
            refreshActiveTab()
        }
    }

    private fun navigateToDisasm(startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) {
        if (startVa == 0L) return
        hideSearchKeyboard()
        mainHandler.removeCallbacks(searchRunnable)
        saveActiveTabScrollState()
        val isBackForward = !pushHistory
        if (pushHistory) {
            while (navHistory.size > navIndex + 1) {
                navHistory.removeAt(navHistory.lastIndex)
            }
            val top = navHistory.lastOrNull()
            if (top == null || top.va != startVa || top.highlightVa != highlightVa) {
                navHistory.add(NavSpot(startVa, highlightVa, label))
                navIndex = navHistory.lastIndex
            }
        }
        disasmStartVa = startVa
        disasmHighlightVa = highlightVa
        currentTab = Tab.DISASM
        applyTabChrome()
        updateNavButtonsUi()
        queryGeneration++
        restoreOrLoadDisasm(startVa, highlightVa, queryGeneration, restoreCachedScroll = isBackForward)
    }

    private fun restoreOrLoadDisasm(
        startVa: Long,
        highlightVa: Long,
        genSnapshot: Int,
        restoreCachedScroll: Boolean,
    ) {
        if (isDisasmPseudoMode && startVa != 0L) {
            pseudoController.loadOrRestore(startVa, currentFlow?.funcName)
        }
        val key = DisasmCacheKey(startVa, disasmScopeFunc)
        val cached = disasmCache[key]
        if (cached != null) {
            applyDisasmFromCache(cached, highlightVa, genSnapshot, restoreCachedScroll)
            return
        }
        loadDisasmInitial(startVa, highlightVa, genSnapshot)
    }

    private fun applyDisasmFromCache(
        cached: DisasmSpotCache,
        highlightVa: Long,
        genSnapshot: Int,
        restoreCachedScroll: Boolean,
    ) {
        val activeSession = session ?: return
        setLoading(false)
        isFetchingMore = false

        val flowBundle = cached.flow?.let { flowCache[it.startVa] }
        val resolvedCallers = flowBundle?.callers ?: cached.callers
        val callersReady = flowBundle?.callers != null || cached.callersLoaded

        currentFlow = cached.flow
        currentCallers = resolvedCallers
        hasMoreDisasm = cached.hasMoreDisasm
        cached.callers = resolvedCallers
        cached.callersLoaded = callersReady

        disasmAdapter.submitWindow(cached.rows, highlightVa)
        if (!isDisasmPseudoMode) {
            if (restoreCachedScroll && (highlightVa == cached.highlightVa || cached.scrollPos > 0)) {
                restoreContentScroll(cached.scrollPos, cached.scrollOffset)
            } else {
                val hlIdx = cached.rows.indexOfFirst { it.va == highlightVa }
                if (hlIdx > 0) {
                    restoreContentScroll(hlIdx, 0)
                } else {
                    binding.rvContent.scrollToPosition(0)
                }
            }
        }
        cached.highlightVa = highlightVa

        val funcTitle = cached.flow?.let {
            "${it.funcName}  (${it.startVaHex}..${it.endVaHex})"
        } ?: ReTsvParser.formatHex(cached.startVa)
        binding.tvDisasmFuncTitle.text = funcTitle

        val calleeCount = cached.flow?.calleesCount ?: 0
        val dataCount = cached.flow?.dataRefsCount ?: 0
        binding.btnFlowCallers.text = if (cached.flow == null) {
            getString(R.string.re_flow_callers, 0)
        } else if (callersReady) {
            getString(R.string.re_flow_callers, resolvedCallers.size)
        } else {
            getString(R.string.re_flow_callers_loading)
        }
        binding.btnFlowCallees.text = getString(R.string.re_flow_callees, calleeCount)
        binding.btnFlowData.text = getString(R.string.re_flow_data, dataCount)

        if (activeFlowDrawer != null) {
            populateFlowDrawer(activeFlowDrawer!!)
        }

        if (isDisasmPseudoMode) {
            val pVa = cached.flow?.startVa?.takeIf { it != 0L } ?: cached.startVa
            val pName = cached.flow?.funcName ?: ReTsvParser.formatHex(pVa)
            pseudoController.loadOrRestore(pVa, pName)
        } else {
            updateStatusLabel(Tab.DISASM, cached.rows.size)
            binding.tvEmptyState.visibility = if (cached.rows.isEmpty()) View.VISIBLE else View.GONE
            if (cached.rows.isEmpty()) {
                binding.tvEmptyState.text = "No mapped instructions at ${ReTsvParser.formatHex(cached.startVa)}"
            }
        }
        updateNavButtonsUi()

        val flowStart = cached.flow?.startVa ?: 0L
        if (cached.flow != null && flowStart != 0L && !callersReady) {
            worker.execute {
                val callers = activeSession.findXrefsTo(flowStart).items
                mainHandler.post {
                    if (!isAdded || _binding == null || session !== activeSession) return@post
                    flowCache.getOrPut(flowStart) { CachedFlowBundle(cached.flow, callers) }.callers = callers
                    cached.callers = callers
                    cached.callersLoaded = true
                    if (queryGeneration == genSnapshot) {
                        currentCallers = callers
                        binding.btnFlowCallers.text = getString(R.string.re_flow_callers, callers.size)
                        if (activeFlowDrawer == FlowKind.CALLERS) {
                            populateFlowDrawer(FlowKind.CALLERS)
                        }
                    }
                }
            }
        }
    }

    private fun findCachedFlowContaining(va: Long): CachedFlowBundle? {
        for (bundle in flowCache.values) {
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

    private fun loadDisasmInitial(startVa: Long, highlightVa: Long, genSnapshot: Int) {
        val activeSession = session ?: return
        val scopeSnapshot = disasmScopeFunc
        val existingBundle = findCachedFlowContaining(startVa)
        setLoading(true)
        isFetchingMore = true
        worker.execute {
            val window = activeSession.disasmWindow(startVa, DISASM_CHUNK_INSNS)
            val flow = existingBundle?.flow ?: activeSession.inspectFunction(startVa)
            val flowStart = flow?.startVa ?: 0L
            val cachedCallersList = existingBundle?.callers ?: if (flowStart != 0L) flowCache[flowStart]?.callers else null
            val callersReady = cachedCallersList != null
            val initialCallers = cachedCallersList ?: emptyList()

            mainHandler.post {
                if (!isAdded || _binding == null || session !== activeSession) return@post
                if (flow != null && flowStart != 0L) {
                    val b = flowCache[flowStart]
                    if (b == null) {
                        flowCache[flowStart] = CachedFlowBundle(flow, cachedCallersList)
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
                disasmCache[DisasmCacheKey(startVa, scopeSnapshot)] = spotCache

                if (queryGeneration != genSnapshot) return@post

                setLoading(false)
                isFetchingMore = false
                currentFlow = flow
                currentCallers = initialCallers
                hasMoreDisasm = moreAvailable
                disasmAdapter.submitWindow(rows, highlightVa)
                if (!isDisasmPseudoMode) {
                    binding.rvContent.scrollToPosition(0)
                }

                val funcTitle = flow?.let {
                    "${it.funcName}  (${it.startVaHex}..${it.endVaHex})"
                } ?: ReTsvParser.formatHex(startVa)
                binding.tvDisasmFuncTitle.text = funcTitle

                val calleeCount = flow?.calleesCount ?: 0
                val dataCount = flow?.dataRefsCount ?: 0
                binding.btnFlowCallers.text = if (flow == null) {
                    getString(R.string.re_flow_callers, 0)
                } else if (callersReady) {
                    getString(R.string.re_flow_callers, initialCallers.size)
                } else {
                    getString(R.string.re_flow_callers_loading)
                }
                binding.btnFlowCallees.text = getString(R.string.re_flow_callees, calleeCount)
                binding.btnFlowData.text = getString(R.string.re_flow_data, dataCount)

                if (activeFlowDrawer != null) {
                    populateFlowDrawer(activeFlowDrawer!!)
                }

                if (isDisasmPseudoMode) {
                    val pVa = flow?.startVa?.takeIf { it != 0L } ?: startVa
                    val pName = flow?.funcName ?: ReTsvParser.formatHex(pVa)
                    pseudoController.loadOrRestore(pVa, pName)
                } else {
                    updateStatusLabel(Tab.DISASM, rows.size)
                    binding.tvEmptyState.visibility = if (rows.isEmpty()) View.VISIBLE else View.GONE
                    if (rows.isEmpty()) {
                        binding.tvEmptyState.text = "No mapped instructions at ${ReTsvParser.formatHex(startVa)}"
                    }
                }
                updateNavButtonsUi()
            }

            if (flow != null && flowStart != 0L && !callersReady) {
                val callers = activeSession.findXrefsTo(flowStart).items
                mainHandler.post {
                    if (!isAdded || _binding == null || session !== activeSession) return@post
                    flowCache.getOrPut(flowStart) { CachedFlowBundle(flow, callers) }.callers = callers
                    disasmCache[DisasmCacheKey(startVa, scopeSnapshot)]?.let {
                        it.callers = callers
                        it.callersLoaded = true
                    }
                    if (queryGeneration != genSnapshot) return@post
                    currentCallers = callers
                    binding.btnFlowCallers.text = getString(R.string.re_flow_callers, callers.size)
                    if (activeFlowDrawer == FlowKind.CALLERS) {
                        populateFlowDrawer(FlowKind.CALLERS)
                    }
                }
            }
        }
    }

    private fun loadMoreDisasmChunk() {
        val activeSession = session ?: return
        val last = disasmAdapter.lastRow() ?: return
        val insnBytes = last.rawBytesHex.split(' ').count { it.isNotEmpty() }.coerceIn(1, 16).toLong()
        val nextVa = last.va + insnBytes
        val flow = currentFlow
        val scopeSnapshot = disasmScopeFunc
        val startSnapshot = disasmStartVa
        val scopedEnd = if (
            scopeSnapshot && flow != null && flow.endVa > flow.startVa &&
            startSnapshot in flow.startVa until flow.endVa
        ) {
            flow.endVa
        } else {
            0L
        }
        if (scopedEnd != 0L && nextVa >= scopedEnd) {
            hasMoreDisasm = false
            disasmCache[DisasmCacheKey(startSnapshot, scopeSnapshot)]?.hasMoreDisasm = false
            return
        }
        val genSnapshot = queryGeneration
        isFetchingMore = true

        worker.execute {
            val window = activeSession.disasmWindow(nextVa, DISASM_CHUNK_INSNS)
            mainHandler.post {
                if (!isAdded || _binding == null || session !== activeSession || queryGeneration != genSnapshot) return@post
                isFetchingMore = false
                val moreRows = if (scopedEnd != 0L) {
                    window.items.filter { it.va in flow!!.startVa until scopedEnd }
                } else {
                    window.items
                }
                hasMoreDisasm = if (scopedEnd != 0L) {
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
                    disasmAdapter.appendWindow(moreRows)
                }
                disasmCache[DisasmCacheKey(startSnapshot, scopeSnapshot)]?.let { cached ->
                    cached.rows.addAll(moreRows)
                    cached.hasMoreDisasm = hasMoreDisasm
                }
            }
        }
    }

    private fun updateNavButtonsUi() {
        binding.btnNavBack.alpha = if (navIndex > 0) 1f else 0.35f
        binding.btnNavForward.alpha = if (navIndex + 1 < navHistory.size) 1f else 0.35f
    }

    fun requestOpen(uri: Uri) {
        ReStudioStore.pendingOpenUri = uri.toString()
        consumePendingOpen()
    }

    private fun consumePendingOpen(): Boolean {
        if (_binding == null) return false
        val raw = ReStudioStore.pendingOpenUri
        if (raw.isEmpty()) return false
        ReStudioStore.pendingOpenUri = ""
        onBinaryUriPicked(Uri.parse(raw))
        return true
    }

    private fun launchHex(uri: Uri, offset: Long) {
        val ctx = context ?: return
        val intent = Intent(ctx, HexEditorActivity::class.java)
        intent.data = uri
        intent.putExtra(HexEditorActivity.EXTRA_OFFSET, offset)
        intent.addFlags(
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        )
        startActivity(intent)
    }

    private fun openInHex(offset: Long) {
        val sess = session ?: return
        if (offset < 0L) return
        if (ReStudioStore.lastApkEntryPath.isEmpty()) {
            val src = ReStudioStore.lastSourceUri
            when {
                src.isNotEmpty() -> launchHex(Uri.parse(src), offset)
                ReStudioStore.isDurableFilePath(sess.filePath) ->
                    launchHex(File(sess.filePath).toUri(), offset)
                else -> Toast.makeText(
                    requireContext(), "Hex target unavailable", Toast.LENGTH_SHORT
                ).show()
            }
            return
        }
        if (ReStudioStore.isDurableFilePath(sess.filePath)) {
            launchHex(File(sess.filePath).toUri(), offset)
            return
        }
        val ctx = context ?: return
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
                if (!isAdded) return@post
                if (ready != null) {
                    launchHex(File(ready.cachedPath).toUri(), offset)
                } else {
                    Toast.makeText(
                        requireContext(), "Hex target unavailable", Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun reopenFromSavedState(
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
        val appCtx = context?.applicationContext
        startLoadTimer(displayName)
        setLoading(true)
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
                    session = sess
                    summary = newSummary
                    lastOpenedCachedPath = if (ReStudioStore.isDurableFilePath(sess.filePath)) sess.filePath else ""
                    lastOpenedDisplayName = sess.displayName
                    ReStudioStore.lastSourceUri = sourceUri
                    ReStudioStore.lastApkEntryPath = apkEntry?.zipEntryPath.orEmpty()
                    ReStudioStore.lastApkEntryLabel = apkEntry?.displayLabel.orEmpty()
                    ReStudioStore.lastApkEntrySize = apkEntry?.sizeBytes ?: 0L
                    ReStudioStore.lastApkEntryZipMethod = apkEntry?.zipMethod ?: -1
                    ReMcpController.attachSession(sess)
                    lastLoadTimingBadge = String.format(Locale.US, "%.2fs (restored)", openMs / 1000.0)
                    resetSessionViewState()
                    if (savedDisasmVa != 0L) {
                        disasmStartVa = savedDisasmVa
                        disasmHighlightVa = if (savedDisasmHl != 0L) savedDisasmHl else savedDisasmVa
                    }
                    disasmScopeFunc = savedScope
                    xrefTargetVa = savedXrefVa
                    xrefTargetLabel = savedXrefLabel
                    currentTab = restoredTab
                    if (isAdded && _binding != null) {
                        stopLoadTimer()
                        setLoading(false)
                        updateLibInfoHeader(sess.displayName, newSummary, newDwarf)
                        applyTabChrome()
                        restoreOrRefreshActiveTab()
                    }
                }.onFailure {
                    if (isAdded && _binding != null) {
                        stopLoadTimer()
                        setLoading(false)
                        applyTabChrome()
                        renderEmptyState()
                    }
                }
            }
        }
    }
    private fun hideSearchKeyboard() {
        val b = _binding ?: return
        b.etSearch.clearFocus()
        b.root.requestFocus()
        val ctx = context ?: return
        val imm = ctx.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager ?: return
        val token = b.etSearch.windowToken ?: view?.windowToken ?: return
        imm.hideSoftInputFromWindow(token, 0)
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
        binding.tvResultStatus.text = ""
        binding.tvEmptyState.setText(R.string.re_no_library_sub)
        binding.tvEmptyState.visibility = View.VISIBLE
    }

    private fun setLoading(loading: Boolean) {
        binding.progressLoading.visibility = if (loading) View.VISIBLE else View.GONE
    }

    private fun supportsPagedScroll(tab: Tab): Boolean =
        tab == Tab.STRINGS || tab == Tab.FUNCTIONS || tab == Tab.SYMBOLS

    companion object {
        private const val LIST_CHUNK_SIZE = 200
        private const val DISASM_CHUNK_INSNS = 160
        private const val SCROLL_PREFETCH_THRESHOLD = 30

        private const val STATE_CACHED_PATH = "re_cached_path"
        private const val STATE_DISPLAY_NAME = "re_display_name"
        private const val STATE_SOURCE_URI = "re_source_uri"
        private const val STATE_APK_ENTRY_PATH = "re_apk_entry_path"
        private const val STATE_APK_ENTRY_LABEL = "re_apk_entry_label"
        private const val STATE_APK_ENTRY_SIZE = "re_apk_entry_size"
        private const val STATE_APK_ENTRY_METHOD = "re_apk_entry_method"
        private const val STATE_TAB = "re_tab"
        private const val STATE_DISASM_START = "re_disasm_start"
        private const val STATE_DISASM_HIGHLIGHT = "re_disasm_hl"
        private const val STATE_DISASM_SCOPE = "re_disasm_scope"
        private const val STATE_XREF_VA = "re_xref_va"
        private const val STATE_XREF_LABEL = "re_xref_label"
    }
}
