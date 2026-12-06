package com.zapp.app.re

import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Process-scoped holder for the active RE Studio session, caches, and navigation state.
 * Keeping this outside Fragment/Activity lifecycles ensures switching drawer tabs,
 * opening other activities (e.g. Hex Editor), or view recreation never drops or restarts
 * the loaded library. Holds zero Context/View/Fragment references.
 */
object ReStudioStore {

    enum class Tab { SECTIONS, STRINGS, FUNCTIONS, SYMBOLS, XREFS, DISASM }
    enum class FlowKind { CALLERS, CALLEES, DATA_REFS, CFG_BLOCKS, DEEP_CALLS }

    data class NavSpot(val va: Long, val highlightVa: Long, val label: String)

    data class TabListCache(
        val rows: ArrayList<ReRowUi>,
        val totalCount: Int,
        var loadedCount: Int,
        val query: String,
        val filter: Int,
        val xrefTargetVa: Long = 0L,
        val xrefTargetLabel: String = "",
        val emptyText: String = "",
        var scrollPos: Int = 0,
        var scrollOffset: Int = 0,
    )

    data class DisasmCacheKey(val startVa: Long, val scopeFunc: Boolean)

    data class CachedFlowBundle(
        val flow: FunctionFlowInfo,
        var callers: List<XrefItem>?,
    )

    data class DisasmSpotCache(
        val startVa: Long,
        val scopeFunc: Boolean,
        val rows: ArrayList<DisasmRow>,
        var hasMoreDisasm: Boolean,
        val flow: FunctionFlowInfo?,
        var callers: List<XrefItem>,
        var callersLoaded: Boolean,
        var highlightVa: Long = 0L,
        var scrollPos: Int = 0,
        var scrollOffset: Int = 0,
    )

    class PseudoTabState {
        var activeGen: Int = 0
        var currentVa: Long = 0L
        var currentName: String = ""
        var currentCode: String = ""
        var currentFlags: Int = 0
        var cachedVa: Long = 0L
        var cachedFuncStart: Long = 0L
        var cachedFuncEnd: Long = 0L
        var cachedFlags: Int = -1
        var cachedTargets: Map<String, Long> = emptyMap()
        var addrCommentsEnabled: Boolean = false

        fun reset() {
            activeGen++
            currentVa = 0L
            currentName = ""
            currentCode = ""
            cachedVa = 0L
            cachedFuncStart = 0L
            cachedFuncEnd = 0L
            cachedFlags = -1
            cachedTargets = emptyMap()
        }
    }

    val worker: ExecutorService = Executors.newSingleThreadExecutor()

    @Volatile
    var session: ReSession? = null

    @Volatile
    var summary: LibrarySummary? = null

    var lastOpenedCachedPath: String = ""
    var lastOpenedDisplayName: String = ""
    var lastSourceUri: String = ""
    var lastApkEntryPath: String = ""
    var lastApkEntryLabel: String = ""
    var lastApkEntrySize: Long = 0L
    var lastApkEntryZipMethod: Int = -1
    var lastLoadTimingBadge: String = ""

    var currentTab: Tab = Tab.SECTIONS
    var functionFilter: Int = 0
    var symbolFilter: Int = 0
    val tabQueries = HashMap<Tab, String>()

    val tabListCache = HashMap<Tab, TabListCache>()
    val xrefHistoryCache = lruCache<Long, TabListCache>(16)
    val flowCache = lruCache<Long, CachedFlowBundle>(48)
    val disasmCache = lruCache<DisasmCacheKey, DisasmSpotCache>(24)
    val cfgInfoCache = lruCache<Long, FunctionCfgInfo>(24)
    val dataflowInfoCache = lruCache<Long, FunctionDataflowInfo>(24)

    var loadedCount: Int = 0
    var totalCount: Int = 0
    var hasMoreDisasm: Boolean = false

    var xrefTargetVa: Long = 0L
    var xrefTargetLabel: String = ""

    var disasmStartVa: Long = 0L
    var disasmHighlightVa: Long = 0L
    var disasmScopeFunc: Boolean = true
    var isDisasmPseudoMode: Boolean = false
    var showDisasmBytes: Boolean = false
    var isReaderExpanded: Boolean = false
    var currentFlow: FunctionFlowInfo? = null
    var currentCallers: List<XrefItem> = emptyList()
    var activeFlowDrawer: FlowKind? = null

    val navHistory = ArrayList<NavSpot>()
    var navIndex: Int = -1

    var mcpLanExposed: Boolean = false
    var mcpAuthToken: String = ""

    val pseudoState = PseudoTabState()

    fun hasOpenSession(): Boolean = session?.isOpen == true

    fun isDurableFilePath(path: String): Boolean =
        path.isNotEmpty() &&
            !path.startsWith("/proc/") &&
            !path.startsWith("apk://") &&
            File(path).isFile

    fun resetViewStateForSession(entryVa: Long) {
        loadedCount = 0
        totalCount = 0
        hasMoreDisasm = false
        functionFilter = 0
        symbolFilter = 0
        tabQueries.clear()
        tabListCache.clear()
        xrefHistoryCache.clear()
        flowCache.clear()
        disasmCache.clear()
        cfgInfoCache.clear()
        dataflowInfoCache.clear()
        xrefTargetVa = 0L
        xrefTargetLabel = ""
        disasmStartVa = entryVa
        disasmHighlightVa = entryVa
        currentFlow = null
        currentCallers = emptyList()
        disasmScopeFunc = true
        isDisasmPseudoMode = false
        activeFlowDrawer = null
        navHistory.clear()
        navIndex = -1
        pseudoState.reset()
    }

    private fun <K, V> lruCache(maxEntries: Int): MutableMap<K, V> =
        object : LinkedHashMap<K, V>(maxEntries + 1, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>?): Boolean =
                size > maxEntries
        }
}
