package com.zapp.app.re

internal const val LIST_CHUNK_SIZE = 200
internal const val DISASM_CHUNK_INSNS = 160
internal const val SCROLL_PREFETCH_THRESHOLD = 30

internal const val TAG_EXEC_SECTION = 1
internal const val TAG_DATA_SECTION = 2
internal const val TAG_STRING = 3
internal const val TAG_FUNCTION = 4
internal const val TAG_EXPORT_SYMBOL = 5
internal const val TAG_IMPORT_SYMBOL = 6
internal const val TAG_XREF = 7
internal const val TAG_FLOW_CALLER = 8
internal const val TAG_FLOW_CALLEE = 9
internal const val TAG_FLOW_DATA = 10
internal const val TAG_FLOW_BLOCK = 11
internal const val TAG_FLOW_DEEP_CALL = 12
internal const val TAG_FLOW_STRUCT_ACCESS = 13
internal const val TAG_FLOW_INFO = 14

internal typealias Tab = ReStudioStore.Tab
internal typealias FlowKind = ReStudioStore.FlowKind
internal typealias NavSpot = ReStudioStore.NavSpot
internal typealias TabListCache = ReStudioStore.TabListCache
internal typealias DisasmCacheKey = ReStudioStore.DisasmCacheKey
internal typealias CachedFlowBundle = ReStudioStore.CachedFlowBundle
internal typealias DisasmSpotCache = ReStudioStore.DisasmSpotCache
