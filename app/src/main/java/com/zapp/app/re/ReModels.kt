package com.zapp.app.re

/**
 * Pure-Kotlin domain models and zero-dependency TSV parsers for RE Studio (r2sr).
 * Kept separate from JNI loading so unit tests run cleanly on the host JVM.
 */
data class LibrarySummary(
    val arch: String,
    val bits: Int,
    val elfKind: String,
    val strippedLabel: String,
    val fileSize: Long,
    val textSize: Long,
    val sectionCount: Int,
    val stringCount: Int,
    val functionCount: Int,
    val symbolCount: Int,
    val entryVa: Long,
    val entryVaHex: String,
)

data class PagedResult<T>(
    val totalCount: Int,
    val items: List<T>,
)

data class SectionItem(
    val name: String,
    val permissions: String,
    val vaHex: String,
    val va: Long,
    val fileOffsetHex: String,
    val sizeBytes: Long,
)

data class StringItem(
    val preview: String,
    val meta: String,
    val vaHex: String,
    val va: Long,
    val fileOffsetHex: String,
)

data class FunctionItem(
    val name: String,
    val meta: String,
    val vaHex: String,
    val va: Long,
    val fileOffsetHex: String,
)

data class SymbolItem(
    val displayName: String,
    val kind: String,
    val vaHex: String,
    val va: Long,
    val fileOffsetHex: String,
)

data class XrefItem(
    val label: String,
    val kindAndOp: String,
    val siteVaHex: String,
    val siteVa: Long,
    val targetVaHex: String,
    val targetVa: Long,
)

data class FlowTargetItem(
    val isCall: Boolean,
    val label: String,
    val op: String,
    val siteVaHex: String,
    val siteVa: Long,
    val targetVaHex: String,
    val targetVa: Long,
)

data class FunctionFlowInfo(
    val funcName: String,
    val startVaHex: String,
    val startVa: Long,
    val endVaHex: String,
    val endVa: Long,
    val fileOffsetHex: String,
    val callersCount: Int,
    val calleesCount: Int,
    val dataRefsCount: Int,
    val callees: List<FlowTargetItem>,
    val dataRefs: List<FlowTargetItem>,
)

data class DisasmRow(
    val vaHex: String,
    val va: Long,
    val fileOffsetHex: String,
    val rawBytesHex: String,
    val mnemonic: String,
    val operands: String,
    val targetVaHex: String,
    val targetVa: Long,
    val comment: String,
    /** 0 = normal, 1 = call, 2 = ret, 3 = branch, 4 = data/string ref */
    val kind: Int,
) {
    val isFollowable: Boolean get() = targetVa != 0L && (kind == 1 || kind == 3 || kind == 4)
}

data class DwarfSummary(
    val hasDwarf: Boolean,
    val cuCount: Int,
    val functionCount: Int,
    val lineRowCount: Int,
    val fileCount: Int,
)

data class DwarfFunctionItem(
    val name: String,
    val location: String,
    val vaHex: String,
    val va: Long,
    val endHex: String,
)

data class DwarfLine(
    val file: String,
    val line: Int,
    val column: Int,
    val functionName: String,
)

object ReTsvParser {

    fun parseHexAddress(text: String): Long? {
        val cleaned = text.trim()
            .removePrefix("0x")
            .removePrefix("0X")
            .removeSuffix("h")
            .removeSuffix("H")
        if (cleaned.isEmpty()) return null
        return runCatching { java.lang.Long.parseUnsignedLong(cleaned, 16) }.getOrNull()
    }

    fun formatHex(value: Long): String = "0x" + java.lang.Long.toUnsignedString(value, 16).uppercase()

    fun formatCompactSize(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(java.util.Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        return String.format(java.util.Locale.US, "%.2f MB", mb)
    }

    fun parseSummary(tsv: String): LibrarySummary? {
        val cols = tsv.trimEnd('\r', '\n').split('\t')
        if (cols.size < 11) return null
        val entryHex = cols[10]
        return LibrarySummary(
            arch = cols[0],
            bits = cols[1].toIntOrNull() ?: 64,
            elfKind = cols[2],
            strippedLabel = cols[3],
            fileSize = cols[4].toLongOrNull() ?: 0L,
            textSize = cols[5].toLongOrNull() ?: 0L,
            sectionCount = cols[6].toIntOrNull() ?: 0,
            stringCount = cols[7].toIntOrNull() ?: 0,
            functionCount = cols[8].toIntOrNull() ?: 0,
            symbolCount = cols[9].toIntOrNull() ?: 0,
            entryVa = parseHexAddress(entryHex) ?: 0L,
            entryVaHex = entryHex,
        )
    }

    fun parseSections(tsv: String): PagedResult<SectionItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 5) return@parsePagedRows null
            val vaHex = cols[2]
            SectionItem(
                name = cols[0],
                permissions = cols[1],
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                fileOffsetHex = cols[3],
                sizeBytes = cols[4].toLongOrNull() ?: 0L,
            )
        }

    fun parseStrings(tsv: String): PagedResult<StringItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 4) return@parsePagedRows null
            val vaHex = cols[2]
            StringItem(
                preview = cols[0],
                meta = cols[1],
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                fileOffsetHex = cols[3],
            )
        }

    fun parseFunctions(tsv: String): PagedResult<FunctionItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 4) return@parsePagedRows null
            val vaHex = cols[2]
            FunctionItem(
                name = cols[0],
                meta = cols[1],
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                fileOffsetHex = cols[3],
            )
        }

    fun parseSymbols(tsv: String): PagedResult<SymbolItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 4) return@parsePagedRows null
            val vaHex = cols[2]
            SymbolItem(
                displayName = cols[0],
                kind = cols[1],
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                fileOffsetHex = cols[3],
            )
        }

    fun parseDwarfSummary(tsv: String): DwarfSummary? {
        val cols = tsv.trimEnd('\r', '\n').split('\t')
        if (cols.size < 5) return null
        return DwarfSummary(
            hasDwarf = cols[0] == "1",
            cuCount = cols[1].toIntOrNull() ?: 0,
            functionCount = cols[2].toIntOrNull() ?: 0,
            lineRowCount = cols[3].toIntOrNull() ?: 0,
            fileCount = cols[4].toIntOrNull() ?: 0,
        )
    }

    fun parseDwarfFunctions(tsv: String): PagedResult<DwarfFunctionItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 4) return@parsePagedRows null
            val vaHex = cols[2]
            DwarfFunctionItem(
                name = cols[0],
                location = cols[1],
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                endHex = cols[3],
            )
        }

    fun parseDwarfLine(tsv: String): DwarfLine? {
        val cols = tsv.trimEnd('\r', '\n').split('\t')
        if (cols.size < 3 || cols[0].isEmpty()) return null
        return DwarfLine(
            file = cols[0],
            line = cols[1].toIntOrNull() ?: 0,
            column = cols[2].toIntOrNull() ?: 0,
            functionName = cols.getOrNull(3).orEmpty(),
        )
    }

    fun parseXrefs(tsv: String): PagedResult<XrefItem> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 4) return@parsePagedRows null
            val siteHex = cols[2]
            val targetHex = cols[3]
            XrefItem(
                label = cols[0],
                kindAndOp = cols[1],
                siteVaHex = siteHex,
                siteVa = parseHexAddress(siteHex) ?: 0L,
                targetVaHex = targetHex,
                targetVa = parseHexAddress(targetHex) ?: 0L,
            )
        }

    fun parseFunctionFlow(tsv: String): FunctionFlowInfo? {
        val lines = tsv.split('\n').filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val header = lines[0].split('\t')
        if (header.size < 7) return null

        val callees = ArrayList<FlowTargetItem>()
        val dataRefs = ArrayList<FlowTargetItem>()

        for (i in 1 until lines.size) {
            val cols = lines[i].split('\t')
            if (cols.size < 5) continue
            val isCall = cols[0] == "CALL"
            val siteHex = cols[3]
            val targetHex = cols[4]
            val item = FlowTargetItem(
                isCall = isCall,
                label = cols[1],
                op = cols[2],
                siteVaHex = siteHex,
                siteVa = parseHexAddress(siteHex) ?: 0L,
                targetVaHex = targetHex,
                targetVa = parseHexAddress(targetHex) ?: 0L,
            )
            if (isCall) callees.add(item) else if (cols[0] == "DATA") dataRefs.add(item)
        }

        val startHex = header[1]
        val endHex = header[2]
        return FunctionFlowInfo(
            funcName = header[0],
            startVaHex = startHex,
            startVa = parseHexAddress(startHex) ?: 0L,
            endVaHex = endHex,
            endVa = parseHexAddress(endHex) ?: 0L,
            fileOffsetHex = header[3],
            callersCount = header[4].toIntOrNull() ?: 0,
            calleesCount = header[5].toIntOrNull() ?: callees.size,
            dataRefsCount = header[6].toIntOrNull() ?: dataRefs.size,
            callees = callees,
            dataRefs = dataRefs,
        )
    }

    fun parseDisasmWindow(tsv: String): PagedResult<DisasmRow> =
        parsePagedRows(tsv) { cols ->
            if (cols.size < 8) return@parsePagedRows null
            val vaHex = cols[0]
            val targetHex = cols[5]
            DisasmRow(
                vaHex = vaHex,
                va = parseHexAddress(vaHex) ?: 0L,
                fileOffsetHex = cols[1],
                rawBytesHex = cols[2],
                mnemonic = cols[3],
                operands = cols[4],
                targetVaHex = targetHex,
                targetVa = parseHexAddress(targetHex) ?: 0L,
                comment = cols[6],
                kind = cols[7].toIntOrNull() ?: 0,
            )
        }

    private inline fun <T> parsePagedRows(
        tsv: String,
        mapper: (List<String>) -> T?,
    ): PagedResult<T> {
        val lines = tsv.split('\n')
        if (lines.isEmpty()) return PagedResult(0, emptyList())
        val total = lines[0].trim().toIntOrNull() ?: 0
        val out = ArrayList<T>((lines.size - 1).coerceAtLeast(0))
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) continue
            val mapped = mapper(line.split('\t'))
            if (mapped != null) out.add(mapped)
        }
        return PagedResult(total, out)
    }

    fun parseFunctionCfg(tsv: String): FunctionCfgInfo? {
        val lines = tsv.split('\n').filter { it.isNotBlank() }
        if (lines.isEmpty()) return null
        val hdr = lines[0].split('\t')
        if (hdr.size < 8 || hdr[0] != "CFG") return null
        val startVa = parseHexAddress(hdr[2]) ?: return null
        val endVa = parseHexAddress(hdr[3]) ?: startVa
        val blocks = ArrayList<CfgBlockInfo>()
        val edges = ArrayList<CfgEdgeInfo>()
        for (i in 1 until lines.size) {
            val p = lines[i].split('\t')
            when (p[0]) {
                "BLK" -> if (p.size >= 7) {
                    blocks.add(
                        CfgBlockInfo(
                            id = p[1].toIntOrNull() ?: blocks.size,
                            startVa = parseHexAddress(p[2]) ?: 0L,
                            startVaHex = p[2],
                            endVa = parseHexAddress(p[3]) ?: 0L,
                            endVaHex = p[3],
                            insnCount = p[4].toIntOrNull() ?: 0,
                            tailKind = p[5],
                            summary = p[6],
                        )
                    )
                }
                "EDG" -> if (p.size >= 6) {
                    edges.add(
                        CfgEdgeInfo(
                            fromBlock = p[1].toIntOrNull() ?: 0,
                            toBlock = p[2].toIntOrNull() ?: -1,
                            toVa = parseHexAddress(p[3]) ?: 0L,
                            toVaHex = p[3],
                            kind = p[4],
                            switchCase = p[5].toIntOrNull() ?: -1,
                        )
                    )
                }
            }
        }
        return FunctionCfgInfo(
            funcName = hdr[1],
            startVa = startVa,
            endVa = endVa,
            blockCount = hdr[4].toIntOrNull() ?: blocks.size,
            edgeCount = hdr[5].toIntOrNull() ?: edges.size,
            switchTables = hdr[6].toIntOrNull() ?: 0,
            truncated = hdr[7] == "1",
            blocks = blocks,
            edges = edges,
        )
    }

    fun parseFunctionDataflow(tsv: String): FunctionDataflowInfo? {
        val lines = tsv.split('\n').filter { it.isNotBlank() }
        if (lines.isEmpty()) return null
        val hdr = lines[0].split('\t')
        if (hdr.size < 8 || hdr[0] != "DF") return null
        val startVa = parseHexAddress(hdr[2]) ?: return null
        val endVa = parseHexAddress(hdr[3]) ?: startVa
        val calls = ArrayList<CallSiteInfo>()
        val accesses = ArrayList<StructAccessInfo>()
        for (i in 1 until lines.size) {
            val p = lines[i].split('\t')
            when (p[0]) {
                "CALL" -> if (p.size >= 9) {
                    calls.add(
                        CallSiteInfo(
                            siteVa = parseHexAddress(p[1]) ?: 0L,
                            siteVaHex = p[1],
                            blockId = p[2].toIntOrNull() ?: 0,
                            mnemonic = p[3],
                            targetVa = parseHexAddress(p[4]) ?: 0L,
                            targetVaHex = p[4],
                            targetLabel = p[5],
                            isIndirect = p[6] == "1",
                            confidence = p[7],
                            args = p[8],
                        )
                    )
                }
                "ACC" -> if (p.size >= 6) {
                    accesses.add(
                        StructAccessInfo(
                            siteVa = parseHexAddress(p[1]) ?: 0L,
                            siteVaHex = p[1],
                            baseArg = p[2],
                            offsetLabel = p[3],
                            widthBytes = p[4].toIntOrNull() ?: 8,
                            mode = p[5],
                        )
                    )
                }
            }
        }
        return FunctionDataflowInfo(
            funcName = hdr[1],
            startVa = startVa,
            endVa = endVa,
            blockCount = hdr[4].toIntOrNull() ?: 0,
            edgeCount = hdr[5].toIntOrNull() ?: 0,
            switchTables = hdr[6].toIntOrNull() ?: 0,
            returnVal = hdr[7],
            callSites = calls,
            structAccesses = accesses,
        )
    }
}

data class CfgBlockInfo(
    val id: Int,
    val startVa: Long,
    val startVaHex: String,
    val endVa: Long,
    val endVaHex: String,
    val insnCount: Int,
    val tailKind: String,
    val summary: String,
)

data class CfgEdgeInfo(
    val fromBlock: Int,
    val toBlock: Int,
    val toVa: Long,
    val toVaHex: String,
    val kind: String,
    val switchCase: Int,
)

data class FunctionCfgInfo(
    val funcName: String,
    val startVa: Long,
    val endVa: Long,
    val blockCount: Int,
    val edgeCount: Int,
    val switchTables: Int,
    val truncated: Boolean,
    val blocks: List<CfgBlockInfo>,
    val edges: List<CfgEdgeInfo>,
)

data class CallSiteInfo(
    val siteVa: Long,
    val siteVaHex: String,
    val blockId: Int,
    val mnemonic: String,
    val targetVa: Long,
    val targetVaHex: String,
    val targetLabel: String,
    val isIndirect: Boolean,
    val confidence: String,
    val args: String,
)

data class StructAccessInfo(
    val siteVa: Long,
    val siteVaHex: String,
    val baseArg: String,
    val offsetLabel: String,
    val widthBytes: Int,
    val mode: String,
)

data class FunctionDataflowInfo(
    val funcName: String,
    val startVa: Long,
    val endVa: Long,
    val blockCount: Int,
    val edgeCount: Int,
    val switchTables: Int,
    val returnVal: String,
    val callSites: List<CallSiteInfo>,
    val structAccesses: List<StructAccessInfo>,
)
