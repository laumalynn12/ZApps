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
}
