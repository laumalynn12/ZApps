package com.zapp.app.re

/**
 * Thread-safe backend adapter backing `ReMcpServer` with the live `ReSession`.
 */
class ReSessionMcpBackend(private val session: ReSession) : ReMcpServer.McpReBackend {
    override fun libraryName(): String = session.displayName

    override fun getSummaryText(): String {
        val s = session.getSummary() ?: return "Unavailable summary"
        return buildString {
            appendLine("Library: ${session.displayName}")
            appendLine("Arch: ${s.arch} (${s.bits}-bit)")
            appendLine("ELF Type: ${s.elfKind}")
            appendLine("Symbols: ${s.strippedLabel}")
            appendLine("File Size: ${ReTsvParser.formatCompactSize(s.fileSize)} (${s.fileSize} bytes)")
            appendLine(".text Size: ${ReTsvParser.formatCompactSize(s.textSize)}")
            appendLine("Sections: ${s.sectionCount}")
            appendLine("Strings: ${s.stringCount}")
            appendLine("Functions: ${s.functionCount}")
            appendLine("Symbols total: ${s.symbolCount}")
            appendLine("Entry VA: ${s.entryVaHex}")
            val dwarf = session.getDwarfSummary()
            if (dwarf != null && dwarf.hasDwarf) {
                appendLine("DWARF: ${dwarf.cuCount} CUs, ${dwarf.functionCount} functions, ${dwarf.lineRowCount} line rows, ${dwarf.fileCount} files")
            } else {
                appendLine("DWARF: none")
            }
        }
    }

    override fun querySectionsText(): String {
        val res = session.querySections()
        return buildString {
            appendLine("Sections (${res.totalCount}):")
            for (sec in res.items) {
                appendLine("${sec.name}\t${sec.permissions}\tva=${sec.vaHex}\toff=${sec.fileOffsetHex}\tsize=${sec.sizeBytes}")
            }
        }
    }

    override fun queryStringsText(query: String, offset: Int, limit: Int): String {
        val res = session.queryStrings(query, offset, limit)
        return buildString {
            appendLine("Strings (total=${res.totalCount}, showing=${res.items.size}, offset=$offset):")
            for (st in res.items) {
                appendLine("${st.vaHex}\t${st.meta}\toff=${st.fileOffsetHex}\t\"${st.preview}\"")
            }
        }
    }

    override fun queryFunctionsText(query: String, filterIndex: Int, offset: Int, limit: Int): String {
        val res = session.queryFunctions(query, filterIndex, offset, limit)
        return buildString {
            appendLine("Functions (total=${res.totalCount}, showing=${res.items.size}, offset=$offset):")
            for (fn in res.items) {
                appendLine("${fn.vaHex}\t${fn.name}\t${fn.meta}\toff=${fn.fileOffsetHex}")
            }
        }
    }

    override fun querySymbolsText(query: String, filterIndex: Int, offset: Int, limit: Int): String {
        val res = session.querySymbols(query, filterIndex, offset, limit)
        return buildString {
            appendLine("Symbols (total=${res.totalCount}, showing=${res.items.size}, offset=$offset):")
            for (sym in res.items) {
                appendLine("${sym.vaHex}\t${sym.kind}\t${sym.displayName}\toff=${sym.fileOffsetHex}")
            }
        }
    }

    override fun findXrefsToText(targetVa: Long): String {
        val res = session.findXrefsTo(targetVa)
        return buildString {
            appendLine("Xrefs to ${ReTsvParser.formatHex(targetVa)} (total=${res.totalCount}, showing=${res.items.size}):")
            for (xr in res.items) {
                appendLine("${xr.siteVaHex}\t${xr.label}\t${xr.kindAndOp}\t-> ${xr.targetVaHex}")
            }
        }
    }

    override fun inspectFunctionText(targetVa: Long): String {
        val flow = session.inspectFunction(targetVa)
            ?: return "No function flow found at ${ReTsvParser.formatHex(targetVa)}"
        return buildString {
            appendLine("${flow.funcName}  [${flow.startVaHex}..${flow.endVaHex})  file_off=${flow.fileOffsetHex}")
            appendLine("Callees (${flow.callees.size}):")
            for (c in flow.callees) {
                appendLine("  ${c.siteVaHex}: ${c.op} ${c.label} (${c.targetVaHex})")
            }
            appendLine("Data Refs (${flow.dataRefs.size}):")
            for (d in flow.dataRefs) {
                appendLine("  ${d.siteVaHex}: ${d.op} ${d.label} (${d.targetVaHex})")
            }
        }
    }

    override fun disasmWindowText(startVa: Long, count: Int): String {
        val res = session.disasmWindow(startVa, count)
        return buildString {
            appendLine("Disasm from ${ReTsvParser.formatHex(startVa)} (${res.items.size} insns):")
            for (row in res.items) {
                val cmt = if (row.comment.isNotEmpty()) "  ; ${row.comment}" else ""
                appendLine("${row.vaHex}  ${row.rawBytesHex.padEnd(12)} ${row.mnemonic.padEnd(8)} ${row.operands}$cmt")
            }
        }
    }

    override fun inspectCfgText(targetVa: Long): String {
        val cfg = session.inspectCfg(targetVa)
            ?: return "No CFG available at ${ReTsvParser.formatHex(targetVa)}"
        return buildString {
            appendLine("CFG ${cfg.funcName} [${ReTsvParser.formatHex(cfg.startVa)}..${ReTsvParser.formatHex(cfg.endVa)}) blocks=${cfg.blockCount} edges=${cfg.edgeCount} switches=${cfg.switchTables} truncated=${cfg.truncated}")
            for (b in cfg.blocks) {
                appendLine("  B${b.id} [${b.startVaHex}..${b.endVaHex}) insns=${b.insnCount} tail=${b.tailKind} (${b.summary})")
            }
            for (e in cfg.edges) {
                val dst = if (e.toBlock >= 0) "B${e.toBlock} (${e.toVaHex})" else e.toVaHex
                val sw = if (e.switchCase >= 0) " case=${e.switchCase}" else ""
                appendLine("  B${e.fromBlock} -> $dst [${e.kind}$sw]")
            }
        }
    }

    override fun inspectDataflowText(targetVa: Long): String {
        val df = session.inspectDataflow(targetVa)
            ?: return "No dataflow available at ${ReTsvParser.formatHex(targetVa)}"
        return buildString {
            appendLine("Dataflow ${df.funcName} [${ReTsvParser.formatHex(df.startVa)}..${ReTsvParser.formatHex(df.endVa)}) return=${df.returnVal.ifBlank { "<unknown>" }}")
            appendLine("Call Sites (${df.callSites.size}):")
            for (c in df.callSites) {
                val ind = if (c.isIndirect) " [INDIRECT ${c.confidence}]" else ""
                val args = if (c.args.isNotEmpty()) " args=(${c.args})" else ""
                appendLine("  ${c.siteVaHex} [B${c.blockId}] ${c.mnemonic} ${c.targetLabel}$ind$args")
            }
            appendLine("Struct Field Accesses (${df.structAccesses.size}):")
            for (a in df.structAccesses) {
                appendLine("  ${a.siteVaHex}: ${a.baseArg}${a.offsetLabel} (${a.widthBytes}B ${a.mode})")
            }
        }
    }

    override fun decompileFunctionText(targetVa: Long, addrComments: Boolean): String {
        val flags = if (addrComments) 1 else 0
        return session.decompileFunction(targetVa, flags)
            .getOrElse { err ->
                throw IllegalStateException("Unable to decompile ${ReTsvParser.formatHex(targetVa)}: $err")
            }
    }

    override fun offsetToVaText(fileOffset: Long): String {
        val va = session.offsetToVa(fileOffset)
            ?: return "Offset ${ReTsvParser.formatHex(fileOffset)} does not map to any loaded VA"
        return "${ReTsvParser.formatHex(fileOffset)} -> ${ReTsvParser.formatHex(va)}"
    }

    override fun queryDwarfFunctionsText(query: String, offset: Int, limit: Int): String {
        val res = session.queryDwarfFunctions(query, offset, limit)
        return buildString {
            appendLine("DWARF functions (total=${res.totalCount}, showing=${res.items.size}, offset=$offset):")
            for (fn in res.items) {
                val loc = if (fn.location.isNotEmpty()) "\t${fn.location}" else ""
                appendLine("${fn.vaHex}\t${fn.name}$loc\tend=${fn.endHex}")
            }
        }
    }

    override fun readBytesText(va: Long, len: Int): String {
        val text = session.readBytes(va, len)
        if (text.isBlank()) return "No bytes readable at ${ReTsvParser.formatHex(va)}"
        return text.trimEnd()
    }

    override fun readRelocatedText(va: Long): String {
        val text = session.readRelocated(va)
        if (text.isBlank()) return "No relocated word readable at ${ReTsvParser.formatHex(va)}"
        return text.trimEnd()
    }

    override fun lookupDwarfLineText(targetVa: Long): String {
        val loc = session.lookupDwarfLine(targetVa)
            ?: return "No DWARF line info at ${ReTsvParser.formatHex(targetVa)}"
        val fn = if (loc.functionName.isNotEmpty()) " in ${loc.functionName}" else ""
        return "${ReTsvParser.formatHex(targetVa)} -> ${loc.file}:${loc.line}:${loc.column}$fn"
    }
}
