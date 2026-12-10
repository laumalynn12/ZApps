package com.zapp.app.re

internal object ReMcpToolExecutor {
    fun execute(backendProvider: () -> ReMcpServer.McpReBackend?, params: Map<String, Any?>): Map<String, Any?> {
        val name = params["name"] as? String
            ?: return toolResult("Missing tool name", isError = true)
        val args = (params["arguments"] as? Map<String, Any?>).orEmpty()
        val backend = backendProvider()
            ?: return toolResult(
                "No .so library is currently open in RE Studio. Open an ELF/APK in RE Studio on the phone first.",
                isError = true,
            )

        return try {
            val text = when (name) {
                "get_summary" -> backend.getSummaryText()
                "query_sections" -> backend.querySectionsText()
                "query_strings" -> {
                    val q = args["query"]?.toString().orEmpty()
                    val off = asInt(args["offset"], 0).coerceAtLeast(0)
                    val lim = asInt(args["limit"], 100).coerceIn(1, 200)
                    backend.queryStringsText(q, off, lim)
                }
                "query_functions" -> {
                    val q = args["query"]?.toString().orEmpty()
                    val filter = when (args["filter"]?.toString()?.lowercase()) {
                        "named" -> 1
                        "sub", "unnamed" -> 2
                        else -> 0
                    }
                    val off = asInt(args["offset"], 0).coerceAtLeast(0)
                    val lim = asInt(args["limit"], 100).coerceIn(1, 200)
                    backend.queryFunctionsText(q, filter, off, lim)
                }
                "query_symbols" -> {
                    val q = args["query"]?.toString().orEmpty()
                    val filter = when (args["filter"]?.toString()?.lowercase()) {
                        "imports", "import" -> 1
                        "exports", "export" -> 2
                        else -> 0
                    }
                    val off = asInt(args["offset"], 0).coerceAtLeast(0)
                    val lim = asInt(args["limit"], 100).coerceIn(1, 200)
                    backend.querySymbolsText(q, filter, off, lim)
                }
                "find_xrefs_to" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address (expected 0x... hex or integer)", isError = true)
                    backend.findXrefsToText(va)
                }
                "inspect_function" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    backend.inspectFunctionText(va)
                }
                "disasm_window" -> {
                    val va = parseVaArg(args["start_va"] ?: args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'start_va' address", isError = true)
                    val count = asInt(args["count"], 120).coerceIn(1, 200)
                    backend.disasmWindowText(va, count)
                }
                "read_bytes" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    val len = asInt(args["len"], 64).coerceIn(1, 1024)
                    backend.readBytesText(va, len)
                }
                "read_relocated" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    backend.readRelocatedText(va)
                }
                "inspect_cfg" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    backend.inspectCfgText(va)
                }
                "inspect_dataflow" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    backend.inspectDataflowText(va)
                }
                "decompile_function" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    val addrCmt = args["addr_comments"] == true
                    val full = backend.decompileFunctionText(va, addrCmt)
                    val offset = asInt(args["offset_line"], 0).coerceAtLeast(0)
                    val limit = asInt(args["max_lines"], 300).coerceIn(1, 500)
                    val lines = full.lines()
                    if (offset == 0 && lines.size <= limit) {
                        full
                    } else if (offset >= lines.size) {
                        "// End of pseudo-code (${lines.size} total lines at ${ReTsvParser.formatHex(va)})"
                    } else {
                        val end = (offset + limit).coerceAtMost(lines.size)
                        buildString {
                            appendLine("// lines ${offset + 1}..$end of ${lines.size}")
                            for (i in offset until end) {
                                appendLine(lines[i])
                            }
                        }
                    }
                }
                "offset_to_va" -> {
                    val off = parseVaArg(args["file_offset"] ?: args["offset"])
                        ?: return toolResult("Invalid or missing 'file_offset'", isError = true)
                    backend.offsetToVaText(off)
                }
                "query_dwarf_functions" -> {
                    val q = args["query"]?.toString().orEmpty()
                    val off = asInt(args["offset"], 0).coerceAtLeast(0)
                    val lim = asInt(args["limit"], 100).coerceIn(1, 200)
                    backend.queryDwarfFunctionsText(q, off, lim)
                }
                "lookup_dwarf_line" -> {
                    val va = parseVaArg(args["va"] ?: args["address"])
                        ?: return toolResult("Invalid or missing 'va' address", isError = true)
                    backend.lookupDwarfLineText(va)
                }
                else -> return toolResult("Unknown tool: $name", isError = true)
            }
            toolResult(text, isError = false)
        } catch (t: Throwable) {
            toolResult("Tool '$name' failed: ${t.message ?: t.javaClass.simpleName}", isError = true)
        }
    }

    private fun toolResult(text: String, isError: Boolean): Map<String, Any?> = mapOf(
        "content" to listOf(mapOf("type" to "text", "text" to text)),
        "isError" to isError,
    )

    private fun asInt(v: Any?, fallback: Int): Int = when (v) {
        is Number -> v.toInt()
        is String -> v.trim().toIntOrNull() ?: fallback
        else -> fallback
    }

    private fun parseVaArg(v: Any?): Long? = when (v) {
        is Number -> v.toLong()
        is String -> ReTsvParser.parseHexAddress(v)
        else -> null
    }

}
