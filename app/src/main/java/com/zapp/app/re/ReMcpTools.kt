package com.zapp.app.re

object ReMcpToolDefinitions {
    fun toolDefinitions(): List<Map<String, Any?>> = listOf(
        toolSchema(
            name = "get_summary",
            desc = "Get loaded ELF binary summary (arch, bits, stripped status, sizes, counts, entry VA).",
            props = emptyMap(),
            required = emptyList(),
        ),
        toolSchema(
            name = "query_sections",
            desc = "List all ELF sections with permissions, virtual address, file offset, and size.",
            props = emptyMap(),
            required = emptyList(),
        ),
        toolSchema(
            name = "query_strings",
            desc = "Search strings in the opened ELF binary.",
            props = mapOf(
                "query" to mapOf("type" to "string", "description" to "Substring or hex VA filter (empty for all)"),
                "offset" to mapOf("type" to "integer", "description" to "Pagination offset (default 0)"),
                "limit" to mapOf("type" to "integer", "description" to "Max items 1..200 (default 100)"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "query_functions",
            desc = "Search discovered functions (symbols, PLT, unwind tables, Layer-3 prologs/calls).",
            props = mapOf(
                "query" to mapOf("type" to "string", "description" to "Function name substring or hex VA"),
                "filter" to mapOf("type" to "string", "enum" to listOf("all", "named", "sub")),
                "offset" to mapOf("type" to "integer"),
                "limit" to mapOf("type" to "integer"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "query_symbols",
            desc = "Search ELF dynamic/static symbols, imports, exports, and PLT stubs.",
            props = mapOf(
                "query" to mapOf("type" to "string"),
                "filter" to mapOf("type" to "string", "enum" to listOf("all", "imports", "exports")),
                "offset" to mapOf("type" to "integer"),
                "limit" to mapOf("type" to "integer"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "find_xrefs_to",
            desc = "Find all code instructions and data relocations referencing target VA.",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Target virtual address in hex (e.g. 0x12340)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "inspect_function",
            desc = "Inspect function bounds, direct callees, and data/string references at VA.",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Address inside function (hex e.g. 0x12340)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "disasm_window",
            desc = "Disassemble up to 200 instructions starting at start_va with inline symbols, strings, and @got/@plt annotations.",
            props = mapOf(
                "start_va" to mapOf("type" to "string", "description" to "Start VA in hex"),
                "count" to mapOf("type" to "integer", "description" to "Number of instructions 1..200 (default 120)"),
            ),
            required = listOf("start_va"),
        ),
        toolSchema(
            name = "read_bytes",
            desc = "Read raw bytes at a VA as a hex dump (16 bytes/line with ASCII side column). Use to inspect data structures, tables, and relocation slots that disassembly cannot show.",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Virtual address in hex (e.g. 0x12340)"),
                "len" to mapOf("type" to "integer", "description" to "Number of bytes 1..1024 (default 64)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "read_relocated",
            desc = "Read one pointer-sized word at a VA with its relocated value applied (the value the loader would write there, e.g. a RELATIVE reloc addend for a .data.rel.ro slot), annotated with the string/symbol at the target when known. Use to follow pointer chains through registration tables and vtables.",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Virtual address of the pointer slot in hex (e.g. 0x12340)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "inspect_cfg",
            desc = "Build lazy per-function CFG (basic blocks, conditional/loop/tail-call edges, and resolved switch tables).",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Address inside target function (hex)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "inspect_dataflow",
            desc = "Run cross-block dataflow over function CFG to recover indirect calls (GOT/vtable), call arguments, struct field accesses, and return value.",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Address inside target function (hex)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "decompile_function",
            desc = "Generate lightweight C-like pseudo-code for a function at the given VA (read-only, cached LRU, optional line paging).",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Function VA or address inside function (hex e.g. 0x1a2b30)"),
                "addr_comments" to mapOf("type" to "boolean", "description" to "Append // 0xVA comments on statements (default false)"),
                "offset_line" to mapOf("type" to "integer", "description" to "Optional 0-based line offset for large functions"),
                "max_lines" to mapOf("type" to "integer", "description" to "Max lines 1..500 per call (default 300)"),
            ),
            required = listOf("va"),
        ),
        toolSchema(
            name = "offset_to_va",
            desc = "Convert ELF file offset to virtual address.",
            props = mapOf(
                "file_offset" to mapOf("type" to "string", "description" to "File offset in hex (e.g. 0x1000)"),
            ),
            required = listOf("file_offset"),
        ),
        toolSchema(
            name = "query_dwarf_functions",
            desc = "Search DWARF subprograms (name, address range, declaration file:line). Empty when the binary has no DWARF.",
            props = mapOf(
                "query" to mapOf("type" to "string", "description" to "Function name substring or hex VA"),
                "offset" to mapOf("type" to "integer"),
                "limit" to mapOf("type" to "integer"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "lookup_dwarf_line",
            desc = "Map a VA to its DWARF source location (file:line:column and containing DWARF function).",
            props = mapOf(
                "va" to mapOf("type" to "string", "description" to "Address to map (hex e.g. 0x12340)"),
            ),
            required = listOf("va"),
        ),
    )

    fun toolSchema(
        name: String,
        desc: String,
        props: Map<String, Any?>,
        required: List<String>,
    ): Map<String, Any?> = mapOf(
        "name" to name,
        "description" to desc,
        "inputSchema" to mapOf(
            "type" to "object",
            "properties" to props,
            "required" to required,
        ),
    )

}
