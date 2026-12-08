package com.zapp.app.re

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight MCP server exposing RE Studio native analysis (`ReSession`) over:
 * - Classic MCP HTTP+SSE (`GET /sse` + `POST /message?sessionId=...`)
 * - Streamable HTTP MCP (`POST /mcp` + `GET /mcp` + `DELETE /mcp`)
 */
class ReMcpServer(
    private val backendProvider: () -> McpReBackend?,
    private val onStatusChanged: ((McpServerStatus) -> Unit)? = null,
) {
    interface McpReBackend {
        fun libraryName(): String
        fun getSummaryText(): String
        fun querySectionsText(): String
        fun queryStringsText(query: String, offset: Int, limit: Int): String
        fun queryFunctionsText(query: String, filterIndex: Int, offset: Int, limit: Int): String
        fun querySymbolsText(query: String, filterIndex: Int, offset: Int, limit: Int): String
        fun findXrefsToText(targetVa: Long): String
        fun inspectFunctionText(targetVa: Long): String
        fun disasmWindowText(startVa: Long, count: Int): String
        fun inspectCfgText(targetVa: Long): String
        fun inspectDataflowText(targetVa: Long): String
        fun decompileFunctionText(targetVa: Long, addrComments: Boolean = false): String
        fun offsetToVaText(fileOffset: Long): String
        fun queryDwarfFunctionsText(query: String, offset: Int, limit: Int): String
        fun lookupDwarfLineText(targetVa: Long): String
    }

    data class McpServerConfig(
        val port: Int = DEFAULT_PORT,
        val lanExposed: Boolean = false,
        val authToken: String = "",
    )

    data class McpServerStatus(
        val running: Boolean,
        val port: Int,
        val lanExposed: Boolean,
        val displayHost: String,
        val authToken: String,
        val activeClients: Int,
        val lastError: String = "",
    ) {
        val sseUrl: String get() = "http://$displayHost:$port/sse"
        val httpUrl: String get() = "http://$displayHost:$port/mcp"
    }

    private class SseClient(
        val sessionId: String,
        val socket: Socket,
        private val out: OutputStream,
    ) {
        private val closed = AtomicBoolean(false)

        @Synchronized
        fun sendEvent(event: String?, data: String): Boolean {
            if (closed.get() || socket.isClosed) return false
            return try {
                val sb = StringBuilder(data.length + 32)
                if (event != null) {
                    sb.append("event: ").append(event).append('\n')
                }
                for (line in data.split('\n')) {
                    sb.append("data: ").append(line).append('\n')
                }
                sb.append('\n')
                out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
                out.flush()
                true
            } catch (_: IOException) {
                close()
                false
            }
        }

        @Synchronized
        fun sendComment(comment: String): Boolean {
            if (closed.get() || socket.isClosed) return false
            return try {
                out.write(": $comment\n\n".toByteArray(StandardCharsets.UTF_8))
                out.flush()
                true
            } catch (_: IOException) {
                close()
                false
            }
        }

        fun close() {
            if (closed.compareAndSet(false, true)) {
                runCatching { socket.close() }
            }
        }

        fun isAlive(): Boolean = !closed.get() && !socket.isClosed
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptExecutor: ExecutorService? = null
    private var clientExecutor: ExecutorService? = null
    private var heartbeatExecutor: ScheduledExecutorService? = null
    private val sseClients = ConcurrentHashMap<String, SseClient>()
    private val httpSessions = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    private var currentConfig = McpServerConfig()

    @Volatile
    private var boundPort: Int = DEFAULT_PORT

    @Volatile
    private var lastError: String = ""

    @Synchronized
    fun start(config: McpServerConfig = currentConfig): Result<McpServerStatus> {
        if (running.get()) {
            return Result.success(status())
        }
        val bindAddr = if (config.lanExposed) {
            InetAddress.getByName("0.0.0.0")
        } else {
            InetAddress.getByName("127.0.0.1")
        }
        val socket = try {
            ServerSocket(config.port, 32, bindAddr)
        } catch (e: IOException) {
            lastError = e.message ?: "Bind failed on port ${config.port}"
            notifyStatus()
            return Result.failure(e)
        }

        currentConfig = config
        boundPort = socket.localPort
        serverSocket = socket
        lastError = ""
        running.set(true)

        val clients = Executors.newCachedThreadPool { r ->
            Thread(r, "ZApp-MCP-Client").apply { isDaemon = true }
        }
        val accept = Executors.newSingleThreadExecutor { r ->
            Thread(r, "ZApp-MCP-Accept").apply { isDaemon = true }
        }
        val heartbeat = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "ZApp-MCP-Ping").apply { isDaemon = true }
        }
        clientExecutor = clients
        acceptExecutor = accept
        heartbeatExecutor = heartbeat

        heartbeat.scheduleAtFixedRate({
            var removed = false
            for ((sid, client) in sseClients) {
                if (!client.sendComment("keepalive")) {
                    sseClients.remove(sid)
                    removed = true
                }
            }
            if (removed) notifyStatus()
        }, 15L, 15L, TimeUnit.SECONDS)

        accept.execute {
            while (running.get()) {
                val conn = try {
                    socket.accept()
                } catch (_: SocketException) {
                    break
                } catch (_: IOException) {
                    break
                }
                clients.execute { handleConnection(conn) }
            }
        }

        val st = status()
        onStatusChanged?.invoke(st)
        return Result.success(st)
    }

    @Synchronized
    fun stop() {
        val wasRunning = running.getAndSet(false)
        runCatching { serverSocket?.close() }
        serverSocket = null

        for ((_, client) in sseClients) {
            client.close()
        }
        sseClients.clear()
        httpSessions.clear()

        heartbeatExecutor?.shutdownNow()
        acceptExecutor?.shutdownNow()
        clientExecutor?.shutdownNow()
        heartbeatExecutor = null
        acceptExecutor = null
        clientExecutor = null

        if (wasRunning) {
            notifyStatus()
        }
    }

    @Synchronized
    fun restart(config: McpServerConfig): Result<McpServerStatus> {
        val wasRunning = running.getAndSet(false)
        runCatching { serverSocket?.close() }
        serverSocket = null
        for ((_, client) in sseClients) {
            client.close()
        }
        sseClients.clear()
        httpSessions.clear()
        heartbeatExecutor?.shutdownNow()
        acceptExecutor?.shutdownNow()
        clientExecutor?.shutdownNow()
        heartbeatExecutor = null
        acceptExecutor = null
        clientExecutor = null
        val _ignored = wasRunning
        return start(config)
    }

    fun isRunning(): Boolean = running.get()

    fun status(): McpServerStatus {
        val cfg = currentConfig
        val host = if (cfg.lanExposed) resolveLanIpv4() ?: "127.0.0.1" else "127.0.0.1"
        return McpServerStatus(
            running = running.get(),
            port = if (running.get()) boundPort else cfg.port,
            lanExposed = cfg.lanExposed,
            displayHost = host,
            authToken = cfg.authToken,
            activeClients = sseClients.size,
            lastError = lastError,
        )
    }

    private fun notifyStatus() {
        onStatusChanged?.invoke(status())
    }

    private fun handleConnection(socket: Socket) {
        var keepOpenForSse = false
        try {
            socket.soTimeout = 10_000
            val input = BufferedInputStream(socket.getInputStream())
            val output = socket.getOutputStream()

            val req = readHttpRequest(input) ?: return
            if (req.method == "OPTIONS") {
                writeHttpResponse(output, 204, "No Content", "text/plain", ByteArray(0))
                return
            }

            val requiredToken = currentConfig.authToken.trim()
            if (requiredToken.isNotEmpty() && req.path != "/health") {
                val auth = req.headers["authorization"].orEmpty()
                val queryToken = req.queryParams["token"].orEmpty()
                val bearerOk = auth == "Bearer $requiredToken"
                if (!bearerOk && queryToken != requiredToken) {
                    val err = MiniJson.stringify(
                        mapOf("error" to "Unauthorized: missing or invalid Bearer token")
                    )
                    writeHttpResponse(
                        output,
                        401,
                        "Unauthorized",
                        "application/json",
                        err.toByteArray(StandardCharsets.UTF_8),
                    )
                    return
                }
            }

            when {
                req.method == "GET" && (req.path == "/" || req.path == "/health") -> {
                    val backend = backendProvider()
                    val payload = MiniJson.stringify(
                        mapOf(
                            "name" to SERVER_NAME,
                            "version" to SERVER_VERSION,
                            "running" to true,
                            "libraryLoaded" to (backend != null),
                            "libraryName" to (backend?.libraryName() ?: ""),
                            "sseEndpoint" to "/sse",
                            "httpEndpoint" to "/mcp",
                        )
                    )
                    writeHttpResponse(
                        output,
                        200,
                        "OK",
                        "application/json",
                        payload.toByteArray(StandardCharsets.UTF_8),
                    )
                }

                req.method == "GET" && (req.path == "/sse" || req.path == "/mcp") -> {
                    keepOpenForSse = true
                    socket.soTimeout = 0
                    val sid = UUID.randomUUID().toString().replace("-", "").take(16)
                    val headers = buildString {
                        append("HTTP/1.1 200 OK\r\n")
                        append("Content-Type: text/event-stream; charset=utf-8\r\n")
                        append("Cache-Control: no-cache, no-transform\r\n")
                        append("Connection: keep-alive\r\n")
                        append("Access-Control-Allow-Origin: *\r\n")
                        append("Access-Control-Expose-Headers: Mcp-Session-Id\r\n")
                        append("Mcp-Session-Id: ").append(sid).append("\r\n")
                        append("\r\n")
                    }
                    output.write(headers.toByteArray(StandardCharsets.UTF_8))
                    output.flush()

                    val client = SseClient(sid, socket, out = output)
                    sseClients[sid] = client
                    notifyStatus()

                    val tokParam = if (requiredToken.isNotEmpty() && req.queryParams["token"] == requiredToken) {
                        "&token=$requiredToken"
                    } else {
                        ""
                    }
                    if (!client.sendEvent("endpoint", "/message?sessionId=$sid$tokParam")) {
                        sseClients.remove(sid)
                        client.close()
                        notifyStatus()
                        return
                    }

                    // Keep socket thread waiting cleanly until client drops or server stops.
                    try {
                        while (running.get() && client.isAlive()) {
                            val b = input.read()
                            if (b == -1) break
                        }
                    } catch (_: IOException) {
                    } finally {
                        sseClients.remove(sid)
                        client.close()
                        notifyStatus()
                    }
                }

                req.method == "POST" && (req.path == "/message" || req.path == "/messages") -> {
                    val sid = req.queryParams["sessionId"] ?: req.headers["mcp-session-id"]
                    val bodyStr = String(req.body, StandardCharsets.UTF_8)
                    val rpcResp = handleJsonRpcPayload(bodyStr)
                    val client = if (sid != null) sseClients[sid] else null
                    if (client != null && client.isAlive()) {
                        if (rpcResp != null) {
                            client.sendEvent("message", rpcResp)
                        }
                        writeHttpResponse(
                            output,
                            202,
                            "Accepted",
                            "application/json",
                            "{\"accepted\":true}".toByteArray(StandardCharsets.UTF_8),
                        )
                    } else if (rpcResp != null) {
                        writeHttpResponse(
                            output,
                            200,
                            "OK",
                            "application/json",
                            rpcResp.toByteArray(StandardCharsets.UTF_8),
                        )
                    } else {
                        writeHttpResponse(output, 202, "Accepted", "text/plain", ByteArray(0))
                    }
                }

                req.method == "POST" && req.path == "/mcp" -> {
                    val bodyStr = String(req.body, StandardCharsets.UTF_8)
                    val existingSid = req.headers["mcp-session-id"]
                    val sid = if (!existingSid.isNullOrBlank()) {
                        existingSid
                    } else {
                        UUID.randomUUID().toString().replace("-", "").take(16).also {
                            httpSessions.add(it)
                        }
                    }
                    val rpcResp = handleJsonRpcPayload(bodyStr)
                    val extra = mapOf("Mcp-Session-Id" to sid)
                    if (rpcResp == null) {
                        writeHttpResponse(output, 202, "Accepted", "text/plain", ByteArray(0), extra)
                    } else {
                        writeHttpResponse(
                            output,
                            200,
                            "OK",
                            "application/json",
                            rpcResp.toByteArray(StandardCharsets.UTF_8),
                            extra,
                        )
                    }
                }

                req.method == "DELETE" && req.path == "/mcp" -> {
                    val sid = req.headers["mcp-session-id"]
                    if (sid != null) {
                        httpSessions.remove(sid)
                        sseClients.remove(sid)?.close()
                        notifyStatus()
                    }
                    writeHttpResponse(output, 200, "OK", "application/json", "{\"closed\":true}".toByteArray(StandardCharsets.UTF_8))
                }

                else -> {
                    val msg = MiniJson.stringify(mapOf("error" to "Not found: ${req.method} ${req.path}"))
                    writeHttpResponse(output, 404, "Not Found", "application/json", msg.toByteArray(StandardCharsets.UTF_8))
                }
            }
        } catch (_: Throwable) {
        } finally {
            if (!keepOpenForSse) {
                runCatching { socket.close() }
            }
        }
    }

    internal fun handleJsonRpcPayload(raw: String): String? {
        val parsed = try {
            MiniJson.parse(raw)
        } catch (e: Throwable) {
            return MiniJson.stringify(jsonRpcError(null, -32700, "Parse error: ${e.message}"))
        }
        if (parsed is List<*>) {
            val responses = ArrayList<Map<String, Any?>>()
            for (item in parsed) {
                @Suppress("UNCHECKED_CAST")
                val obj = item as? Map<String, Any?> ?: continue
                handleSingleRequest(obj)?.let { responses.add(it) }
            }
            return if (responses.isEmpty()) null else MiniJson.stringify(responses)
        }
        @Suppress("UNCHECKED_CAST")
        val obj = parsed as? Map<String, Any?>
            ?: return MiniJson.stringify(jsonRpcError(null, -32600, "Invalid Request"))
        return handleSingleRequest(obj)?.let { MiniJson.stringify(it) }
    }

    @Suppress("UNCHECKED_CAST")
    private fun handleSingleRequest(req: Map<String, Any?>): Map<String, Any?>? {
        val id = req["id"]
        val hasId = req.containsKey("id") && id != null
        val method = req["method"] as? String
            ?: return if (hasId) jsonRpcError(id, -32600, "Missing method") else null
        val params = (req["params"] as? Map<String, Any?>).orEmpty()

        // JSON-RPC notifications have no id and expect no response payload.
        if (!hasId || method.startsWith("notifications/")) {
            return null
        }

        val result: Map<String, Any?> = when (method) {
            "initialize" -> {
                val clientProto = params["protocolVersion"] as? String ?: "2024-11-05"
                val negotiated = when (clientProto) {
                    "2025-03-26", "2024-11-05" -> clientProto
                    else -> "2024-11-05"
                }
                mapOf(
                    "protocolVersion" to negotiated,
                    "capabilities" to mapOf(
                        "tools" to mapOf("listChanged" to false)
                    ),
                    "serverInfo" to mapOf(
                        "name" to SERVER_NAME,
                        "version" to SERVER_VERSION,
                    ),
                )
            }
            "ping" -> emptyMap()
            "tools/list" -> mapOf("tools" to toolDefinitions())
            "tools/call" -> executeToolCall(params)
            "resources/list" -> mapOf("resources" to emptyList<Any>())
            "prompts/list" -> mapOf("prompts" to emptyList<Any>())
            else -> return jsonRpcError(id, -32601, "Method not found: $method")
        }

        return mapOf(
            "jsonrpc" to "2.0",
            "id" to id,
            "result" to result,
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun executeToolCall(params: Map<String, Any?>): Map<String, Any?> {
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

    private fun jsonRpcError(id: Any?, code: Int, message: String): Map<String, Any?> = mapOf(
        "jsonrpc" to "2.0",
        "id" to id,
        "error" to mapOf("code" to code, "message" to message),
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

    private fun toolDefinitions(): List<Map<String, Any?>> = listOf(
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

    private fun toolSchema(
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

    private class HttpRequest(
        val method: String,
        val path: String,
        val queryParams: Map<String, String>,
        val headers: Map<String, String>,
        val body: ByteArray,
    )

    private fun readHttpRequest(input: InputStream): HttpRequest? {
        val headerBuf = ByteArrayOutputStream(512)
        var matched = 0
        while (headerBuf.size() < 32_768) {
            val b = input.read()
            if (b == -1) return null
            headerBuf.write(b)
            matched = when {
                (matched == 0 || matched == 2) && b == '\r'.code -> matched + 1
                (matched == 1 || matched == 3) && b == '\n'.code -> matched + 1
                b == '\n'.code -> if (headerBuf.size() >= 2 && headerBuf.toByteArray().let { arr ->
                    arr.size >= 2 && arr[arr.size - 2] == '\n'.code.toByte()
                }) 4 else 0
                else -> 0
            }
            if (matched == 4) break
        }
        val headerText = String(headerBuf.toByteArray(), StandardCharsets.ISO_8859_1)
        val lines = headerText.split("\r\n", "\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null

        val reqParts = lines[0].split(' ', limit = 3)
        if (reqParts.size < 2) return null
        val method = reqParts[0].uppercase()
        val rawTarget = reqParts[1]
        val qIdx = rawTarget.indexOf('?')
        val path = if (qIdx >= 0) rawTarget.substring(0, qIdx) else rawTarget
        val queryMap = LinkedHashMap<String, String>()
        if (qIdx >= 0 && qIdx + 1 < rawTarget.length) {
            for (pair in rawTarget.substring(qIdx + 1).split('&')) {
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    queryMap[pair.substring(0, eq)] = pair.substring(eq + 1)
                } else if (pair.isNotEmpty()) {
                    queryMap[pair] = ""
                }
            }
        }

        val headers = LinkedHashMap<String, String>()
        for (i in 1 until lines.size) {
            val colon = lines[i].indexOf(':')
            if (colon > 0) {
                val k = lines[i].substring(0, colon).trim().lowercase()
                val v = lines[i].substring(colon + 1).trim()
                headers[k] = v
            }
        }

        val contentLen = headers["content-length"]?.toIntOrNull()?.coerceIn(0, 4 * 1024 * 1024) ?: 0
        val body = if (contentLen > 0) {
            val buf = ByteArray(contentLen)
            var off = 0
            while (off < contentLen) {
                val n = input.read(buf, off, contentLen - off)
                if (n <= 0) break
                off += n
            }
            if (off == contentLen) buf else buf.copyOf(off)
        } else {
            ByteArray(0)
        }
        return HttpRequest(method, path, queryMap, headers, body)
    }

    private fun writeHttpResponse(
        out: OutputStream,
        code: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        val sb = StringBuilder(256)
        sb.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("; charset=utf-8\r\n")
        sb.append("Content-Length: ").append(body.size).append("\r\n")
        sb.append("Connection: close\r\n")
        sb.append("Access-Control-Allow-Origin: *\r\n")
        sb.append("Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n")
        sb.append("Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id\r\n")
        sb.append("Access-Control-Expose-Headers: Mcp-Session-Id\r\n")
        for ((k, v) in extraHeaders) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
        if (body.isNotEmpty()) {
            out.write(body)
        }
        out.flush()
    }

    companion object {
        const val DEFAULT_PORT = 8765
        const val SERVER_NAME = "zapp-re-mcp"
        const val SERVER_VERSION = "1.0.0"

        fun generateToken(len: Int = 12): String {
            val alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
            val rnd = SecureRandom()
            return buildString(len) {
                repeat(len) { append(alphabet[rnd.nextInt(alphabet.length)]) }
            }
        }

        fun resolveLanIpv4(): String? {
            return runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null
                var fallback: String? = null
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (!nif.isUp || nif.isLoopback) continue
                    val addrs = nif.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            val ip = addr.hostAddress ?: continue
                            if (nif.name.startsWith("wlan") || ip.startsWith("192.168.") || ip.startsWith("10.")) {
                                return ip
                            }
                            if (fallback == null) fallback = ip
                        }
                    }
                }
                fallback
            }.getOrNull()
        }
    }
}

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

    override fun lookupDwarfLineText(targetVa: Long): String {
        val loc = session.lookupDwarfLine(targetVa)
            ?: return "No DWARF line info at ${ReTsvParser.formatHex(targetVa)}"
        val fn = if (loc.functionName.isNotEmpty()) " in ${loc.functionName}" else ""
        return "${ReTsvParser.formatHex(targetVa)} -> ${loc.file}:${loc.line}:${loc.column}$fn"
    }
}

/**
 * Process-scoped holder keeping the MCP server alive across view recreation until explicitly stopped.
 */
object ReMcpController {
    @Volatile
    private var activeBackend: ReSessionMcpBackend? = null

    private val listeners = CopyOnWriteArrayList<(ReMcpServer.McpServerStatus) -> Unit>()

    val server = ReMcpServer(
        backendProvider = { activeBackend },
        onStatusChanged = { st -> listeners.forEach { it(st) } },
    )

    fun attachSession(session: ReSession?) {
        activeBackend = session?.let { ReSessionMcpBackend(it) }
    }

    fun addListener(listener: (ReMcpServer.McpServerStatus) -> Unit) {
        listeners.addIfAbsent(listener)
    }

    fun removeListener(listener: (ReMcpServer.McpServerStatus) -> Unit) {
        listeners.remove(listener)
    }
}
