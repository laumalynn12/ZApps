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
        fun readBytesText(va: Long, len: Int): String
        fun readRelocatedText(va: Long): String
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
            "tools/list" -> mapOf("tools" to ReMcpToolDefinitions.toolDefinitions())
            "tools/call" -> ReMcpToolExecutor.execute(backendProvider, params)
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
    private fun jsonRpcError(id: Any?, code: Int, message: String): Map<String, Any?> = mapOf(
        "jsonrpc" to "2.0",
        "id" to id,
        "error" to mapOf("code" to code, "message" to message),
    )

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
