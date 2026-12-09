package com.zapp.app.re

import java.util.concurrent.CopyOnWriteArrayList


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
