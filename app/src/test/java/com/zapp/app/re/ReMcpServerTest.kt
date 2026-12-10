package com.zapp.app.re

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets

class ReMcpServerTest {

    private class FakeBackend : ReMcpServer.McpReBackend {
        override fun libraryName() = "libUE4.so"
        override fun getSummaryText() = "Arch: ARM64 (64-bit)\nFunctions: 237284"
        override fun querySectionsText() = ".text\tR-X\tva=0x1000"
        override fun queryStringsText(query: String, offset: Int, limit: Int) =
            "Strings q=$query off=$offset lim=$limit"
        override fun queryFunctionsText(query: String, filterIndex: Int, offset: Int, limit: Int) =
            "Functions q=$query f=$filterIndex"
        override fun querySymbolsText(query: String, filterIndex: Int, offset: Int, limit: Int) =
            "Symbols q=$query f=$filterIndex"
        override fun findXrefsToText(targetVa: Long) = "Xrefs 0x${targetVa.toString(16)}"
        override fun inspectFunctionText(targetVa: Long) = "Flow 0x${targetVa.toString(16)}"
        override fun disasmWindowText(startVa: Long, count: Int) = "Disasm 0x${startVa.toString(16)} x$count"
        override fun inspectCfgText(targetVa: Long) = "CFG 0x${targetVa.toString(16)}"
        override fun inspectDataflowText(targetVa: Long) = "Dataflow 0x${targetVa.toString(16)}"
        override fun decompileFunctionText(targetVa: Long, addrComments: Boolean) =
            "// 0x${targetVa.toString(16)} fake\nvoid sub_${targetVa.toString(16)}(void) {\n  return;\n}\n"
        override fun offsetToVaText(fileOffset: Long) = "0x${fileOffset.toString(16)} -> 0x2000"
        override fun queryDwarfFunctionsText(query: String, offset: Int, limit: Int) =
            "DWARF functions q=$query off=$offset lim=$limit"
        override fun lookupDwarfLineText(targetVa: Long) = "DwarfLine 0x${targetVa.toString(16)}"
        override fun readBytesText(va: Long, len: Int) = "Bytes 0x${va.toString(16)} x$len"
        override fun readRelocatedText(va: Long) = "Relocated 0x${va.toString(16)}"
    }

    @Test
    fun miniJsonRoundTripsCleanly() {
        val src = mapOf(
            "jsonrpc" to "2.0",
            "id" to 1,
            "nested" to mapOf("ok" to true, "msg" to "line1\n\"quoted\"\\path"),
            "arr" to listOf(10, 20, "x"),
        )
        val json = MiniJson.stringify(src)
        val back = MiniJson.parseObject(json)
        assertEquals("2.0", back["jsonrpc"])
        assertEquals(1L, back["id"])
        @Suppress("UNCHECKED_CAST")
        val nested = back["nested"] as Map<String, Any?>
        assertEquals(true, nested["ok"])
        assertEquals("line1\n\"quoted\"\\path", nested["msg"])
    }

    @Test
    fun servesClassicSseAndStreamableHttpWithStartStop() {
        val server = ReMcpServer(backendProvider = { FakeBackend() })
        val st = server.start(ReMcpServer.McpServerConfig(port = 0, lanExposed = false)).getOrThrow()
        assertTrue(st.running)
        assertTrue(st.port > 0)

        try {
            // 1. Open classic SSE stream and capture assigned endpoint URL
            val sseConn = (URL("http://127.0.0.1:${st.port}/sse").openConnection() as HttpURLConnection).apply {
                readTimeout = 5000
                connectTimeout = 5000
            }
            assertEquals(200, sseConn.responseCode)
            val sseReader = BufferedReader(InputStreamReader(sseConn.inputStream, StandardCharsets.UTF_8))

            val ev1 = sseReader.readLine()
            val data1 = sseReader.readLine()
            sseReader.readLine() // blank separator line
            assertEquals("event: endpoint", ev1)
            assertTrue(data1.startsWith("data: /message?sessionId="))
            val messagePath = data1.removePrefix("data: ").trim()

            // 2. Post tools/list over /message?sessionId=... and read response via SSE stream
            val listReq = """{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}"""
            val postRes = httpPost("http://127.0.0.1:${st.port}$messagePath", listReq)
            assertEquals(202, postRes.first)

            val ev2 = sseReader.readLine()
            val data2 = sseReader.readLine()
            sseReader.readLine()
            assertEquals("event: message", ev2)
            assertTrue(data2.startsWith("data: "))
            val listJson = MiniJson.parseObject(data2.removePrefix("data: "))
            assertEquals(10L, listJson["id"])
            @Suppress("UNCHECKED_CAST")
            val tools = ((listJson["result"] as Map<String, Any?>)["tools"] as List<Map<String, Any?>>)
            assertTrue(tools.any { it["name"] == "disasm_window" })
            assertTrue(tools.any { it["name"] == "inspect_dataflow" })

            sseConn.disconnect()

            // 3. Streamable HTTP (/mcp) initialize + tools/call
            val initReq = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"""
            val initRes = httpPost("http://127.0.0.1:${st.port}/mcp", initReq)
            assertEquals(200, initRes.first)
            val initObj = MiniJson.parseObject(initRes.second)
            assertEquals(1L, initObj["id"])
            assertNotNull(initRes.third)

            val callReq = """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inspect_dataflow","arguments":{"va":"0x1234"}}}"""
            val callRes = httpPost("http://127.0.0.1:${st.port}/mcp", callReq, sid = initRes.third)
            assertEquals(200, callRes.first)
            val callObj = MiniJson.parseObject(callRes.second)
            @Suppress("UNCHECKED_CAST")
            val content = ((callObj["result"] as Map<String, Any?>)["content"] as List<Map<String, Any?>>)
            assertEquals("Dataflow 0x1234", content[0]["text"])
        } finally {
            server.stop()
        }

        assertFalse(server.isRunning())
        // Verify restart works cleanly after stop
        val st2 = server.start(ReMcpServer.McpServerConfig(port = 0, lanExposed = false)).getOrThrow()
        assertTrue(st2.running)
        server.stop()
    }

    @Test
    fun enforcesBearerTokenWhenConfigured() {
        val server = ReMcpServer(backendProvider = { FakeBackend() })
        val st = server.start(
            ReMcpServer.McpServerConfig(port = 0, lanExposed = false, authToken = "secret123")
        ).getOrThrow()
        try {
            val unauth = httpPost(
                "http://127.0.0.1:${st.port}/mcp",
                """{"jsonrpc":"2.0","id":1,"method":"ping"}""",
            )
            assertEquals(401, unauth.first)

            val auth = httpPost(
                "http://127.0.0.1:${st.port}/mcp",
                """{"jsonrpc":"2.0","id":1,"method":"ping"}""",
                bearer = "secret123",
            )
            assertEquals(200, auth.first)
        } finally {
            server.stop()
        }
    }

    private fun httpPost(
        url: String,
        body: String,
        sid: String? = null,
        bearer: String? = null,
    ): Triple<Int, String, String?> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 5000
            readTimeout = 5000
            setRequestProperty("Content-Type", "application/json")
            if (sid != null) setRequestProperty("Mcp-Session-Id", sid)
            if (bearer != null) setRequestProperty("Authorization", "Bearer $bearer")
        }
        conn.outputStream.use { it.write(body.toByteArray(StandardCharsets.UTF_8)) }
        val code = conn.responseCode
        val stream = if (code >= 400) conn.errorStream else conn.inputStream
        val text = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }.orEmpty()
        val resSid = conn.getHeaderField("Mcp-Session-Id")
        conn.disconnect()
        return Triple(code, text, resSid)
    }
}
