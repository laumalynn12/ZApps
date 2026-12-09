package com.zapp.app.re

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

internal class HttpRequest(
    val method: String,
    val path: String,
    val queryParams: Map<String, String>,
    val headers: Map<String, String>,
    val body: ByteArray,
)

internal fun readHttpRequest(input: InputStream): HttpRequest? {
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

internal fun writeHttpResponse(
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

