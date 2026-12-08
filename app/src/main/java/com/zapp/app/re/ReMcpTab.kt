package com.zapp.app.re

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Build
import android.os.Handler
import android.view.LayoutInflater
import android.view.View
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentReStudioBinding

/** Controller for the RE Studio MCP chip, quick toggle, and server dialog. */
class ReMcpTabController(
    private val fragment: Fragment,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val launchNotificationPermission: () -> Unit,
    private val onCopyText: (String, String) -> Unit,
) {

    private var mcpLanExposed: Boolean
        get() = ReStudioStore.mcpLanExposed
        set(value) { ReStudioStore.mcpLanExposed = value }

    private var mcpAuthToken: String
        get() = ReStudioStore.mcpAuthToken
        set(value) { ReStudioStore.mcpAuthToken = value }

    fun updateMcpChipUi(st: ReMcpServer.McpServerStatus) {
        val ctx = fragment.context ?: return
        val binding = getBinding() ?: return
        if (st.running) {
            binding.btnMcpToggle.setBackgroundResource(R.drawable.bg_re_tab_active)
            binding.btnMcpToggle.setTextColor(ContextCompat.getColor(ctx, R.color.teal))
            binding.btnMcpToggle.text = if (st.activeClients > 0) {
                "MCP:${st.activeClients}"
            } else {
                fragment.getString(R.string.re_mcp_btn_on)
            }
        } else {
            binding.btnMcpToggle.setBackgroundResource(R.drawable.bg_re_tab_inactive)
            binding.btnMcpToggle.setTextColor(ContextCompat.getColor(ctx, R.color.text_secondary))
            binding.btnMcpToggle.text = fragment.getString(R.string.re_mcp_btn)
        }
    }

    private fun startMcpServerWithService(): Result<ReMcpServer.McpServerStatus> {
        val ctx = fragment.requireContext()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            launchNotificationPermission()
        }
        val res = ReMcpController.server.start(
            ReMcpServer.McpServerConfig(
                port = ReMcpServer.DEFAULT_PORT,
                lanExposed = mcpLanExposed,
                authToken = mcpAuthToken,
            )
        )
        res.onSuccess {
            ReMcpForegroundService.startOrUpdate(ctx.applicationContext)
        }
        return res
    }

    private fun stopMcpServerWithService() {
        ReMcpController.server.stop()
        fragment.context?.applicationContext?.let { ReMcpForegroundService.stop(it) }
    }

    fun toggleMcpQuick() {
        val ctx = fragment.context ?: return
        val srv = ReMcpController.server
        if (srv.isRunning()) {
            stopMcpServerWithService()
            Toast.makeText(ctx, "MCP server stopped", Toast.LENGTH_SHORT).show()
        } else {
            startMcpServerWithService()
                .onSuccess { st ->
                    Toast.makeText(ctx, "MCP running: ${st.sseUrl}", Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(ctx, "MCP error: ${err.message}", Toast.LENGTH_LONG).show()
                }
        }
    }

    fun showMcpServerDialog() {
        val ctx = fragment.context ?: return
        val srv = ReMcpController.server
        val currentSt = srv.status()
        mcpLanExposed = currentSt.lanExposed
        if (currentSt.authToken.isNotEmpty()) mcpAuthToken = currentSt.authToken

        val view = LayoutInflater.from(ctx).inflate(R.layout.dialog_re_mcp, null)
        val tvBadge = view.findViewById<TextView>(R.id.tvMcpBadge)
        val btnLocal = view.findViewById<TextView>(R.id.btnMcpModeLocal)
        val btnLan = view.findViewById<TextView>(R.id.btnMcpModeLan)
        val tvToken = view.findViewById<TextView>(R.id.tvMcpTokenValue)
        val btnToggleAuth = view.findViewById<TextView>(R.id.btnMcpToggleAuth)
        val rowSse = view.findViewById<View>(R.id.rowMcpSse)
        val tvSseUrl = view.findViewById<TextView>(R.id.tvMcpSseUrl)
        val rowHttp = view.findViewById<View>(R.id.rowMcpHttp)
        val tvHttpUrl = view.findViewById<TextView>(R.id.tvMcpHttpUrl)
        val btnCopyConfig = view.findViewById<TextView>(R.id.btnMcpCopyConfig)
        val btnClose = view.findViewById<TextView>(R.id.btnMcpClose)
        val btnStartStop = view.findViewById<TextView>(R.id.btnMcpStartStop)

        val teal = ContextCompat.getColor(ctx, R.color.teal)
        val muted = ContextCompat.getColor(ctx, R.color.text_secondary)
        val pink = ContextCompat.getColor(ctx, R.color.pink)

        fun renderDialogState() {
            val st = srv.status()
            val previewHost = if (mcpLanExposed) {
                ReMcpServer.resolveLanIpv4() ?: "127.0.0.1"
            } else {
                "127.0.0.1"
            }
            val effectivePort = st.port
            val sseUrl = "http://$previewHost:$effectivePort/sse"
            val httpUrl = "http://$previewHost:$effectivePort/mcp"

            tvSseUrl.text = sseUrl
            tvHttpUrl.text = httpUrl

            if (st.running) {
                tvBadge.text = if (st.activeClients > 0) {
                    "${fragment.getString(R.string.re_mcp_running)} • ${st.activeClients}"
                } else {
                    fragment.getString(R.string.re_mcp_running)
                }
                tvBadge.setBackgroundResource(R.drawable.bg_re_tab_active)
                tvBadge.setTextColor(teal)
                btnStartStop.text = fragment.getString(R.string.re_mcp_stop)
                btnStartStop.setTextColor(pink)
            } else {
                tvBadge.text = fragment.getString(R.string.re_mcp_stopped)
                tvBadge.setBackgroundResource(R.drawable.bg_re_tab_inactive)
                tvBadge.setTextColor(muted)
                btnStartStop.text = fragment.getString(R.string.re_mcp_start)
                btnStartStop.setTextColor(teal)
            }

            btnLocal.setBackgroundResource(
                if (!mcpLanExposed) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
            )
            btnLocal.setTextColor(if (!mcpLanExposed) teal else muted)
            btnLan.setBackgroundResource(
                if (mcpLanExposed) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
            )
            btnLan.setTextColor(if (mcpLanExposed) teal else muted)

            tvToken.text = if (mcpAuthToken.isNotEmpty()) {
                "Bearer $mcpAuthToken"
            } else {
                fragment.getString(R.string.re_mcp_token_off)
            }
        }

        val dialogListener: (ReMcpServer.McpServerStatus) -> Unit = {
            mainHandler.post { if (fragment.isAdded) renderDialogState() }
        }
        ReMcpController.addListener(dialogListener)
        renderDialogState()

        val dialog = AlertDialog.Builder(ctx)
            .setView(view)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.setOnDismissListener {
            ReMcpController.removeListener(dialogListener)
        }

        btnLocal.setOnClickListener {
            mcpLanExposed = false
            if (srv.isRunning()) {
                srv.restart(ReMcpServer.McpServerConfig(ReMcpServer.DEFAULT_PORT, false, mcpAuthToken))
                    .onSuccess { ReMcpForegroundService.startOrUpdate(ctx.applicationContext) }
            }
            renderDialogState()
        }
        btnLan.setOnClickListener {
            mcpLanExposed = true
            if (mcpAuthToken.isEmpty()) {
                mcpAuthToken = ReMcpServer.generateToken(10)
            }
            if (srv.isRunning()) {
                srv.restart(ReMcpServer.McpServerConfig(ReMcpServer.DEFAULT_PORT, true, mcpAuthToken))
                    .onSuccess { ReMcpForegroundService.startOrUpdate(ctx.applicationContext) }
            }
            renderDialogState()
        }
        btnToggleAuth.setOnClickListener {
            mcpAuthToken = if (mcpAuthToken.isEmpty()) ReMcpServer.generateToken(10) else ""
            if (srv.isRunning()) {
                srv.restart(ReMcpServer.McpServerConfig(ReMcpServer.DEFAULT_PORT, mcpLanExposed, mcpAuthToken))
                    .onSuccess { ReMcpForegroundService.startOrUpdate(ctx.applicationContext) }
            }
            renderDialogState()
        }
        rowSse.setOnClickListener { onCopyText(tvSseUrl.text.toString(), "MCP SSE URL") }
        rowHttp.setOnClickListener { onCopyText(tvHttpUrl.text.toString(), "MCP HTTP URL") }
        btnCopyConfig.setOnClickListener {
            val host = if (mcpLanExposed) ReMcpServer.resolveLanIpv4() ?: "127.0.0.1" else "127.0.0.1"
            val headersMap = if (mcpAuthToken.isNotEmpty()) {
                mapOf("Authorization" to "Bearer $mcpAuthToken")
            } else {
                emptyMap()
            }
            val serverObj = LinkedHashMap<String, Any?>().apply {
                put("url", "http://$host:${srv.status().port}/sse")
                if (headersMap.isNotEmpty()) put("headers", headersMap)
            }
            val cfgJson = MiniJson.stringify(mapOf("mcpServers" to mapOf("zapp-re" to serverObj)))
            val text = if (!mcpLanExposed) {
                "# Run on PC first:\n# adb forward tcp:${srv.status().port} tcp:${srv.status().port}\n$cfgJson"
            } else {
                cfgJson
            }
            onCopyText(text, "MCP config")
        }
        btnClose.setOnClickListener { dialog.dismiss() }
        btnStartStop.setOnClickListener {
            if (srv.isRunning()) {
                stopMcpServerWithService()
            } else {
                startMcpServerWithService().onFailure { err ->
                    Toast.makeText(ctx, "Failed to start MCP: ${err.message}", Toast.LENGTH_LONG).show()
                }
            }
            renderDialogState()
        }

        dialog.show()
    }
}
