package com.zapp.app.terminal

import android.content.Context
import com.zapp.app.R

data class AiTool(
    val id: String,
    val name: String,
    val iconRes: Int,
    val command: String,
    val binPaths: List<String>,
    val installUrl: String,
    val installShell: String = "bash",
    val installEnv: String = "",
)

object AiTools {

    val all: List<AiTool> = listOf(
        AiTool(
            id = "opencode",
            name = "OpenCode",
            iconRes = R.drawable.ic_tool_opencode,
            command = "opencode",
            binPaths = listOf("/root/.opencode/bin/opencode", "/root/.local/bin/opencode"),
            installUrl = "https://opencode.ai/v2/install",
        ),
        AiTool(
            id = "claude-code",
            name = "Claude Code",
            iconRes = R.drawable.ic_tool_claude,
            command = "claude",
            binPaths = listOf("/root/.local/bin/claude", "/usr/bin/claude"),
            installUrl = "https://claude.ai/install.sh",
        ),
        AiTool(
            id = "antigravity",
            name = "Google Antigravity",
            iconRes = R.drawable.ic_tool_antigravity,
            command = "agy",
            binPaths = listOf("/root/.local/bin/agy", "/usr/local/bin/agy"),
            installUrl = "https://antigravity.google/cli/install.sh",
        ),
        AiTool(
            id = "hermes-agent",
            name = "Hermes Agent",
            iconRes = R.drawable.ic_tool_hermes,
            command = "hermes",
            binPaths = listOf("/root/.local/bin/hermes", "/usr/local/bin/hermes"),
            installUrl = "https://hermes-agent.nousresearch.com/install.sh",
        ),
        AiTool(
            id = "codex",
            name = "Codex",
            iconRes = R.drawable.ic_tool_codex,
            command = "codex",
            binPaths = listOf("/root/.local/bin/codex", "/usr/local/bin/codex"),
            installUrl = "https://chatgpt.com/codex/install.sh",
            installShell = "sh",
            installEnv = "CODEX_NON_INTERACTIVE=1 ",
        ),
    )

    fun isInstalled(context: Context, distro: Distro, tool: AiTool): Boolean {
        val rootfs = ProotConfig.rootfsDir(context, distro)
        return tool.binPaths.any { ProotConfig.guestPathExists(rootfs, it) }
    }

    fun launchCommand(distro: Distro, tool: AiTool): String {
        val env = if (tool.id == "claude-code" && distro.packageManager == PackageManager.APK) {
            "USE_BUILTIN_RIPGREP=0 "
        } else {
            ""
        }
        return "$PATH_EXPORT; ${env}${tool.command}"
    }

    fun installCommand(distro: Distro, tool: AiTool): String {
        val deps = dependencies(distro, tool)
        val check = tool.binPaths.joinToString(" || ") { "test -x $it" }
        return "$PATH_EXPORT; echo 'Memasang ${tool.name}...'; " +
            "$deps && curl -fsSL ${tool.installUrl} | ${tool.installEnv}${tool.installShell}; " +
            "if $check; then echo '${tool.name} terinstall. Ketuk lagi di Tools untuk membuka.'; " +
            "else echo 'Pemasangan ${tool.name} gagal, lihat pesan di atas.'; fi"
    }

    private fun dependencies(distro: Distro, tool: AiTool): String {
        val extra = when {
            tool.id == "claude-code" && distro.packageManager == PackageManager.APK ->
                " libgcc libstdc++ ripgrep"
            tool.id == "claude-code" -> " ripgrep"
            else -> ""
        }
        return when (distro.packageManager) {
            PackageManager.APT ->
                "apt-get update && apt-get install -y curl ca-certificates git bash tar$extra"
            PackageManager.APK ->
                "apk add --no-cache bash curl ca-certificates git tar$extra"
            PackageManager.XBPS ->
                "xbps-install -Sy curl ca-certificates git bash tar$extra"
        }
    }

    private const val PATH_EXPORT =
        "export PATH=\"\$HOME/.local/bin:\$HOME/.opencode/bin:\$PATH\""
}
