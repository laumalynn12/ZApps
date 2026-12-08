package com.zapp.app.terminal

import android.content.Context
import java.io.File

object ZappInstallScript {

    // Writes the real install script into the rootfs and returns a short
    // typed line, so the long command never shows on screen.
    fun typedCommand(
        context: Context,
        distro: Distro,
        title: String,
        body: String,
        check: String,
        reloadShell: String?,
    ): String {
        val rootfs = ProotConfig.rootfsDir(context, distro)
        val dir = File(rootfs, "root/.cache/zapp").apply { mkdirs() }
        val name = "run-${System.currentTimeMillis()}.sh"
        val script = buildString {
            appendLine("export PATH=\"\$HOME/.local/bin:\$HOME/.opencode/bin:\$PATH\"")
            appendLine("clear")
            appendLine("echo 'Memasang $title...'")
            appendLine(body)
            appendLine("if $check; then")
            appendLine("  clear")
            appendLine("  rm -f \"\$0\"")
            appendLine("  exit 0")
            appendLine("else")
            appendLine("  echo 'Pemasangan $title gagal, lihat pesan di atas.'")
            appendLine("  rm -f \"\$0\"")
            appendLine("  exit 1")
            appendLine("fi")
        }
        File(dir, name).apply {
            writeText(script)
            setExecutable(true, false)
        }
        val run = "clear; sh ~/.cache/zapp/$name"
        return if (reloadShell == null) run else "$run && exec $reloadShell -l"
    }
}
