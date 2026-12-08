package com.zapp.app.terminal

import android.content.Context
import android.graphics.Color
import com.termux.terminal.TerminalColors
import com.termux.terminal.TextStyle
import java.io.File
import java.nio.file.Files

data class TerminalPalette(
    val id: String,
    val name: String,
    val foreground: Int,
    val background: Int,
    val cursor: Int,
    val ansi: IntArray,
)

object TerminalCustomize {

    private fun c(hex: String): Int = Color.parseColor(hex)

    private fun palette(
        id: String, name: String, fg: String, bg: String, cursor: String,
        vararg ansi: String,
    ) = TerminalPalette(id, name, c(fg), c(bg), c(cursor), ansi.map { c(it) }.toIntArray())

    val palettes: List<TerminalPalette> = listOf(
        palette(
            "default", "Default", "#F2F2F7", "#050A1E", "#19D3C5",
            "#121A3D", "#FD5C88", "#19D3C5", "#FF954C", "#6495ED", "#DB35BB", "#19D3C5", "#E5E5E5",
            "#7F7F7F", "#FF6E6E", "#69FF94", "#FFFFA5", "#5C5CFF", "#FF92DF", "#A4FFFF", "#FFFFFF",
        ),
        palette(
            "dracula", "Dracula", "#F8F8F2", "#282A36", "#F8F8F2",
            "#21222C", "#FF5555", "#50FA7B", "#F1FA8C", "#BD93F9", "#FF79C6", "#8BE9FD", "#F8F8F2",
            "#6272A4", "#FF6E6E", "#69FF94", "#FFFFA5", "#D6ACFF", "#FF92DF", "#A4FFFF", "#FFFFFF",
        ),
        palette(
            "nord", "Nord", "#D8DEE9", "#2E3440", "#D8DEE9",
            "#3B4252", "#BF616A", "#A3BE8C", "#EBCB8B", "#81A1C1", "#B48EAD", "#88C0D0", "#E5E9F0",
            "#4C566A", "#BF616A", "#A3BE8C", "#EBCB8B", "#81A1C1", "#B48EAD", "#8FBCBB", "#ECEFF4",
        ),
        palette(
            "gruvbox-dark", "Gruvbox Dark", "#EBDBB2", "#282828", "#EBDBB2",
            "#282828", "#CC241D", "#98971A", "#D79921", "#458588", "#B16286", "#689D6A", "#A89984",
            "#928374", "#FB4934", "#B8BB26", "#FABD2F", "#83A598", "#D3869B", "#8EC07C", "#EBDBB2",
        ),
        palette(
            "catppuccin-mocha", "Catppuccin Mocha", "#CDD6F4", "#1E1E2E", "#F5E0DC",
            "#45475A", "#F38BA8", "#A6E3A1", "#F9E2AF", "#89B4FA", "#F5C2E7", "#94E2D5", "#BAC2DE",
            "#585B70", "#F38BA8", "#A6E3A1", "#F9E2AF", "#89B4FA", "#F5C2E7", "#94E2D5", "#A6ADC8",
        ),
        palette(
            "tokyo-night", "Tokyo Night", "#C0CAF5", "#1A1B26", "#C0CAF5",
            "#15161E", "#F7768E", "#9ECE6A", "#E0AF68", "#7AA2F7", "#BB9AF7", "#7DCFFF", "#A9B1D6",
            "#414868", "#F7768E", "#9ECE6A", "#E0AF68", "#7AA2F7", "#BB9AF7", "#7DCFFF", "#C0CAF5",
        ),
        palette(
            "solarized-dark", "Solarized Dark", "#839496", "#002B36", "#93A1A1",
            "#073642", "#DC322F", "#859900", "#B58900", "#268BD2", "#D33682", "#2AA198", "#EEE8D5",
            "#002B36", "#CB4B16", "#586E75", "#657B83", "#839496", "#6C71C4", "#93A1A1", "#FDF6E3",
        ),
        palette(
            "one-dark", "One Dark", "#ABB2BF", "#282C34", "#528BFF",
            "#282C34", "#E06C75", "#98C379", "#E5C07B", "#61AFEF", "#C678DD", "#56B6C2", "#ABB2BF",
            "#5C6370", "#E06C75", "#98C379", "#E5C07B", "#61AFEF", "#C678DD", "#56B6C2", "#FFFFFF",
        ),
    )

    fun paletteById(id: String): TerminalPalette =
        palettes.firstOrNull { it.id == id } ?: palettes.first()

    fun applyPalette(palette: TerminalPalette, sessions: List<TerminalSessionInfo>) {
        val defaults = TerminalColors.COLOR_SCHEME.mDefaultColors
        palette.ansi.forEachIndexed { index, color -> defaults[index] = color }
        defaults[TextStyle.COLOR_INDEX_FOREGROUND] = palette.foreground
        defaults[TextStyle.COLOR_INDEX_BACKGROUND] = palette.background
        defaults[TextStyle.COLOR_INDEX_CURSOR] = palette.cursor
        sessions.forEach { it.terminalSession.emulator?.mColors?.reset() }
    }

    val presets: List<String> = listOf(
        "default", "bracketed-segments", "catppuccin-powerline", "gruvbox-rainbow",
        "jetpack", "nerd-font-symbols", "no-empty-icons", "no-nerd-font",
        "no-runtime-versions", "pastel-powerline", "plain-text-symbols",
        "pure-preset", "tokyo-night",
    )

    fun presetName(id: String): String =
        if (id == "default") "Default (tanpa preset)"
        else id.split('-').joinToString(" ") { it.replaceFirstChar { ch -> ch.uppercase() } }

    data class State(
        val distro: Distro?,
        val presetId: String,
        val starshipSetup: Boolean,
        val zshEnabled: Boolean,
        val zshInstalled: Boolean,
        val fastfetchEnabled: Boolean,
        val fastfetchInstalled: Boolean,
    )

    fun state(context: Context, distro: Distro?): State {
        if (distro == null) return State(null, "default", false, false, false, false, false)
        val rootfs = ProotConfig.rootfsDir(context, distro)
        cleanLegacyBle(rootfs)
        val enabled = enabledBlocks(rootfs)
        val toml = File(rootfs, "root/.config/starship.toml")
        var preset = DistroPrefs.starshipPreset(context, distro.id)
        if (preset != "default" && !toml.exists()) preset = "default"
        return State(
            distro = distro,
            presetId = preset,
            starshipSetup = starshipInstalled(rootfs) && "starship" in enabled,
            zshEnabled = "zsh" in enabled,
            zshInstalled = zshInstalled(rootfs),
            fastfetchEnabled = "fastfetch" in enabled,
            fastfetchInstalled = listOf(
                "/root/.local/bin/fastfetch", "/usr/bin/fastfetch", "/usr/local/bin/fastfetch",
            ).any { ProotConfig.guestPathExists(rootfs, it) },
        )
    }

    private fun starshipInstalled(rootfs: File): Boolean = listOf(
        "/root/.local/bin/starship", "/usr/local/bin/starship", "/usr/bin/starship",
    ).any { ProotConfig.guestPathExists(rootfs, it) }

    private fun bashExists(rootfs: File): Boolean =
        ProotConfig.guestPathExists(rootfs, "/usr/bin/bash") ||
            ProotConfig.guestPathExists(rootfs, "/bin/bash")

    private fun zshExists(rootfs: File): Boolean =
        ProotConfig.guestPathExists(rootfs, "/usr/bin/zsh") ||
            ProotConfig.guestPathExists(rootfs, "/bin/zsh")

    private fun zshInstalled(rootfs: File): Boolean = zshExists(rootfs) &&
        ProotConfig.guestPathExists(
            rootfs, "/root/.local/share/zsh/plugins/zsh-autosuggestions/zsh-autosuggestions.zsh",
        ) &&
        ProotConfig.guestPathExists(
            rootfs,
            "/root/.local/share/zsh/plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh",
        )

    // Shell to exec after a setup script succeeds.
    private fun reloadShell(rootfs: File): String =
        if ("zsh" in enabledBlocks(rootfs) && zshExists(rootfs)) "zsh" else "bash"

    private fun cleanLegacyBle(rootfs: File) {
        val bashrc = File(rootfs, "root/.bashrc")
        val zshrc = File(rootfs, "root/.zshrc")
        val hasBle = listOf(bashrc, zshrc).any {
            it.exists() && runCatching { it.readText() }.getOrDefault("").contains("zapp-blesh")
        }
        val bleDir = File(rootfs, "root/.local/share/blesh")
        if (!hasBle && !bleDir.exists()) return
        if (hasBle) rewriteRcFiles(rootfs, enabledBlocks(rootfs))
        if (bleDir.exists()) runCatching { bleDir.deleteRecursively() }
    }

    // Writes preset + bashrc markers host-side. Returns typed command if setup
    // still needs installing/reloading, null if applied silently.
    fun applyPreset(context: Context, distro: Distro, presetId: String): String? {
        val rootfs = ProotConfig.rootfsDir(context, distro)
        val wasSetup = state(context, distro).starshipSetup
        ensureSkeleton(rootfs)
        writePreset(context, rootfs, presetId)
        DistroPrefs.setStarshipPreset(context, distro.id, presetId)
        if (wasSetup) return null
        setBlock(rootfs, "starship", true)
        return starshipCommand(context, distro, rootfs)
    }

    // Returns typed command when the current session must install or reload
    // its shell, null for a plain toggle.
    fun setToggle(context: Context, distro: Distro, id: String, on: Boolean): String? {
        val rootfs = ProotConfig.rootfsDir(context, distro)
        ensureSkeleton(rootfs)
        cleanLegacyBle(rootfs)
        setBlock(rootfs, id, on)
        if (id == "zsh") {
            if (!on) {
                val shell = if (bashExists(rootfs)) "bash" else distro.shellPath
                return "clear; exec $shell -l"
            }
            if (zshInstalled(rootfs)) return "clear; exec zsh -l"
            return zshCommand(context, distro, rootfs)
        }
        if (!on) return null
        if (state(context, distro).fastfetchInstalled) return null
        return fastfetchCommand(context, distro, rootfs)
    }

    private fun writePreset(context: Context, rootfs: File, presetId: String) {
        val configDir = File(rootfs, "root/.config").apply { mkdirs() }
        val toml = File(configDir, "starship.toml")
        if (Files.isSymbolicLink(toml.toPath())) toml.delete()
        if (presetId == "default") {
            toml.delete()
        } else {
            context.assets.open("starship-presets/$presetId.toml").use { input ->
                toml.outputStream().use { input.copyTo(it) }
            }
        }
    }

    private fun ensureSkeleton(rootfs: File) {
        val home = File(rootfs, "root").apply { mkdirs() }
        val bashrc = File(home, ".bashrc")
        if (!bashrc.exists()) bashrc.writeText("")
        val zshrc = File(home, ".zshrc")
        if (!zshrc.exists()) {
            zshrc.writeText("PROMPT='%F{green}%n@%m%f:%F{cyan}%~%f\$ '\n")
        }
        val profile = File(home, ".profile")
        val profileText = if (profile.exists()) profile.readText() else ""
        if (!profileText.contains(".bashrc")) {
            profile.appendText("[ -f ~/.bashrc ] && . ~/.bashrc\n")
        }
    }

    private val bashBlocks: List<Pair<String, List<String>>> = listOf(
        "fastfetch" to listOf(
            "if [[ \$- == *i* && -z \"\${ZAPP_FASTFETCH_SHOWN:-}\" ]] && " +
                "command -v fastfetch >/dev/null 2>&1; then " +
                "export ZAPP_FASTFETCH_SHOWN=1; fastfetch; fi",
        ),
        "starship" to listOf(
            "command -v starship >/dev/null 2>&1 && eval \"\$(starship init bash)\"",
        ),
    )

    private val zshBlocks: List<Pair<String, List<String>>> = listOf(
        "fastfetch" to listOf(
            "if [[ -o interactive && -z \"\${ZAPP_FASTFETCH_SHOWN:-}\" ]] && " +
                "command -v fastfetch >/dev/null 2>&1; then " +
                "export ZAPP_FASTFETCH_SHOWN=1; fastfetch; fi",
        ),
        "starship" to listOf(
            "command -v starship >/dev/null 2>&1 && eval \"\$(starship init zsh)\"",
        ),
        "zsh" to listOf(
            "HISTFILE=\"\$HOME/.zsh_history\"",
            "HISTSIZE=5000",
            "SAVEHIST=5000",
            "[ -f \"\$HOME/.local/share/zsh/plugins/zsh-autosuggestions/zsh-autosuggestions.zsh\" ] && " +
                "source \"\$HOME/.local/share/zsh/plugins/zsh-autosuggestions/zsh-autosuggestions.zsh\"",
            "[ -f \"\$HOME/.local/share/zsh/plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh\" ] && " +
                "source \"\$HOME/.local/share/zsh/plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh\"",
        ),
    )

    private fun enabledBlocks(rootfs: File): Set<String> {
        val ids = (bashBlocks + zshBlocks).map { it.first }.toSet()
        val text = listOf(".bashrc", ".zshrc").joinToString("\n") { name ->
            val file = File(rootfs, "root/$name")
            if (file.exists()) runCatching { file.readText() }.getOrDefault("") else ""
        }
        return ids.filter { text.contains("# >>> zapp-$it >>>") }.toSet()
    }

    private fun setBlock(rootfs: File, id: String, on: Boolean) {
        val enabled = enabledBlocks(rootfs).toMutableSet()
        if (on) enabled += id else enabled -= id
        rewriteRcFiles(rootfs, enabled)
    }

    private fun rewriteRcFiles(rootfs: File, enabled: Set<String>) {
        ensureSkeleton(rootfs)
        rewriteRc(File(rootfs, "root/.bashrc"), bashBlocks, enabled)
        rewriteRc(File(rootfs, "root/.zshrc"), zshBlocks, enabled)
    }

    private fun rewriteRc(
        file: File,
        blocks: List<Pair<String, List<String>>>,
        enabled: Set<String>,
    ) {
        val original = if (file.exists()) file.readText() else ""
        val kept = mutableListOf<String>()
        var skipping = false
        for (line in original.lines()) {
            when {
                line.startsWith("# >>> zapp-") -> skipping = true
                line.startsWith("# <<< zapp-") -> skipping = false
                !skipping -> kept += line
            }
        }
        val base = kept.joinToString("\n").trimEnd('\n')
        val rendered = blocks.filter { it.first in enabled }.joinToString("\n") { (id, lines) ->
            "# >>> zapp-$id >>>\n" + lines.joinToString("\n") + "\n# <<< zapp-$id <<<"
        }
        val result = listOf(base, rendered).filter { it.isNotEmpty() }.joinToString("\n\n")
        file.writeText(if (result.isEmpty()) "" else result + "\n")
    }

    private fun deps(distro: Distro, apt: String, apk: String, xbps: String): String =
        when (distro.packageManager) {
            PackageManager.APT -> "apt-get update && apt-get install -y $apt"
            PackageManager.APK -> "apk add --no-cache $apk"
            PackageManager.XBPS -> "xbps-install -Sy $xbps"
        }

    private fun starshipCommand(context: Context, distro: Distro, rootfs: File): String {
        val body = if (starshipInstalled(rootfs) && bashExists(rootfs)) {
            "true"
        } else {
            deps(
                distro,
                "curl ca-certificates bash tar",
                "bash curl ca-certificates tar",
                "curl ca-certificates bash tar",
            ) + " && mkdir -p \"\$HOME/.local/bin\" && " +
                "curl -sS https://starship.rs/install.sh | sh -s -- -y -b \"\$HOME/.local/bin\""
        }
        return ZappInstallScript.typedCommand(
            context, distro, "Starship", body,
            "test -x \"\$HOME/.local/bin/starship\" || command -v starship >/dev/null 2>&1",
            reloadShell(rootfs),
        )
    }

    private fun zshCommand(context: Context, distro: Distro, rootfs: File): String {
        val plugins = "\$HOME/.local/share/zsh/plugins"
        val body = deps(
            distro,
            "zsh bash curl ca-certificates tar",
            "zsh bash curl ca-certificates tar",
            "zsh bash curl ca-certificates tar",
        ) + " && mkdir -p \"$plugins/zsh-autosuggestions\" \"$plugins/zsh-syntax-highlighting\" && " +
            "curl -fsSL https://github.com/zsh-users/zsh-autosuggestions/archive/refs/heads/master.tar.gz | " +
            "tar -xzf - --strip-components=1 -C \"$plugins/zsh-autosuggestions\" && " +
            "curl -fsSL https://github.com/zsh-users/zsh-syntax-highlighting/archive/refs/heads/master.tar.gz | " +
            "tar -xzf - --strip-components=1 -C \"$plugins/zsh-syntax-highlighting\""
        return ZappInstallScript.typedCommand(
            context, distro, "Autosuggestion", body,
            "(test -x /usr/bin/zsh || test -x /bin/zsh) && " +
                "test -f \"$plugins/zsh-autosuggestions/zsh-autosuggestions.zsh\" && " +
                "test -f \"$plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh\"",
            "zsh",
        )
    }

    private fun fastfetchCommand(context: Context, distro: Distro, rootfs: File): String {
        val fallback = "mkdir -p \"\$HOME/.local/bin\" /tmp/zapp-fastfetch && " +
            "curl -fsSL \"https://github.com/fastfetch-cli/fastfetch/releases/latest/download/" +
            "fastfetch-linux-\$(uname -m).tar.gz\" | tar -xzf - -C /tmp/zapp-fastfetch && " +
            "cp \"\$(find /tmp/zapp-fastfetch -name fastfetch -type f | head -n 1)\" " +
            "\"\$HOME/.local/bin/fastfetch\" && chmod +x \"\$HOME/.local/bin/fastfetch\""
        val body = when (distro.packageManager) {
            PackageManager.APT ->
                deps(distro, "bash curl ca-certificates tar", "", "") +
                    " && (apt-get install -y fastfetch || ($fallback))"
            PackageManager.APK ->
                deps(distro, "", "bash curl ca-certificates tar fastfetch", "")
            PackageManager.XBPS ->
                deps(distro, "", "", "bash curl ca-certificates tar") +
                    " && (xbps-install -Sy fastfetch || ($fallback))"
        }
        return ZappInstallScript.typedCommand(
            context, distro, "Fastfetch", body,
            "command -v fastfetch >/dev/null 2>&1 || test -x \"\$HOME/.local/bin/fastfetch\"",
            reloadShell(rootfs),
        )
    }
}
