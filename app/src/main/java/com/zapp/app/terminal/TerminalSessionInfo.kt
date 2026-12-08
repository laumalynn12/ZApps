package com.zapp.app.terminal

import com.termux.terminal.TerminalSession

data class TerminalSessionInfo(
    // Stable id: TerminalSession.mHandle (random UUID per session).
    val handle: String,
    val terminalSession: TerminalSession,
    val name: String,
    // Distro label from ZappDistroSessions ("Ubuntu noble-24.04.4") or "Failsafe".
    val distroLabel: String,
    // Distro catalogue id ("ubuntu") or null for the failsafe shell.
    val distroId: String?,
    val cwd: String,
    val createdAtMillis: Long = System.currentTimeMillis(),
    var pid: Int = 0,
    var finished: Boolean = false,
    // Last title set by the shell via escape sequences, if any.
    var title: String? = null,
) {
    // Shown in the top bar and the session list.
    val displayName: String get() = title?.takeIf { it.isNotBlank() } ?: name

    // Shown under the name in the session list.
    val subtitle: String get() = "$distroLabel • $cwd" + if (pid > 0) " • PID $pid" else ""
}
