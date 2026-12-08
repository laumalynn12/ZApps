package com.zapp.app.terminal

import android.content.Context
import com.termux.shared.shell.command.environment.ShellEnvironmentUtils
import com.termux.shared.shell.command.environment.UnixShellEnvironment
import com.termux.shared.termux.TermuxConstants
import com.termux.shared.termux.shell.command.environment.TermuxShellEnvironment

object ZappShellEnvironment {

    // Env for the failsafe shell (/system/bin/sh on the Android host).
    fun failsafeEnv(context: Context, cwd: String): Array<String> {
        val env = TermuxShellEnvironment().getEnvironment(context, true)
        env[UnixShellEnvironment.ENV_PWD] = cwd
        return ShellEnvironmentUtils.convertEnvironmentToEnviron(env).toTypedArray()
    }

    // Env for the proot host process. Guest env is inside spec args.
    fun prootHostEnv(hostEnv: Array<String>): Array<String> {
        val env = hostEnv.toMutableList()
        if (env.none { it.startsWith("TERM=") }) env += "TERM=xterm-256color"
        return env.toTypedArray()
    }

    // Default working directory for a new session: ~/home under files dir.
    fun defaultCwd(context: Context): String {
        val home = TermuxConstants.TERMUX_HOME_DIR_PATH
        runCatching { java.io.File(home).mkdirs() }
        return home
    }
}
