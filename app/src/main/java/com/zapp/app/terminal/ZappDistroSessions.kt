package com.zapp.app.terminal

import android.content.Context

object ZappDistroSessions {

    data class ProotSessionSpec(
        val executable: String,
        val args: Array<String>,
        val hostEnv: Array<String>,
        val distroId: String,
        val label: String, // e.g. "Ubuntu 24.04" (name + version)
    )

    // Installed distros, in catalogue order.
    fun installedDistros(context: Context): List<Distro> =
        DistroCatalogue.all.filter { ProotConfig.isInstalled(context, it) }

    fun resolveDistro(context: Context, distroId: String?): Distro? {
        if (!ProotConfig.isAvailable(context)) return null
        if (distroId != null) {
            val distro = DistroCatalogue.byId(distroId) ?: return null
            return distro.takeIf { ProotConfig.isInstalled(context, it) }
        }
        val active = DistroCatalogue.byId(DistroPrefs.activeDistroId(context))
        if (active != null && ProotConfig.isInstalled(context, active)) return active
        val fallback = installedDistros(context).firstOrNull() ?: return null
        DistroPrefs.setActiveDistroId(context, fallback.id)
        return fallback
    }

    fun prootSpec(
        context: Context,
        distroId: String?,
        bootCommand: String? = null,
    ): ProotSessionSpec? {
        val distro = resolveDistro(context, distroId) ?: return null
        return ProotSessionSpec(
            executable = ProotConfig.prootBinary(context),
            // Element [0] is the "proot" placeholder; drop it.
            args = ProotConfig.prootArgs(context, distro, bootCommand = bootCommand)
                .drop(1).toTypedArray(),
            hostEnv = ProotConfig.prootEnv(context),
            distroId = distro.id,
            label = "${distro.name} ${distro.version}",
        )
    }
}
