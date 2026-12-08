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
        val id = distroId ?: DistroPrefs.activeDistroId(context)
        val distro = DistroCatalogue.byId(id) ?: return null
        if (!ProotConfig.isInstalled(context, distro)) return null
        if (!ProotConfig.isAvailable(context)) return null
        return distro
    }

    fun prootSpec(context: Context, distroId: String?): ProotSessionSpec? {
        val distro = resolveDistro(context, distroId) ?: return null
        return ProotSessionSpec(
            executable = ProotConfig.prootBinary(context),
            // Element [0] is the "proot" placeholder; drop it.
            args = ProotConfig.prootArgs(context, distro).drop(1).toTypedArray(),
            hostEnv = ProotConfig.prootEnv(context),
            distroId = distro.id,
            label = "${distro.name} ${distro.version}",
        )
    }
}
