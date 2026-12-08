package com.zapp.app.terminal

import android.content.Context

object DistroPrefs {
    private const val PREFS_NAME = "zapp_terminal_prefs"
    private const val KEY_ACTIVE_DISTRO_ID = "active_distro_id"

    fun activeDistroId(context: Context): String =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_ACTIVE_DISTRO_ID, DistroCatalogue.DEFAULT_ID)
            ?: DistroCatalogue.DEFAULT_ID

    fun activeDistro(context: Context): Distro =
        DistroCatalogue.byId(activeDistroId(context)) ?: DistroCatalogue.UBUNTU_24_04

    fun setActiveDistroId(context: Context, distroId: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACTIVE_DISTRO_ID, distroId)
            .apply()
    }
}
