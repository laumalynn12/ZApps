package com.zapp.app.terminal

import android.content.Context

object DistroPrefs {
    private const val PREFS_NAME = "zapp_terminal_prefs"
    private const val KEY_ACTIVE_DISTRO_ID = "active_distro_id"
    private const val KEY_FONT_SIZE = "terminal_font_size"
    private const val KEY_NOTIFICATION_ASKED = "notification_permission_asked"
    private const val KEY_INSTALLED_IDS = "installed_distro_ids"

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

    fun fontSize(context: Context, defaultSize: Int): Int =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getInt(KEY_FONT_SIZE, defaultSize)

    fun setFontSize(context: Context, size: Int) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putInt(KEY_FONT_SIZE, size).apply()
    }

    fun notificationAsked(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_NOTIFICATION_ASKED, false)

    fun markNotificationAsked(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_NOTIFICATION_ASKED, true).apply()
    }

    fun paletteId(context: Context): String =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString("terminal_palette_id", "default") ?: "default"

    fun setPaletteId(context: Context, paletteId: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString("terminal_palette_id", paletteId).apply()
    }

    fun starshipPreset(context: Context, distroId: String): String =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString("starship_preset_$distroId", "default") ?: "default"

    fun setStarshipPreset(context: Context, distroId: String, presetId: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString("starship_preset_$distroId", presetId).apply()
    }

    fun cachedInstalledIds(context: Context): Set<String> =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getStringSet(KEY_INSTALLED_IDS, emptySet()) ?: emptySet()

    fun setCachedInstalledIds(context: Context, ids: Set<String>) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putStringSet(KEY_INSTALLED_IDS, ids).apply()
    }

    fun cachedSizeMb(context: Context, distroId: String): Double? {
        val value = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getFloat("size_mb_$distroId", -1f)
        return if (value >= 0f) value.toDouble() else null
    }

    fun setCachedSizeMb(context: Context, distroId: String, sizeMb: Double?) {
        val edit = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
        if (sizeMb == null) edit.remove("size_mb_$distroId")
        else edit.putFloat("size_mb_$distroId", sizeMb.toFloat())
        edit.apply()
    }
}
