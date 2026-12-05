package com.zapp.app.inject

import android.content.Context
import android.content.SharedPreferences

import com.zapp.app.antisplit.AntiSplitConfig.NativeLibsMode

enum class ModMenuLaunchMode {
    AUTO_START,
    MAIN_START,
    START_WITHOUT_PERMISSION,
    CUSTOM
}

// Persists Inject Lib dialog settings using SharedPreferences.
class InjectConfig(context: Context) {

    data class Options(
        val targetMode: TargetEntryMode = TargetEntryMode.MAIN_ACTIVITY,
        val customClass: String = "",
        val timing: InjectTiming = InjectTiming.AFTER_SUPER,
        val modMenuMode: ModMenuLaunchMode = ModMenuLaunchMode.AUTO_START,
        val customModEntry: String = "",
        val nativeLibsMode: NativeLibsMode = NativeLibsMode.ORIGINAL,
        val signApk: Boolean = true,
        val autoInstall: Boolean = false,
        val activeKeystoreId: String = ""
    )

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var targetMode: TargetEntryMode
        get() = runCatching {
            TargetEntryMode.valueOf(prefs.getString(KEY_TARGET_MODE, TargetEntryMode.MAIN_ACTIVITY.name)!!)
        }.getOrDefault(TargetEntryMode.MAIN_ACTIVITY)
        set(value) { prefs.edit().putString(KEY_TARGET_MODE, value.name).apply() }

    var customClass: String
        get() = prefs.getString(KEY_CUSTOM_CLASS, "") ?: ""
        set(value) { prefs.edit().putString(KEY_CUSTOM_CLASS, value).apply() }

    var timing: InjectTiming
        get() = runCatching {
            InjectTiming.valueOf(prefs.getString(KEY_TIMING, InjectTiming.AFTER_SUPER.name)!!)
        }.getOrDefault(InjectTiming.AFTER_SUPER)
        set(value) { prefs.edit().putString(KEY_TIMING, value.name).apply() }

    var modMenuMode: ModMenuLaunchMode
        get() = runCatching {
            val raw = prefs.getString(KEY_MOD_MENU_MODE, ModMenuLaunchMode.AUTO_START.name)!!
            // Migrate legacy value START_OVERLAY -> AUTO_START seamlessly.
            if (raw == "START_OVERLAY") ModMenuLaunchMode.AUTO_START else ModMenuLaunchMode.valueOf(raw)
        }.getOrDefault(ModMenuLaunchMode.AUTO_START)
        set(value) { prefs.edit().putString(KEY_MOD_MENU_MODE, value.name).apply() }

    var customModEntry: String
        get() = prefs.getString(KEY_CUSTOM_MOD_ENTRY, "") ?: ""
        set(value) { prefs.edit().putString(KEY_CUSTOM_MOD_ENTRY, value).apply() }

    var nativeLibsMode: NativeLibsMode
        get() = runCatching {
            NativeLibsMode.valueOf(prefs.getString(KEY_NATIVE_LIBS_MODE, NativeLibsMode.ORIGINAL.name)!!)
        }.getOrDefault(NativeLibsMode.ORIGINAL)
        set(value) { prefs.edit().putString(KEY_NATIVE_LIBS_MODE, value.name).apply() }

    var signApk: Boolean
        get() = prefs.getBoolean(KEY_SIGN_APK, true)
        set(value) { prefs.edit().putBoolean(KEY_SIGN_APK, value).apply() }

    var autoInstall: Boolean
        get() = prefs.getBoolean(KEY_AUTO_INSTALL, false)
        set(value) { prefs.edit().putBoolean(KEY_AUTO_INSTALL, value).apply() }

    var activeKeystoreId: String
        get() = prefs.getString(KEY_ACTIVE_KS, "") ?: ""
        set(value) { prefs.edit().putString(KEY_ACTIVE_KS, value).apply() }

    fun snapshot(): Options = Options(
        targetMode = targetMode,
        customClass = customClass,
        timing = timing,
        modMenuMode = modMenuMode,
        customModEntry = customModEntry,
        nativeLibsMode = nativeLibsMode,
        signApk = signApk,
        autoInstall = autoInstall,
        activeKeystoreId = activeKeystoreId
    )

    fun reset() {
        prefs.edit().clear().apply()
    }

    companion object {
        private const val PREFS_NAME = "zapp_inject_config"
        private const val KEY_TARGET_MODE = "target_mode"
        private const val KEY_CUSTOM_CLASS = "custom_class"
        private const val KEY_TIMING = "timing"
        private const val KEY_MOD_MENU_MODE = "mod_menu_mode"
        private const val KEY_CUSTOM_MOD_ENTRY = "custom_mod_entry"
        private const val KEY_NATIVE_LIBS_MODE = "native_libs_mode"
        private const val KEY_SIGN_APK = "sign_apk"
        private const val KEY_AUTO_INSTALL = "auto_install"
        private const val KEY_ACTIVE_KS = "active_keystore_id"
    }
}
