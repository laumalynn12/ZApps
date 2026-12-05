package com.zapp.app.antisplit

import android.content.Context

// Persisted AntiSplit settings; snapshot() provides an immutable copy for worker threads.
class AntiSplitConfig(context: Context) {

    enum class SplitMode(val prefValue: String) {
        DEVICE("device"),
        ALL("all"),
        ASK("ask");

        companion object {
            fun fromPref(value: String?): SplitMode =
                entries.firstOrNull { it.prefValue == value } ?: DEVICE
        }
    }

    enum class NativeLibsMode(val prefValue: String) {
        ORIGINAL("original"),
        UNCOMPRESSED("false"),
        COMPRESSED("true");

        companion object {
            fun fromPref(value: String?): NativeLibsMode =
                entries.firstOrNull { it.prefValue == value } ?: ORIGINAL
        }
    }

    enum class KeySource(val prefValue: String) {
        BUILTIN("builtin"),
        CUSTOM("custom");

        companion object {
            fun fromPref(value: String?): KeySource =
                entries.firstOrNull { it.prefValue == value } ?: BUILTIN
        }
    }

    data class Options(
        val splitMode: SplitMode = SplitMode.DEVICE,
        val nativeLibsMode: NativeLibsMode = NativeLibsMode.ORIGINAL,
        val copyObb: Boolean = true,
        val cleanMeta: Boolean = true,
        val promptInstall: Boolean = true,
        val signApk: Boolean = true,
        val keySource: KeySource = KeySource.BUILTIN,
        val customKeystorePath: String = "",
        val customKeystorePass: String = "",
        val customKeyAlias: String = "",
        val customKeyPass: String = ""
    )

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var splitMode: SplitMode
        get() = SplitMode.fromPref(prefs.getString("split_mode", SplitMode.DEVICE.prefValue))
        set(value) = prefs.edit().putString("split_mode", value.prefValue).apply()

    var nativeLibsMode: NativeLibsMode
        get() = NativeLibsMode.fromPref(prefs.getString("native_libs_mode", NativeLibsMode.ORIGINAL.prefValue))
        set(value) = prefs.edit().putString("native_libs_mode", value.prefValue).apply()

    var copyObb by boolPref("copy_obb", true)
    var cleanMeta by boolPref("clean_meta", true)
    var promptInstall by boolPref("prompt_install", true)
    var signApk by boolPref("sign_apk", true)

    var keySource: KeySource
        get() = KeySource.fromPref(prefs.getString("key_source", KeySource.BUILTIN.prefValue))
        set(value) = prefs.edit().putString("key_source", value.prefValue).apply()

    var customKeystorePath by strPref("custom_keystore_path", "")
    var customKeystorePass by strPref("custom_keystore_pass", "")
    var customKeyAlias by strPref("custom_key_alias", "")
    var customKeyPass by strPref("custom_key_pass", "")

    fun reset() {
        splitMode = SplitMode.DEVICE
        nativeLibsMode = NativeLibsMode.ORIGINAL
        copyObb = true
        cleanMeta = true
        promptInstall = true
        signApk = true
        keySource = KeySource.BUILTIN
        customKeystorePath = ""
        customKeystorePass = ""
        customKeyAlias = ""
        customKeyPass = ""
    }

    fun snapshot(): Options = Options(
        splitMode = splitMode,
        nativeLibsMode = nativeLibsMode,
        copyObb = copyObb,
        cleanMeta = cleanMeta,
        promptInstall = promptInstall,
        signApk = signApk,
        keySource = keySource,
        customKeystorePath = customKeystorePath,
        customKeystorePass = customKeystorePass,
        customKeyAlias = customKeyAlias,
        customKeyPass = customKeyPass
    )

    private fun boolPref(key: String, default: Boolean) =
        object : kotlin.properties.ReadWriteProperty<AntiSplitConfig, Boolean> {
            override fun getValue(thisRef: AntiSplitConfig, property: kotlin.reflect.KProperty<*>) =
                prefs.getBoolean(key, default)

            override fun setValue(
                thisRef: AntiSplitConfig,
                property: kotlin.reflect.KProperty<*>,
                value: Boolean
            ) = prefs.edit().putBoolean(key, value).apply()
        }

    private fun strPref(key: String, default: String) =
        object : kotlin.properties.ReadWriteProperty<AntiSplitConfig, String> {
            override fun getValue(thisRef: AntiSplitConfig, property: kotlin.reflect.KProperty<*>) =
                prefs.getString(key, default) ?: default

            override fun setValue(
                thisRef: AntiSplitConfig,
                property: kotlin.reflect.KProperty<*>,
                value: String
            ) = prefs.edit().putString(key, value).apply()
        }

    companion object {
        private const val PREFS = "antisplit_config"
    }
}
