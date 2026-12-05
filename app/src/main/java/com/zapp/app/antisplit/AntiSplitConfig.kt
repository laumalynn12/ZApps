package com.zapp.app.antisplit

import android.content.Context

// Persisted AntiSplit options; snapshot() captures an immutable copy for worker threads.
class AntiSplitConfig(context: Context) {

    enum class SignatureMode(val prefValue: String) {
        TESTKEY("testkey"),
        NONE("none"),
        CUSTOM("custom");

        companion object {
            fun fromPref(value: String?): SignatureMode =
                entries.firstOrNull { it.prefValue == value } ?: TESTKEY
        }
    }

    data class Options(
        val signatureMode: SignatureMode = SignatureMode.TESTKEY,
        val signV1: Boolean = true,
        val signV2: Boolean = true,
        val signV3: Boolean = false,
        val signV4: Boolean = false,
        val customKeystorePath: String = "",
        val customKeystorePass: String = "",
        val customKeyAlias: String = "",
        val customKeyPass: String = "",
        val keepFolderStructure: Boolean = false,
        val keepBrokenResources: Boolean = false,
        val tryMergePackages: Boolean = false,
        val setApkDebuggable: Boolean = false,
        val addNetworkSecurityConfig: Boolean = false,
        val removeProperty: Boolean = false,
        val threads: Int = defaultThreads()
    )

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var signatureMode: SignatureMode
        get() = SignatureMode.fromPref(prefs.getString("signature_mode", SignatureMode.TESTKEY.prefValue))
        set(value) = prefs.edit().putString("signature_mode", value.prefValue).apply()

    var signV1 by boolPref("sign_v1", true)
    var signV2 by boolPref("sign_v2", true)
    var signV3 by boolPref("sign_v3", false)
    var signV4 by boolPref("sign_v4", false)

    var customKeystorePath by strPref("custom_keystore_path", "")
    var customKeystorePass by strPref("custom_keystore_pass", "")
    var customKeyAlias by strPref("custom_key_alias", "")
    var customKeyPass by strPref("custom_key_pass", "")

    var keepFolderStructure by boolPref("keep_folder_structure", false)
    var keepBrokenResources by boolPref("keep_broken_resources", false)
    var tryMergePackages by boolPref("try_merge_packages", false)
    var setApkDebuggable by boolPref("set_apk_debuggable", false)
    var addNetworkSecurityConfig by boolPref("add_network_security_config", false)
    var removeProperty by boolPref("remove_property", false)

    var threads: Int
        get() = prefs.getInt("threads", defaultThreads()).coerceIn(1, MAX_THREADS)
        set(value) = prefs.edit().putInt("threads", value.coerceIn(1, MAX_THREADS)).apply()

    fun snapshot(): Options = Options(
        signatureMode = signatureMode,
        signV1 = signV1,
        signV2 = signV2,
        signV3 = signV3,
        signV4 = signV4,
        customKeystorePath = customKeystorePath,
        customKeystorePass = customKeystorePass,
        customKeyAlias = customKeyAlias,
        customKeyPass = customKeyPass,
        keepFolderStructure = keepFolderStructure,
        keepBrokenResources = keepBrokenResources,
        tryMergePackages = tryMergePackages,
        setApkDebuggable = setApkDebuggable,
        addNetworkSecurityConfig = addNetworkSecurityConfig,
        removeProperty = removeProperty,
        threads = threads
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
        const val MAX_THREADS = 16

        fun defaultThreads(): Int =
            Runtime.getRuntime().availableProcessors().coerceIn(2, 8)
    }
}
