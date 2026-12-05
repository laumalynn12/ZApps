package com.zapp.app.il2cpp

import android.content.Context
import org.json.JSONObject

// Dump options shown in the Configuration dialog; persisted in preferences
// and handed to the native core as JSON.
class DumperConfig(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var dumpMethod by pref("dump_method", DEFAULTS.dumpMethod)
    var dumpField by pref("dump_field", DEFAULTS.dumpField)
    var dumpProperty by pref("dump_property", DEFAULTS.dumpProperty)
    var dumpAttribute by pref("dump_attribute", DEFAULTS.dumpAttribute)
    var dumpFieldOffset by pref("dump_field_offset", DEFAULTS.dumpFieldOffset)
    var dumpMethodOffset by pref("dump_method_offset", DEFAULTS.dumpMethodOffset)
    var dumpTypeDefIndex by pref("dump_type_def_index", DEFAULTS.dumpTypeDefIndex)
    var generateDummyDll by pref("generate_dummy_dll", DEFAULTS.generateDummyDll)
    var generateStruct by pref("generate_struct", DEFAULTS.generateStruct)
    var dummyDllAddToken by pref("dummy_dll_add_token", DEFAULTS.dummyDllAddToken)
    var forceIl2CppVersion by pref("force_il2cpp_version", DEFAULTS.forceIl2CppVersion)
    var forceDump by pref("force_dump", DEFAULTS.forceDump)
    var noRedirectedPointer by pref("no_redirected_pointer", DEFAULTS.noRedirectedPointer)

    var forceVersion: String
        get() = prefs.getString("force_version", DEFAULTS.forceVersionText) ?: DEFAULTS.forceVersionText
        set(value) = prefs.edit().putString("force_version", value).apply()

    // Restores every option to its default value.
    fun reset() {
        dumpMethod = DEFAULTS.dumpMethod
        dumpField = DEFAULTS.dumpField
        dumpProperty = DEFAULTS.dumpProperty
        dumpAttribute = DEFAULTS.dumpAttribute
        dumpFieldOffset = DEFAULTS.dumpFieldOffset
        dumpMethodOffset = DEFAULTS.dumpMethodOffset
        dumpTypeDefIndex = DEFAULTS.dumpTypeDefIndex
        generateDummyDll = DEFAULTS.generateDummyDll
        generateStruct = DEFAULTS.generateStruct
        dummyDllAddToken = DEFAULTS.dummyDllAddToken
        forceIl2CppVersion = DEFAULTS.forceIl2CppVersion
        forceVersion = DEFAULTS.forceVersionText
        forceDump = DEFAULTS.forceDump
        noRedirectedPointer = DEFAULTS.noRedirectedPointer
    }

    fun toJson(): String = JSONObject()
        .put("dump_method", dumpMethod)
        .put("dump_field", dumpField)
        .put("dump_property", dumpProperty)
        .put("dump_attribute", dumpAttribute)
        .put("dump_field_offset", dumpFieldOffset)
        .put("dump_method_offset", dumpMethodOffset)
        .put("dump_type_def_index", dumpTypeDefIndex)
        .put("generate_dummy_dll", generateDummyDll)
        .put("generate_struct", generateStruct)
        .put("dummy_dll_add_token", dummyDllAddToken)
        .put("require_any_key", false)
        .put("force_il2cpp_version", forceIl2CppVersion)
        .put("force_version", forceVersion.toDoubleOrNull() ?: DEFAULTS.forceVersion)
        .put("force_dump", forceDump)
        .put("no_redirected_pointer", noRedirectedPointer)
        .toString()

    private fun pref(key: String, default: Boolean) =
        object : kotlin.properties.ReadWriteProperty<DumperConfig, Boolean> {
            override fun getValue(thisRef: DumperConfig, property: kotlin.reflect.KProperty<*>) =
                prefs.getBoolean(key, default)

            override fun setValue(
                thisRef: DumperConfig,
                property: kotlin.reflect.KProperty<*>,
                value: Boolean
            ) = prefs.edit().putBoolean(key, value).apply()
        }

    // One snapshot of every option; defaults mirror the reference app's
    // Configuration dialog.
    class Values(
        val dumpMethod: Boolean = true,
        val dumpField: Boolean = true,
        val dumpProperty: Boolean = false,
        val dumpAttribute: Boolean = true,
        val dumpFieldOffset: Boolean = true,
        val dumpMethodOffset: Boolean = true,
        val dumpTypeDefIndex: Boolean = true,
        val generateDummyDll: Boolean = false,
        val generateStruct: Boolean = false,
        val dummyDllAddToken: Boolean = true,
        val forceIl2CppVersion: Boolean = false,
        val forceVersion: Double = 24.3,
        val forceVersionText: String = "24.3",
        val forceDump: Boolean = false,
        val noRedirectedPointer: Boolean = false
    )

    companion object {
        private const val PREFS = "dumper_config"

        val DEFAULTS = Values()
    }
}
