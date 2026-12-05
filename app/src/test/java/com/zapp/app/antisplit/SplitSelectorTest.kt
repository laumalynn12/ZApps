package com.zapp.app.antisplit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SplitSelectorTest {

    @Test
    fun defaultSelectionPicksBestAbiAndLocale() {
        val entries = listOf(
            "base.apk",
            "split_config.arm64_v8a.apk",
            "split_config.armeabi_v7a.apk",
            "split_config.en.apk",
            "split_config.in.apk",
            "split_config.ja.apk",
            "split_config.xxhdpi.apk"
        )
        val picked = SplitSelector.defaultSelectedSplits(
            entries = entries,
            supportedAbis = listOf("arm64-v8a", "armeabi-v7a"),
            localeLanguage = "in"
        )
        assertTrue(picked.contains("base.apk"))
        assertTrue(picked.contains("split_config.arm64_v8a.apk"))
        assertFalse(picked.contains("split_config.armeabi_v7a.apk"))
        assertTrue(picked.contains("split_config.en.apk"))
        assertTrue(picked.contains("split_config.in.apk"))
        assertFalse(picked.contains("split_config.ja.apk"))
        assertTrue(picked.contains("split_config.xxhdpi.apk"))
    }

    @Test
    fun buildOutputFileNameStripsBundleExtension() {
        assertEquals("Discord_merged.apk", SplitSelector.buildOutputFileName("Discord.apks"))
        assertEquals("Game_merged.apk", SplitSelector.buildOutputFileName("Game.xapk"))
        assertEquals("App_merged.apk", SplitSelector.buildOutputFileName("App.apkm"))
    }

    @Test
    fun buildOverwriteOutputFile_overwritesSameKeystoreAndSeparatesDifferentKeystore() {
        val dir = File("/tmp/zapp_out_test")
        val builtIn = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apks", "merged", signApk = true, keystoreId = "", keystoreName = null
        )
        val builtInRepeat = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apks", "merged", signApk = true, keystoreId = "", keystoreName = null
        )
        assertEquals("Game_merged.apk", builtIn.name)
        assertEquals(builtIn.absolutePath, builtInRepeat.absolutePath)

        val customA = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apks", "merged", signApk = true, keystoreId = "id-1", keystoreName = "antisplit"
        )
        val customB = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apks", "merged", signApk = true, keystoreId = "id-2", keystoreName = "release key"
        )
        val unsigned = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apks", "merged", signApk = false, keystoreId = "", keystoreName = null
        )
        assertEquals("Game_merged_antisplit.apk", customA.name)
        assertEquals("Game_merged_release_key.apk", customB.name)
        assertEquals("Game_merged_unsigned.apk", unsigned.name)

        val injectBuiltIn = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apk", "injected", signApk = true, keystoreId = "", keystoreName = null
        )
        val injectCustom = SplitSelector.buildOverwriteOutputFile(
            dir, "Game.apk", "injected", signApk = true, keystoreId = "id-1", keystoreName = "antisplit"
        )
        assertEquals("Game_injected.apk", injectBuiltIn.name)
        assertEquals("Game_injected_antisplit.apk", injectCustom.name)
    }
}
