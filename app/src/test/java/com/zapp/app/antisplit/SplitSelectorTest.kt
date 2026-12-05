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
    fun invertSelectionFlipsAllEntries() {
        val entries = listOf("base.apk", "split_config.in.apk", "split_config.ja.apk")
        val inverted = SplitSelector.invertSelection(entries, setOf("split_config.in.apk", "split_config.ja.apk"))
        assertEquals(setOf("base.apk"), inverted)
    }

    @Test
    fun buildOutputFileNameStripsBundleExtension() {
        assertEquals("Discord_merged.apk", SplitSelector.buildOutputFileName("Discord.apks"))
        assertEquals("Game_merged.apk", SplitSelector.buildOutputFileName("Game.xapk"))
        assertEquals("App_merged.apk", SplitSelector.buildOutputFileName("App.apkm"))
    }

    @Test
    fun uniqueOutputFileAvoidsCollisions() {
        val dir = kotlin.io.path.createTempDirectory("zapp_test_").toFile()
        try {
            val first = File(dir, "App_merged.apk")
            first.writeText("x")
            val next = SplitSelector.uniqueOutputFile(dir, "App_merged.apk")
            assertEquals("App_merged(2).apk", next.name)
        } finally {
            dir.deleteRecursively()
        }
    }
}
