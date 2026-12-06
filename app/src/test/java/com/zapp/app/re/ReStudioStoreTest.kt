package com.zapp.app.re

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class ReStudioStoreTest {

    @Test
    fun durableFilePathRejectsProcFdAndApkSchemes() {
        assertFalse(ReStudioStore.isDurableFilePath(""))
        assertFalse(ReStudioStore.isDurableFilePath("/proc/self/fd/42"))
        assertFalse(ReStudioStore.isDurableFilePath("apk://base.apk!/lib/arm64-v8a/libUE4.so"))

        val tmp = Files.createTempFile("zapp_re_store_", ".so")
        try {
            assertTrue(ReStudioStore.isDurableFilePath(tmp.toAbsolutePath().toString()))
        } finally {
            Files.deleteIfExists(tmp)
        }
        assertFalse(ReStudioStore.isDurableFilePath(tmp.toAbsolutePath().toString()))
    }

    @Test
    fun resetViewStateClearsCachesAndResetsPseudoState() {
        ReStudioStore.tabQueries[ReStudioStore.Tab.FUNCTIONS] = "Player"
        ReStudioStore.xrefTargetVa = 0x1234L
        ReStudioStore.isDisasmPseudoMode = true
        ReStudioStore.pseudoState.currentVa = 0x5678L
        ReStudioStore.pseudoState.currentCode = "void sub_5678(void) {}"
        ReStudioStore.navHistory.add(ReStudioStore.NavSpot(0x1000L, 0x1000L, "entry"))
        ReStudioStore.navIndex = 0

        ReStudioStore.resetViewStateForSession(0x4000L)

        assertTrue(ReStudioStore.tabQueries.isEmpty())
        assertEquals(0L, ReStudioStore.xrefTargetVa)
        assertFalse(ReStudioStore.isDisasmPseudoMode)
        assertEquals(0x4000L, ReStudioStore.disasmStartVa)
        assertEquals(0x4000L, ReStudioStore.disasmHighlightVa)
        assertEquals(0L, ReStudioStore.pseudoState.currentVa)
        assertEquals("", ReStudioStore.pseudoState.currentCode)
        assertTrue(ReStudioStore.navHistory.isEmpty())
        assertEquals(-1, ReStudioStore.navIndex)
    }
}
