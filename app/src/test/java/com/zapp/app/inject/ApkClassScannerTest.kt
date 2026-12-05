package com.zapp.app.inject

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ApkClassScannerTest {

    private fun voidImpl(regCount: Int): MethodImplementation {
        return MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = regCount
            override fun getInstructions(): Iterable<Instruction> = emptyList()
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = emptyList()
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        }).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
    }

    private fun makeClassWithOnCreate(desc: String, hasBundleParam: Boolean): ClassDef {
        val params = if (hasBundleParam) {
            listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null))
        } else {
            emptyList()
        }
        val onCreate = ImmutableMethod(
            desc,
            "onCreate",
            params,
            "V",
            AccessFlags.PROTECTED.value,
            null,
            null,
            voidImpl(if (hasBundleParam) 2 else 1)
        )
        return ImmutableClassDef(
            desc,
            AccessFlags.PUBLIC.value,
            "Landroid/app/Activity;",
            null,
            null,
            null,
            null,
            listOf(onCreate)
        )
    }

    private fun makeHelperWithoutOnCreate(desc: String): ClassDef {
        val helper = ImmutableMethod(
            desc,
            "runHelper",
            emptyList(),
            "V",
            AccessFlags.PUBLIC.value,
            null,
            null,
            voidImpl(1)
        )
        return ImmutableClassDef(
            desc,
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(helper)
        )
    }

    private fun buildDex(vararg classes: ClassDef): ByteArray {
        val dex = ImmutableDexFile(Opcodes.getDefault(), classes.toList())
        val store = MemoryDataStore()
        DexPool.writeTo(store, dex)
        return store.data
    }

    private fun zipApkStream(dexBytes: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(dexBytes)
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("assets/big_blob.bin"))
            zos.write(ByteArray(1024))
            zos.closeEntry()
        }
        return out.toByteArray()
    }

    @Test
    fun scanApkStream_detectsOnCreateClassesAndSkipsNoiseAndHelpers() {
        val dex = buildDex(
            makeClassWithOnCreate("Lcom/game/SplashActivity;", hasBundleParam = true),
            makeClassWithOnCreate("Lcom/game/MyApp;", hasBundleParam = false),
            makeClassWithOnCreate("Landroidx/fragment/app/FragmentActivity;", hasBundleParam = true),
            makeHelperWithoutOnCreate("Lcom/game/MathHelper;")
        )
        val apkBytes = zipApkStream(dex)
        val result = ApkClassScanner.scanApkStream(ByteArrayInputStream(apkBytes))

        val names = result.entries.map { it.className }
        assertTrue(names.contains("com.game.SplashActivity"))
        assertTrue(names.contains("com.game.MyApp"))
        assertFalse(names.contains("androidx.fragment.app.FragmentActivity"))
        assertFalse(names.contains("com.game.MathHelper"))
        assertEquals(2, result.entries.size)
    }

    @Test
    fun filterEntries_matchesCaseInsensitiveAndCapsResults() {
        val many = (1..300).map { i ->
            EntryClassCandidate("com.game.Screen$i", "App onCreate", rank = 3)
        }
        val (clippedAll, totalAll) = ApkClassScanner.filterEntries(many, "", maxResults = 250)
        assertEquals(300, totalAll)
        assertEquals(250, clippedAll.size)

        val (filtered, totalMatched) = ApkClassScanner.filterEntries(many, "Screen99", maxResults = 250)
        assertEquals(1, totalMatched)
        assertEquals("com.game.Screen99", filtered.single().className)
    }
}
