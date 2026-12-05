package com.zapp.app.inject

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class ModMenuApkInjectorTest {

    private fun buildDex(vararg classes: ClassDef): ByteArray {
        val dex = ImmutableDexFile(Opcodes.getDefault(), classes.toList())
        val store = MemoryDataStore()
        DexPool.writeTo(store, dex)
        return store.data
    }

    private fun emptyVoidMethod(desc: String, name: String, isStatic: Boolean, hasCtxParam: Boolean): ImmutableMethod {
        val regCount = if (isStatic) (if (hasCtxParam) 1 else 0) else 1
        val impl = MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = regCount
            override fun getInstructions(): Iterable<Instruction> = emptyList()
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = emptyList()
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        }).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val params = if (hasCtxParam) {
            listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null))
        } else {
            emptyList()
        }
        val flags = AccessFlags.PUBLIC.value or if (isStatic) AccessFlags.STATIC.value else 0
        return ImmutableMethod(desc, name, params, "V", flags, null, null, impl)
    }

    @Test
    fun findModMenuEntryPoint_detectsCustomPackageStartAndStartWithoutPermission() {
        val entryDesc = "Lcom/custom/mod/MenuEntry;"
        val start = emptyVoidMethod(entryDesc, "Start", isStatic = true, hasCtxParam = true)
        val noPerm = emptyVoidMethod(entryDesc, "StartWithoutPermission", isStatic = true, hasCtxParam = true)
        val cls = ImmutableClassDef(
            entryDesc,
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(start, noPerm)
        )

        val found = ModMenuApkInjector.findModMenuEntryPoint(listOf(buildDex(cls)))
        assertNotNull(found)
        assertEquals(entryDesc, found!!.classDescriptor)
        assertTrue(found.hasStart)
        assertTrue(found.hasStartWithoutPermission)
    }

    @Test
    fun selectMatchingAbis_intersectsWithTargetAndPreventsWrongArch() {
        val matched = ModMenuApkInjector.selectMatchingAbis(
            targetAbis = setOf("arm64-v8a"),
            modAbis = setOf("armeabi-v7a", "arm64-v8a")
        )
        assertEquals(listOf("arm64-v8a"), matched)

        val mismatched = ModMenuApkInjector.selectMatchingAbis(
            targetAbis = setOf("arm64-v8a"),
            modAbis = setOf("armeabi-v7a")
        )
        assertTrue(mismatched.isEmpty())

        val pureJavaTarget = ModMenuApkInjector.selectMatchingAbis(
            targetAbis = emptySet(),
            modAbis = setOf("arm64-v8a", "armeabi-v7a")
        )
        assertEquals(listOf("arm64-v8a", "armeabi-v7a"), pureJavaTarget)
    }

    @Test
    fun highestDexIndex_computesNextMultidexName() {
        assertEquals(1, ModMenuApkInjector.highestDexIndex(listOf("classes.dex")))
        assertEquals(3, ModMenuApkInjector.highestDexIndex(listOf("classes.dex", "classes2.dex", "classes3.dex")))
    }

    @Test
    fun filterModMenuDexClasses_skipsDuplicatesAndRetainsUniqueClasses() {
        val c1 = ImmutableClassDef("Lcom/android/support/Main;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null, null)
        val c2 = ImmutableClassDef("Lcom/android/support/Menu;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null, null)
        val modDex = buildDex(c1, c2)

        val existing = mutableSetOf("Lcom/android/support/Main;")
        val filtered = ModMenuApkInjector.filterModMenuDexClasses(modDex, existing)
        assertNotNull(filtered)
        assertEquals(1, filtered!!.classes.size)
        assertEquals("Lcom/android/support/Menu;", filtered.classes.first().type)

        // Filtering again when everything already exists returns null.
        assertNull(ModMenuApkInjector.filterModMenuDexClasses(modDex, existing))

        // Verify DexPool serializes the filtered DEX cleanly.
        val store = MemoryDataStore()
        DexPool.writeTo(store, filtered)
        val reloaded = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(store.data))
        assertEquals(1, reloaded.classes.size)
    }
}
