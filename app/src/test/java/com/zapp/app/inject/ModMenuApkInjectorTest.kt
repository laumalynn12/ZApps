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

    private fun emptyStaticMethod(
        desc: String,
        name: String,
        paramDesc: String = "Landroid/content/Context;"
    ): ImmutableMethod {
        val impl = MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = 1
            override fun getInstructions(): Iterable<Instruction> = emptyList()
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = emptyList()
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        }).apply {
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val params = listOf(ImmutableMethodParameter(paramDesc, null, null))
        val flags = AccessFlags.PUBLIC.value or AccessFlags.STATIC.value
        return ImmutableMethod(desc, name, params, "V", flags, null, null, impl)
    }

    @Test
    fun scanStaticEntryMethods_ranksLoaderAndMainAndCustomActivityMethods() {
        val loaderCls = ImmutableClassDef(
            "Lcom/android/support/Loader;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(emptyStaticMethod("Lcom/android/support/Loader;", "Start"))
        )
        val mainCls = ImmutableClassDef(
            "Lcom/android/support/Main;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(
                emptyStaticMethod("Lcom/android/support/Main;", "Start"),
                emptyStaticMethod("Lcom/android/support/Main;", "StartWithoutPermission")
            )
        )
        val customCls = ImmutableClassDef(
            "Lcom/custom/menu/HookInit;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            null,
            null,
            null,
            null,
            listOf(
                emptyStaticMethod("Lcom/custom/menu/HookInit;", "Launch", "Landroid/app/Activity;")
            )
        )

        val methods = ModMenuApkInjector.scanStaticEntryMethods(
            listOf(buildDex(customCls, mainCls, loaderCls)),
            modPackageName = "com.custom.menu"
        )
        assertEquals(4, methods.size)
        assertEquals("com.android.support.Loader#Start(Context)", methods[0].displaySpec)
        assertEquals("com.android.support.Main#Start(Context)", methods[1].displaySpec)
        assertEquals("com.android.support.Main#StartWithoutPermission(Context)", methods[2].displaySpec)
        assertEquals("com.custom.menu.HookInit#Launch(Activity)", methods[3].displaySpec)
    }

    @Test
    fun parseCustomEntrySpec_parsesClassMethodAndParamType() {
        val actSpec = ModMenuApkInjector.parseCustomEntrySpec("com.mod.Hook#Init(Activity)")
        assertEquals(Triple("Lcom/mod/Hook;", "Init", "Landroid/app/Activity;"), actSpec)

        val ctxSpec = ModMenuApkInjector.parseCustomEntrySpec("com.mod.Loader#Start")
        assertEquals(Triple("Lcom/mod/Loader;", "Start", "Landroid/content/Context;"), ctxSpec)

        assertNull(ModMenuApkInjector.parseCustomEntrySpec("InvalidWithoutMethod"))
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

        assertNull(ModMenuApkInjector.filterModMenuDexClasses(modDex, existing))

        val store = MemoryDataStore()
        DexPool.writeTo(store, filtered)
        val reloaded = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(store.data))
        assertEquals(1, reloaded.classes.size)
    }
}
