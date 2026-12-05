package com.zapp.app.inject

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class DexOnCreateInjectorTest {

    private fun buildDex(vararg classes: ClassDef): ByteArray {
        val dex = ImmutableDexFile(Opcodes.getDefault(), classes.toList())
        val store = MemoryDataStore()
        DexPool.writeTo(store, dex)
        return store.data
    }

    private fun emptyImpl(regCount: Int): MutableMethodImplementation {
        return MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = regCount
            override fun getInstructions(): Iterable<Instruction> = emptyList()
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = emptyList()
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        })
    }

    private fun readOnCreate(dexBytes: ByteArray, type: String): Method {
        val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
        val cls = dex.classes.first { it.type == type }
        return cls.virtualMethods.first { it.name == "onCreate" }
    }

    private fun activityOnCreateNoLocals(): ByteArray {
        val superOnCreate = ImmutableMethodReference(
            "Landroid/app/Activity;",
            "onCreate",
            listOf("Landroid/os/Bundle;"),
            "V"
        )
        val impl = emptyImpl(2).apply {
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_SUPER, 2, 0, 1, 0, 0, 0, superOnCreate))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val method = ImmutableMethod(
            "Lcom/example/MainActivity;",
            "onCreate",
            listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
            "V",
            AccessFlags.PROTECTED.value,
            null,
            null,
            impl
        )
        val cls = ImmutableClassDef(
            "Lcom/example/MainActivity;",
            AccessFlags.PUBLIC.value,
            "Landroid/app/Activity;",
            null,
            null,
            null,
            null,
            listOf(method)
        )
        return buildDex(cls)
    }

    @Test
    fun normalizeClassDescriptor_handlesAllFormats() {
        assertEquals(
            "Lcom/foo/MainActivity;",
            DexOnCreateInjector.normalizeClassDescriptor("com.foo.MainActivity")
        )
        assertEquals(
            "Lcom/foo/MainActivity;",
            DexOnCreateInjector.normalizeClassDescriptor(".MainActivity", "com.foo")
        )
        assertEquals(
            "Lcom/foo/App;",
            DexOnCreateInjector.normalizeClassDescriptor("App", "com.foo")
        )
        assertEquals(
            "Lcom/foo/MainActivity;",
            DexOnCreateInjector.normalizeClassDescriptor("Lcom/foo/MainActivity;")
        )
    }

    @Test
    fun injectAfterSuper_shiftsRegistersWhenNoLocalsExist() {
        val dexBytes = activityOnCreateNoLocals()
        val result = DexOnCreateInjector.injectIntoDexBytes(
            dexBytes,
            "Lcom/example/MainActivity;",
            "mod",
            InjectTiming.AFTER_SUPER
        )
        assertNotNull(result)
        assertFalse(result!!.createdOnCreate)
        assertFalse(result.alreadyPresent)
        assertEquals(0, result.usedRegister)

        val patchedMethod = readOnCreate(result.modifiedDexBytes, "Lcom/example/MainActivity;")
        val impl = patchedMethod.implementation!!
        assertEquals(3, impl.registerCount)

        val insns = impl.instructions.toList()
        assertEquals(4, insns.size)
        // [0] invoke-super {v1, v2} (shifted from {v0, v1})
        assertEquals(Opcode.INVOKE_SUPER, insns[0].opcode)
        val superInsn = insns[0] as FiveRegisterInstruction
        assertEquals(1, superInsn.registerC)
        assertEquals(2, superInsn.registerD)
        // [1] const-string v0, "mod"
        assertEquals(Opcode.CONST_STRING, insns[1].opcode)
        assertEquals(0, (insns[1] as OneRegisterInstruction).registerA)
        assertEquals("mod", ((insns[1] as ReferenceInstruction).reference as StringReference).string)
        // [2] invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
        assertEquals(Opcode.INVOKE_STATIC, insns[2].opcode)
        val loadInsn = insns[2] as FiveRegisterInstruction
        assertEquals(0, loadInsn.registerC)
        val loadRef = (insns[2] as ReferenceInstruction).reference as MethodReference
        assertEquals("Ljava/lang/System;", loadRef.definingClass)
        assertEquals("loadLibrary", loadRef.name)
        // [3] return-void
        assertEquals(Opcode.RETURN_VOID, insns[3].opcode)
    }

    @Test
    fun injectBeforeSuper_placesLoadLibraryFirst() {
        val dexBytes = activityOnCreateNoLocals()
        val result = DexOnCreateInjector.injectIntoDexBytes(
            dexBytes,
            "Lcom/example/MainActivity;",
            "frida",
            InjectTiming.BEFORE_SUPER
        )!!

        val insns = readOnCreate(result.modifiedDexBytes, "Lcom/example/MainActivity;")
            .implementation!!.instructions.toList()
        assertEquals(Opcode.CONST_STRING, insns[0].opcode)
        assertEquals("frida", ((insns[0] as ReferenceInstruction).reference as StringReference).string)
        assertEquals(Opcode.INVOKE_STATIC, insns[1].opcode)
        assertEquals(Opcode.INVOKE_SUPER, insns[2].opcode)
        assertEquals(Opcode.RETURN_VOID, insns[3].opcode)
    }

    @Test
    fun inject_preservesLiveLocalRegisterWhenUsedAfterSuper() {
        val superOnCreate = ImmutableMethodReference(
            "Landroid/app/Activity;",
            "onCreate",
            listOf("Landroid/os/Bundle;"),
            "V"
        )
        val fieldRef = ImmutableFieldReference("Lcom/example/LiveActivity;", "tag", "Ljava/lang/String;")
        // 1 local (v0) and 2 params (v1=this, v2=Bundle). v0 is defined BEFORE super and read AFTER super.
        val impl = emptyImpl(3).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("keep")))
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_SUPER, 2, 1, 2, 0, 0, 0, superOnCreate))
            addInstruction(BuilderInstruction22c(Opcode.IPUT_OBJECT, 0, 1, fieldRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val method = ImmutableMethod(
            "Lcom/example/LiveActivity;",
            "onCreate",
            listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
            "V",
            AccessFlags.PROTECTED.value,
            null,
            null,
            impl
        )
        val field = ImmutableField(
            "Lcom/example/LiveActivity;",
            "tag",
            "Ljava/lang/String;",
            AccessFlags.PRIVATE.value,
            null,
            null,
            null
        )
        val cls = ImmutableClassDef(
            "Lcom/example/LiveActivity;",
            AccessFlags.PUBLIC.value,
            "Landroid/app/Activity;",
            null,
            null,
            null,
            listOf(field),
            listOf(method)
        )
        val result = DexOnCreateInjector.injectIntoDexBytes(
            buildDex(cls),
            "Lcom/example/LiveActivity;",
            "payload",
            InjectTiming.AFTER_SUPER
        )!!

        val outImpl = readOnCreate(result.modifiedDexBytes, "Lcom/example/LiveActivity;").implementation!!
        // Because v0 is live across super.onCreate, injector must allocate a fresh local instead of clobbering v0.
        assertEquals(4, outImpl.registerCount)
        val insns = outImpl.instructions.toList()
        val iput = insns.first { it.opcode == Opcode.IPUT_OBJECT } as TwoRegisterInstruction
        // Original v0 shifted to v1, original v1 (this) shifted to v2.
        assertEquals(1, iput.registerA)
        assertEquals(2, iput.registerB)
    }

    @Test
    fun inject_synthesizesOnCreateForApplicationWithoutOverride() {
        val appCls = ImmutableClassDef(
            "Lcom/example/MyApp;",
            AccessFlags.PUBLIC.value,
            "Landroid/app/Application;",
            null,
            null,
            null,
            null,
            null
        )
        val result = DexOnCreateInjector.injectIntoDexBytes(
            buildDex(appCls),
            "Lcom/example/MyApp;",
            "nativepatch",
            InjectTiming.AFTER_SUPER
        )!!
        assertTrue(result.createdOnCreate)

        val onCreate = readOnCreate(result.modifiedDexBytes, "Lcom/example/MyApp;")
        assertTrue(onCreate.parameterTypes.isEmpty())
        val insns = onCreate.implementation!!.instructions.toList()
        assertEquals(Opcode.INVOKE_SUPER, insns[0].opcode)
        assertEquals(Opcode.CONST_STRING, insns[1].opcode)
        assertEquals(Opcode.INVOKE_STATIC, insns[2].opcode)
        assertEquals(Opcode.RETURN_VOID, insns[3].opcode)
    }

    @Test
    fun inject_isIdempotentIfLibraryAlreadyLoaded() {
        val first = DexOnCreateInjector.injectIntoDexBytes(
            activityOnCreateNoLocals(),
            "Lcom/example/MainActivity;",
            "mod",
            InjectTiming.AFTER_SUPER
        )!!
        val second = DexOnCreateInjector.injectIntoDexBytes(
            first.modifiedDexBytes,
            "Lcom/example/MainActivity;",
            "mod",
            InjectTiming.AFTER_SUPER
        )!!
        assertTrue(second.alreadyPresent)
    }

    @Test
    fun injectStaticContextCall_invokesModMenuStartWithThisRegister() {
        val dexBytes = activityOnCreateNoLocals()
        val result = DexOnCreateInjector.injectStaticContextCall(
            dexBytes = dexBytes,
            targetDescriptor = "Lcom/example/MainActivity;",
            entryClassDescriptor = "Lcom/android/support/Main;",
            methodName = "Start",
            timing = InjectTiming.AFTER_SUPER
        )!!
        assertFalse(result.createdOnCreate)
        assertFalse(result.alreadyPresent)

        val impl = readOnCreate(result.modifiedDexBytes, "Lcom/example/MainActivity;").implementation!!
        // Should reuse p0 (register 0) directly without shifting registers.
        assertEquals(2, impl.registerCount)
        val insns = impl.instructions.toList()
        assertEquals(3, insns.size)
        assertEquals(Opcode.INVOKE_SUPER, insns[0].opcode)
        assertEquals(Opcode.INVOKE_STATIC, insns[1].opcode)
        val callInsn = insns[1] as FiveRegisterInstruction
        assertEquals(0, callInsn.registerC)
        val callRef = (insns[1] as ReferenceInstruction).reference as MethodReference
        assertEquals("Lcom/android/support/Main;", callRef.definingClass)
        assertEquals("Start", callRef.name)
        assertEquals(listOf("Landroid/content/Context;"), callRef.parameterTypes)
        assertEquals(Opcode.RETURN_VOID, insns[2].opcode)

        // Idempotent when called a second time.
        val repeat = DexOnCreateInjector.injectStaticContextCall(
            dexBytes = result.modifiedDexBytes,
            targetDescriptor = "Lcom/example/MainActivity;",
            entryClassDescriptor = "Lcom/android/support/Main;",
            methodName = "Start",
            timing = InjectTiming.AFTER_SUPER
        )!!
        assertTrue(repeat.alreadyPresent)
    }

    @Test
    fun injectClassInitGuard_insertsClassForNameInServiceOnCreate() {
        val superServiceOnCreate = ImmutableMethodReference(
            "Landroid/app/Service;",
            "onCreate",
            emptyList(),
            "V"
        )
        val impl = emptyImpl(1).apply {
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_SUPER, 1, 0, 0, 0, 0, 0, superServiceOnCreate))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val method = ImmutableMethod(
            "Lcom/android/support/Launcher;",
            "onCreate",
            emptyList(),
            "V",
            AccessFlags.PUBLIC.value,
            null,
            null,
            impl
        )
        val cls = ImmutableClassDef(
            "Lcom/android/support/Launcher;",
            AccessFlags.PUBLIC.value,
            "Landroid/app/Service;",
            null,
            null,
            null,
            null,
            listOf(method)
        )

        val result = DexOnCreateInjector.injectClassInitGuard(
            dexBytes = buildDex(cls),
            targetDescriptor = "Lcom/android/support/Launcher;",
            classFqcnToInit = "com.android.support.Loader"
        )!!
        assertFalse(result.createdOnCreate)
        assertFalse(result.alreadyPresent)

        val patched = readOnCreate(result.modifiedDexBytes, "Lcom/android/support/Launcher;").implementation!!
        assertEquals(2, patched.registerCount)
        val insns = patched.instructions.toList()
        assertEquals(Opcode.INVOKE_SUPER, insns[0].opcode)
        assertEquals(Opcode.CONST_STRING, insns[1].opcode)
        assertEquals("com.android.support.Loader", ((insns[1] as ReferenceInstruction).reference as StringReference).string)
        assertEquals(Opcode.INVOKE_STATIC, insns[2].opcode)
        val ref = (insns[2] as ReferenceInstruction).reference as MethodReference
        assertEquals("Ljava/lang/Class;", ref.definingClass)
        assertEquals("forName", ref.name)
        assertEquals(Opcode.RETURN_VOID, insns[3].opcode)
    }
}
