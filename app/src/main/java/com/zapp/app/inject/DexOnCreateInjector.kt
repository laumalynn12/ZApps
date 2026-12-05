package com.zapp.app.inject

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.BuilderInstruction
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.debug.EndLocal
import com.android.tools.smali.dexlib2.iface.debug.RestartLocal
import com.android.tools.smali.dexlib2.iface.debug.StartLocal
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableEndLocal
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableRestartLocal
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableStartLocal
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.util.MethodUtil
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import java.io.ByteArrayInputStream
import java.lang.reflect.Proxy
import java.util.BitSet

enum class InjectTiming {
    AFTER_SUPER,
    BEFORE_SUPER
}

enum class TargetEntryMode {
    MAIN_ACTIVITY,
    APPLICATION,
    CUSTOM
}

data class DexInjectResult(
    val modifiedDexBytes: ByteArray,
    val classDescriptor: String,
    val createdOnCreate: Boolean,
    val alreadyPresent: Boolean,
    val usedRegister: Int
)

// Injects System.loadLibrary("<lib>") bytecode into a target class's onCreate inside a DEX buffer.
object DexOnCreateInjector {

    private val LOAD_LIBRARY_REF = ImmutableMethodReference(
        "Ljava/lang/System;",
        "loadLibrary",
        listOf("Ljava/lang/String;"),
        "V"
    )

    private val CLASS_FOR_NAME_REF = ImmutableMethodReference(
        "Ljava/lang/Class;",
        "forName",
        listOf("Ljava/lang/String;"),
        "Ljava/lang/Class;"
    )

    fun normalizeClassDescriptor(rawName: String, packageName: String? = null): String {
        val trimmed = rawName.trim()
        require(trimmed.isNotEmpty()) { "Target class name is empty." }
        if (trimmed.startsWith("L") && trimmed.endsWith(";")) {
            return trimmed
        }
        val fqcn = when {
            trimmed.startsWith(".") -> {
                val pkg = packageName?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("Package name required for relative class: $trimmed")
                pkg + trimmed
            }
            '.' !in trimmed && !packageName.isNullOrBlank() -> "$packageName.$trimmed"
            else -> trimmed
        }
        return "L${fqcn.replace('.', '/')};"
    }

    fun inspectClasses(dexBytes: ByteArray): Set<String> {
        val dex = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
        return dex.classes.mapTo(HashSet()) { it.type }
    }

    fun injectIntoDexBytes(
        dexBytes: ByteArray,
        targetDescriptor: String,
        libName: String,
        timing: InjectTiming
    ): DexInjectResult? = injectSpecIntoDexBytes(
        dexBytes = dexBytes,
        targetDescriptor = targetDescriptor,
        spec = InjectCallSpec.StringArgStaticCall(libName, LOAD_LIBRARY_REF),
        timing = timing,
        createIfMissing = true
    )

    fun injectClassInitGuard(
        dexBytes: ByteArray,
        targetDescriptor: String,
        classFqcnToInit: String
    ): DexInjectResult? = injectSpecIntoDexBytes(
        dexBytes = dexBytes,
        targetDescriptor = targetDescriptor,
        spec = InjectCallSpec.StringArgStaticCall(classFqcnToInit, CLASS_FOR_NAME_REF),
        timing = InjectTiming.AFTER_SUPER,
        createIfMissing = false
    )

    fun injectStaticContextCall(
        dexBytes: ByteArray,
        targetDescriptor: String,
        entryClassDescriptor: String,
        methodName: String,
        paramDescriptor: String = "Landroid/content/Context;",
        timing: InjectTiming
    ): DexInjectResult? {
        val ref = ImmutableMethodReference(
            entryClassDescriptor,
            methodName,
            listOf(paramDescriptor),
            "V"
        )
        return injectSpecIntoDexBytes(
            dexBytes = dexBytes,
            targetDescriptor = targetDescriptor,
            spec = InjectCallSpec.StaticContextCall(ref),
            timing = timing,
            createIfMissing = true
        )
    }

    private sealed interface InjectCallSpec {
        data class StringArgStaticCall(val arg: String, val methodRef: MethodReference) : InjectCallSpec
        data class StaticContextCall(val methodRef: MethodReference) : InjectCallSpec
    }

    private fun injectSpecIntoDexBytes(
        dexBytes: ByteArray,
        targetDescriptor: String,
        spec: InjectCallSpec,
        timing: InjectTiming,
        createIfMissing: Boolean
    ): DexInjectResult? {
        val dexFile = DexBackedDexFile.fromInputStream(Opcodes.getDefault(), ByteArrayInputStream(dexBytes))
        val targetClass = dexFile.classes.firstOrNull { it.type == targetDescriptor } ?: return null

        val existingOnCreate = findOnCreateMethod(targetClass)
        if (existingOnCreate != null) {
            val impl = existingOnCreate.implementation
                ?: throw IllegalStateException("Target onCreate has no code implementation: $targetDescriptor")

            val duplicate = when (spec) {
                is InjectCallSpec.StringArgStaticCall -> alreadyCallsStringStatic(impl, spec.arg, spec.methodRef)
                is InjectCallSpec.StaticContextCall -> alreadyCallsStaticContext(impl, spec.methodRef)
            }
            if (duplicate) {
                return DexInjectResult(
                    modifiedDexBytes = dexBytes,
                    classDescriptor = targetDescriptor,
                    createdOnCreate = false,
                    alreadyPresent = true,
                    usedRegister = -1
                )
            }

            val (newImpl, usedReg) = patchExistingMethod(existingOnCreate, impl, spec, timing)
            val updatedMethod = ImmutableMethod(
                existingOnCreate.definingClass,
                existingOnCreate.name,
                existingOnCreate.parameters,
                existingOnCreate.returnType,
                existingOnCreate.accessFlags,
                existingOnCreate.annotations,
                existingOnCreate.hiddenApiRestrictions,
                newImpl
            )
            val updatedBytes = rewriteDexReplacingMethod(dexFile, targetClass, existingOnCreate, updatedMethod)
            return DexInjectResult(
                modifiedDexBytes = updatedBytes,
                classDescriptor = targetDescriptor,
                createdOnCreate = false,
                alreadyPresent = false,
                usedRegister = usedReg
            )
        }

        if (!createIfMissing) return null

        val (syntheticMethod, usedReg) = buildSyntheticOnCreate(targetClass, spec, timing)
        val updatedBytes = rewriteDexAddingVirtualMethod(dexFile, targetClass, syntheticMethod)
        return DexInjectResult(
            modifiedDexBytes = updatedBytes,
            classDescriptor = targetDescriptor,
            createdOnCreate = true,
            alreadyPresent = false,
            usedRegister = usedReg
        )
    }

    private fun findOnCreateMethod(classDef: ClassDef): Method? {
        val virtuals = classDef.virtualMethods.toList()
        return virtuals.firstOrNull {
            it.name == "onCreate" && it.returnType == "V" &&
                it.parameterTypes == listOf("Landroid/os/Bundle;")
        } ?: virtuals.firstOrNull {
            it.name == "onCreate" && it.returnType == "V" && it.parameterTypes.isEmpty()
        }
    }

    private fun alreadyCallsStringStatic(
        impl: MethodImplementation,
        expectedArg: String,
        targetRef: MethodReference
    ): Boolean {
        val insns = impl.instructions.toList()
        for (i in 0 until insns.size - 1) {
            val first = insns[i]
            if (first.opcode == Opcode.CONST_STRING || first.opcode == Opcode.CONST_STRING_JUMBO) {
                val ref = (first as? ReferenceInstruction)?.reference as? StringReference ?: continue
                if (ref.string != expectedArg) continue
                val strReg = (first as OneRegisterInstruction).registerA
                val next = insns[i + 1]
                if (next.opcode == Opcode.INVOKE_STATIC) {
                    val mRef = (next as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val five = next as FiveRegisterInstruction
                    if (five.registerCount == 1 &&
                        five.registerC == strReg &&
                        mRef.definingClass == targetRef.definingClass &&
                        mRef.name == targetRef.name &&
                        mRef.parameterTypes == targetRef.parameterTypes
                    ) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private fun alreadyCallsStaticContext(impl: MethodImplementation, targetRef: MethodReference): Boolean {
        for (insn in impl.instructions) {
            if (insn.opcode == Opcode.INVOKE_STATIC || insn.opcode == Opcode.INVOKE_STATIC_RANGE) {
                val mRef = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.definingClass == targetRef.definingClass &&
                    mRef.name == targetRef.name &&
                    mRef.parameterTypes == targetRef.parameterTypes &&
                    mRef.returnType == targetRef.returnType
                ) {
                    return true
                }
            }
        }
        return false
    }

    private fun patchExistingMethod(
        method: Method,
        origImpl: MethodImplementation,
        spec: InjectCallSpec,
        timing: InjectTiming
    ): Pair<MethodImplementation, Int> {
        val insnList = origImpl.instructions.toList()
        val insertIdx = findInsertionIndex(insnList, timing)
        val paramRegs = MethodUtil.getParameterRegisterCount(method)

        return when (spec) {
            is InjectCallSpec.StringArgStaticCall -> {
                val localCount = (origImpl.registerCount - paramRegs).coerceAtLeast(0)
                val freeLocal = findDeadLocalRegister(origImpl, insnList, insertIdx, localCount)

                val baseImpl: MethodImplementation
                val targetReg: Int
                if (freeLocal != null) {
                    baseImpl = origImpl
                    targetReg = freeLocal
                } else {
                    if (origImpl.registerCount >= 16) {
                        throw IllegalStateException(
                            "Method register count (${origImpl.registerCount}) has no safe nibble local for injection."
                        )
                    }
                    baseImpl = shiftImplementationRegisters(origImpl, delta = 1)
                    targetReg = 0
                }

                val mutable = MutableMethodImplementation(baseImpl)
                val insnLoad = BuilderInstruction21c(
                    Opcode.CONST_STRING,
                    targetReg,
                    ImmutableStringReference(spec.arg)
                )
                val insnCall = BuilderInstruction35c(
                    Opcode.INVOKE_STATIC,
                    1,
                    targetReg, 0, 0, 0, 0,
                    spec.methodRef
                )
                mutable.addInstruction(insertIdx, insnCall)
                mutable.addInstruction(insertIdx, insnLoad)
                mutable to targetReg
            }
            is InjectCallSpec.StaticContextCall -> {
                // Instance parameter p0 ("this" Activity/Application Context) requires no scratch register.
                val thisReg = (origImpl.registerCount - paramRegs).coerceAtLeast(0)
                val mutable = MutableMethodImplementation(origImpl)
                val insnCall: BuilderInstruction = if (thisReg <= 15) {
                    BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, thisReg, 0, 0, 0, 0, spec.methodRef)
                } else {
                    BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, thisReg, 1, spec.methodRef)
                }
                mutable.addInstruction(insertIdx, insnCall)
                mutable to thisReg
            }
        }
    }

    private fun findInsertionIndex(insns: List<Instruction>, timing: InjectTiming): Int {
        if (timing == InjectTiming.BEFORE_SUPER) return 0
        for (i in insns.indices) {
            val insn = insns[i]
            if (insn.opcode == Opcode.INVOKE_SUPER || insn.opcode == Opcode.INVOKE_SUPER_RANGE) {
                val ref = (insn as? ReferenceInstruction)?.reference as? MethodReference
                if (ref?.name == "onCreate") {
                    return i + 1
                }
            }
        }
        return 0
    }

    // Conservative forward CFG reachability check: reg r in [0, localCount) is safe iff no path
    // from insertIdx reads r before writing r.
    private fun findDeadLocalRegister(
        impl: MethodImplementation,
        insns: List<Instruction>,
        insertIdx: Int,
        localCount: Int
    ): Int? {
        if (localCount <= 0 || insns.isEmpty()) return null
        val limit = minOf(localCount, 16)

        val addrToIdx = HashMap<Int, Int>(insns.size)
        var offset = 0
        for (i in insns.indices) {
            addrToIdx[offset] = i
            offset += insns[i].codeUnits
        }

        for (candidate in 0 until limit) {
            if (isRegisterDeadAt(impl, insns, addrToIdx, insertIdx, candidate)) {
                return candidate
            }
        }
        return null
    }

    private fun isRegisterDeadAt(
        impl: MethodImplementation,
        insns: List<Instruction>,
        addrToIdx: Map<Int, Int>,
        startIdx: Int,
        reg: Int
    ): Boolean {
        val visited = BitSet(insns.size)
        val queue = ArrayDeque<Int>()
        if (startIdx < insns.size) {
            visited.set(startIdx)
            queue.addLast(startIdx)
        }

        // Catch handlers reachable from instructions executed after startIdx could read a stale local.
        val tryCatchRanges = impl.tryBlocks.map { tb ->
            val startAddr = tb.startCodeAddress
            val endAddr = startAddr + tb.codeUnitCount
            val handlers = tb.exceptionHandlers.mapNotNull { addrToIdx[it.handlerCodeAddress] }
            Triple(startAddr, endAddr, handlers)
        }

        val codeAddrs = IntArray(insns.size)
        var addr = 0
        for (i in insns.indices) {
            codeAddrs[i] = addr
            addr += insns[i].codeUnits
        }

        while (queue.isNotEmpty()) {
            val idx = queue.removeFirst()
            val insn = insns[idx]
            val (reads, writes) = classifyRegisterUsage(insn)

            if (reg in reads) return false
            if (reg in writes) continue

            if (insn.opcode.canThrow()) {
                val curAddr = codeAddrs[idx]
                for ((tStart, tEnd, hIdxs) in tryCatchRanges) {
                    if (curAddr in tStart until tEnd) {
                        for (hIdx in hIdxs) {
                            if (!visited.get(hIdx)) {
                                visited.set(hIdx)
                                queue.addLast(hIdx)
                            }
                        }
                    }
                }
            }

            if (insn.opcode.canContinue() && idx + 1 < insns.size && !visited.get(idx + 1)) {
                visited.set(idx + 1)
                queue.addLast(idx + 1)
            }
            if (insn is OffsetInstruction) {
                val targetAddr = codeAddrs[idx] + insn.codeOffset
                val targetIdx = addrToIdx[targetAddr]
                if (targetIdx != null && !visited.get(targetIdx)) {
                    visited.set(targetIdx)
                    queue.addLast(targetIdx)
                }
            }
        }
        return true
    }

    private fun classifyRegisterUsage(insn: Instruction): Pair<Set<Int>, Set<Int>> {
        val reads = HashSet<Int>(4)
        val writes = HashSet<Int>(2)
        val opcode = insn.opcode

        when (insn) {
            is FiveRegisterInstruction -> {
                val count = insn.registerCount
                if (count > 0) reads.add(insn.registerC)
                if (count > 1) reads.add(insn.registerD)
                if (count > 2) reads.add(insn.registerE)
                if (count > 3) reads.add(insn.registerF)
                if (count > 4) reads.add(insn.registerG)
            }
            is RegisterRangeInstruction -> {
                val start = insn.startRegister
                for (k in 0 until insn.registerCount) {
                    reads.add(start + k)
                }
            }
            is ThreeRegisterInstruction -> {
                if (opcode.setsRegister()) {
                    writes.add(insn.registerA)
                    if (opcode.setsWideRegister()) writes.add(insn.registerA + 1)
                    reads.add(insn.registerB)
                    reads.add(insn.registerC)
                } else {
                    reads.add(insn.registerA)
                    reads.add(insn.registerB)
                    reads.add(insn.registerC)
                }
            }
            is TwoRegisterInstruction -> {
                if (opcode.setsRegister()) {
                    // Format 12x two-address opcodes like add-int/2addr read AND write regA.
                    if (opcode.name.endsWith("/2addr")) {
                        reads.add(insn.registerA)
                        if (opcode.setsWideRegister()) reads.add(insn.registerA + 1)
                    }
                    writes.add(insn.registerA)
                    if (opcode.setsWideRegister()) writes.add(insn.registerA + 1)
                    reads.add(insn.registerB)
                    // Conservative for wide move/ops.
                    reads.add(insn.registerB + 1)
                } else {
                    reads.add(insn.registerA)
                    reads.add(insn.registerA + 1)
                    reads.add(insn.registerB)
                    reads.add(insn.registerB + 1)
                }
            }
            is OneRegisterInstruction -> {
                if (opcode.setsRegister()) {
                    writes.add(insn.registerA)
                    if (opcode.setsWideRegister()) writes.add(insn.registerA + 1)
                } else {
                    reads.add(insn.registerA)
                    if (opcode.name.contains("wide") || opcode.name.contains("-double") || opcode.name.contains("-long")) {
                        reads.add(insn.registerA + 1)
                    }
                }
            }
        }
        return reads to writes
    }

    private fun shiftImplementationRegisters(orig: MethodImplementation, delta: Int): MethodImplementation {
        val shiftedInsns = orig.instructions.map { shiftInstruction(it, delta) }
        val shiftedDebug = orig.debugItems.map { item ->
            when (item) {
                is StartLocal -> ImmutableStartLocal(
                    item.codeAddress,
                    item.register + delta,
                    item.name,
                    item.type,
                    item.signature
                )
                is RestartLocal -> ImmutableRestartLocal(item.codeAddress, item.register + delta)
                is EndLocal -> ImmutableEndLocal(item.codeAddress, item.register + delta)
                else -> item
            }
        }
        return object : MethodImplementation {
            override fun getRegisterCount(): Int = orig.registerCount + delta
            override fun getInstructions(): Iterable<Instruction> = shiftedInsns
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = orig.tryBlocks
            override fun getDebugItems(): Iterable<DebugItem> = shiftedDebug
        }
    }

    private fun shiftInstruction(insn: Instruction, delta: Int): Instruction {
        val ifaces = collectInterfaces(insn.javaClass)
        return Proxy.newProxyInstance(insn.javaClass.classLoader, ifaces) { _, method, args ->
            val raw = if (args == null) method.invoke(insn) else method.invoke(insn, *args)
            when (method.name) {
                "getRegisterA", "getRegisterB", "getRegisterC",
                "getRegisterD", "getRegisterE", "getRegisterF",
                "getRegisterG", "getStartRegister" -> (raw as Int) + delta
                else -> raw
            }
        } as Instruction
    }

    private fun collectInterfaces(cls: Class<*>): Array<Class<*>> {
        val result = LinkedHashSet<Class<*>>()
        var cur: Class<*>? = cls
        while (cur != null) {
            for (iface in cur.interfaces) {
                result.add(iface)
            }
            cur = cur.superclass
        }
        return result.toTypedArray()
    }

    private fun buildSyntheticOnCreate(
        classDef: ClassDef,
        spec: InjectCallSpec,
        timing: InjectTiming
    ): Pair<Method, Int> {
        val superClass = classDef.superclass ?: "Landroid/app/Activity;"
        val isApplication = isLikelyApplication(superClass)
        val params = if (isApplication) {
            emptyList()
        } else {
            listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null))
        }
        val accessFlags = if (isApplication) {
            AccessFlags.PUBLIC.value
        } else {
            AccessFlags.PROTECTED.value
        }

        val needsScratch = spec is InjectCallSpec.StringArgStaticCall
        val thisReg = if (needsScratch) 1 else 0
        val regCount = (if (isApplication) 1 else 2) + if (needsScratch) 1 else 0

        val impl = MutableMethodImplementation(object : MethodImplementation {
            override fun getRegisterCount(): Int = regCount
            override fun getInstructions(): Iterable<Instruction> = emptyList()
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = emptyList()
            override fun getDebugItems(): Iterable<DebugItem> = emptyList()
        })

        val superRef = ImmutableMethodReference(
            superClass,
            "onCreate",
            if (isApplication) emptyList() else listOf("Landroid/os/Bundle;"),
            "V"
        )
        val insnSuper: BuilderInstruction = if (isApplication) {
            BuilderInstruction35c(Opcode.INVOKE_SUPER, 1, thisReg, 0, 0, 0, 0, superRef)
        } else {
            BuilderInstruction35c(Opcode.INVOKE_SUPER, 2, thisReg, thisReg + 1, 0, 0, 0, superRef)
        }
        val injectInsns: List<BuilderInstruction> = when (spec) {
            is InjectCallSpec.StringArgStaticCall -> listOf(
                BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(spec.arg)),
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, spec.methodRef)
            )
            is InjectCallSpec.StaticContextCall -> listOf(
                BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, thisReg, 0, 0, 0, 0, spec.methodRef)
            )
        }
        val insnRet = BuilderInstruction10x(Opcode.RETURN_VOID)

        if (timing == InjectTiming.BEFORE_SUPER) {
            injectInsns.forEach { impl.addInstruction(it) }
            impl.addInstruction(insnSuper)
        } else {
            impl.addInstruction(insnSuper)
            injectInsns.forEach { impl.addInstruction(it) }
        }
        impl.addInstruction(insnRet)

        val method = ImmutableMethod(
            classDef.type,
            "onCreate",
            params,
            "V",
            accessFlags,
            null,
            null,
            impl
        )
        return method to (if (needsScratch) 0 else thisReg)
    }

    private fun isLikelyApplication(superType: String): Boolean {
        val simple = superType.removeSuffix(";").substringAfterLast('/')
        return simple == "Application" || simple.endsWith("Application")
    }

    private fun rewriteDexReplacingMethod(
        dexFile: DexBackedDexFile,
        targetClass: ClassDef,
        oldMethod: Method,
        newMethod: Method
    ): ByteArray {
        val newVirtuals = targetClass.virtualMethods.map { m ->
            if (m === oldMethod || sameSignature(m, oldMethod)) newMethod else m
        }
        val updatedClass = ImmutableClassDef(
            targetClass.type,
            targetClass.accessFlags,
            targetClass.superclass,
            targetClass.interfaces,
            targetClass.sourceFile,
            targetClass.annotations,
            targetClass.staticFields,
            targetClass.instanceFields,
            targetClass.directMethods,
            newVirtuals
        )
        return writeUpdatedDex(dexFile, targetClass, updatedClass)
    }

    private fun rewriteDexAddingVirtualMethod(
        dexFile: DexBackedDexFile,
        targetClass: ClassDef,
        addedMethod: Method
    ): ByteArray {
        val newVirtuals = targetClass.virtualMethods.toMutableList().apply { add(addedMethod) }
        val updatedClass = ImmutableClassDef(
            targetClass.type,
            targetClass.accessFlags,
            targetClass.superclass,
            targetClass.interfaces,
            targetClass.sourceFile,
            targetClass.annotations,
            targetClass.staticFields,
            targetClass.instanceFields,
            targetClass.directMethods,
            newVirtuals
        )
        return writeUpdatedDex(dexFile, targetClass, updatedClass)
    }

    private fun writeUpdatedDex(
        dexFile: DexBackedDexFile,
        oldClass: ClassDef,
        newClass: ClassDef
    ): ByteArray {
        val updatedClasses = dexFile.classes.map { c ->
            if (c.type == oldClass.type) newClass else c
        }
        val outDex = ImmutableDexFile(dexFile.opcodes, updatedClasses)
        val store = MemoryDataStore()
        DexPool.writeTo(store, outDex)
        return store.data
    }

    private fun sameSignature(a: Method, b: Method): Boolean {
        return a.name == b.name &&
            a.returnType == b.returnType &&
            a.parameterTypes == b.parameterTypes
    }
}
