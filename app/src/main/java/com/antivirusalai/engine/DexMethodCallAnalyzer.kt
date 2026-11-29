package com.antivirusalai.engine

import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/**
 * Reads DEX instructions without loading or executing application code.
 *
 * Counts actual invoke opcodes and records method declarations for the small
 * set of names used by the published Droidware feature recipe. These raw
 * counts are inputs to a parity-gated adapter; they are not, by themselves,
 * proof that the Droidware-68 training semantics have been reproduced.
 */
internal data class DexMethodCallAnalysis(
    val methodCallCounts: Map<String, Int>,
    val classesVisited: Int,
    val methodsVisited: Int,
    val instructionsVisited: Int,
    val complete: Boolean,
    val errorCode: String? = null,
    /** Number of DEX method declarations grouped by simple method name. */
    val methodDeclarationCounts: Map<String, Int> = emptyMap(),
    /** Number of DEX invoke instructions grouped by referenced simple method name. */
    val simpleMethodCallCounts: Map<String, Int> = emptyMap()
)

internal object DexMethodCallAnalyzer {
    private const val DEX_HEADER_SIZE = 0x70
    private const val MAX_CLASSES = 20_000
    private const val MAX_METHODS = 100_000
    private const val MAX_INSTRUCTIONS = 1_500_000
    private const val MAX_COUNT_PER_METHOD = 1_000_000

    // Names that occur in the public Droidware-68 FCG column contract.
    // Keeping this set small avoids retaining counts for every method name.
    private val trackedMethodNames = setOf(
        "checkSelfPermission",
        "getConnectionInfo",
        "getSubscriberId",
        "getDeviceId",
        "getDrawable",
        "onResume",
        "connect",
        "onTouch",
        "newWakeLock",
        "setProgress",
        "getPackageInfo",
        "remove",
        "enqueue",
        "getSystemService",
        "cancel",
        "setAccessible",
        "openConnection",
        "registerListener",
        "getContentResolver",
        "requestPermissions",
        "getPrimaryClip",
        "onPause",
        "getSimSerialNumber"
    )

    fun analyze(
        bytes: ByteArray,
        classLimit: Int = MAX_CLASSES,
        methodLimit: Int = MAX_METHODS,
        instructionLimit: Int = MAX_INSTRUCTIONS
    ): DexMethodCallAnalysis {
        if (bytes.size < DEX_HEADER_SIZE || !bytes.startsWithDexMagic()) {
            return failed("DEX_HEADER_INVALID")
        }

        if (classLimit <= 0 || methodLimit <= 0 || instructionLimit <= 0) {
            return failed("DEX_ANALYSIS_BUDGET_REACHED")
        }

        return try {
            val dexFile = DexBackedDexFile(null, bytes)
            val boundedClassLimit = classLimit.coerceAtMost(MAX_CLASSES)
            val boundedMethodLimit = methodLimit.coerceAtMost(MAX_METHODS)
            val boundedInstructionLimit = instructionLimit.coerceAtMost(MAX_INSTRUCTIONS)
            val counts = linkedMapOf<String, Int>()
            val declarationCounts = linkedMapOf<String, Int>()
            val simpleCallCounts = linkedMapOf<String, Int>()
            var classesVisited = 0
            var methodsVisited = 0
            var instructionsVisited = 0
            var complete = true

            classLoop@ for (classDef in dexFile.classes) {
                if (classesVisited >= boundedClassLimit) {
                    complete = false
                    break
                }
                classesVisited++

                for (method in classDef.methods) {
                    if (methodsVisited >= boundedMethodLimit) {
                        complete = false
                        break@classLoop
                    }
                    methodsVisited++

                    if (method.name in trackedMethodNames) {
                        declarationCounts[method.name] = (
                            (declarationCounts[method.name] ?: 0) + 1
                        ).coerceAtMost(MAX_COUNT_PER_METHOD)
                    }

                    val implementation = method.implementation ?: continue
                    for (instruction in implementation.instructions) {
                        if (instructionsVisited >= boundedInstructionLimit) {
                            complete = false
                            break@classLoop
                        }
                        instructionsVisited++

                        // dexlib2 exposes the Dalvik mnemonic in Opcode.name
                        // (for example "invoke-virtual").
                        val opcodeName = instruction.opcode.name
                        if (!opcodeName.startsWith("invoke-", ignoreCase = true) &&
                            !opcodeName.startsWith("INVOKE_", ignoreCase = true)
                        ) continue
                        val reference = (instruction as? ReferenceInstruction)?.reference
                        if (reference !is MethodReference) continue

                        val methodName = reference.name
                        val key = reference.definingClass + "->" + methodName
                        counts[key] = ((counts[key] ?: 0) + 1).coerceAtMost(MAX_COUNT_PER_METHOD)

                        if (methodName in trackedMethodNames) {
                            simpleCallCounts[methodName] = (
                                (simpleCallCounts[methodName] ?: 0) + 1
                            ).coerceAtMost(MAX_COUNT_PER_METHOD)
                        }
                    }
                }
            }

            DexMethodCallAnalysis(
                methodCallCounts = counts.toMap(),
                classesVisited = classesVisited,
                methodsVisited = methodsVisited,
                instructionsVisited = instructionsVisited,
                complete = complete,
                errorCode = if (complete) null else "DEX_ANALYSIS_BUDGET_REACHED",
                methodDeclarationCounts = declarationCounts.toMap(),
                simpleMethodCallCounts = simpleCallCounts.toMap()
            )
        } catch (_: Exception) {
            failed("DEX_PARSE_FAILED")
        } catch (_: LinkageError) {
            failed("DEX_PARSER_LINKAGE_FAILED")
        }
    }

    private fun failed(code: String) = DexMethodCallAnalysis(
        methodCallCounts = emptyMap(),
        classesVisited = 0,
        methodsVisited = 0,
        instructionsVisited = 0,
        complete = false,
        errorCode = code
    )

    private fun ByteArray.startsWithDexMagic(): Boolean =
        this[0] == 0x64.toByte() &&
            this[1] == 0x65.toByte() &&
            this[2] == 0x78.toByte() &&
            this[3] == 0x0a.toByte()
}
