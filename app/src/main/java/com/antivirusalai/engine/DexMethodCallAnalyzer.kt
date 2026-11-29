package com.antivirusalai.engine

import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/**
 * Reads DEX instructions without loading or executing application code.
 *
 * Counts only actual invoke opcodes whose operand is a DEX method reference.
 * This is deliberately not a Droidware-68 adapter: the public dataset's custom
 * feature definitions are not sufficiently specified to claim parity.
 */
internal data class DexMethodCallAnalysis(
    val methodCallCounts: Map<String, Int>,
    val classesVisited: Int,
    val methodsVisited: Int,
    val instructionsVisited: Int,
    val complete: Boolean,
    val errorCode: String? = null
)

internal object DexMethodCallAnalyzer {
    private const val DEX_HEADER_SIZE = 0x70
    private const val MAX_CLASSES = 20_000
    private const val MAX_METHODS = 100_000
    private const val MAX_INSTRUCTIONS = 1_500_000
    private const val MAX_COUNT_PER_METHOD = 1_000_000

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

                    val implementation = method.implementation ?: continue
                    for (instruction in implementation.instructions) {
                        if (instructionsVisited >= boundedInstructionLimit) {
                            complete = false
                            break@classLoop
                        }
                        instructionsVisited++

                        // dexlib2 exposes the Dalvik mnemonic in Opcode.name (for example
                        // "invoke-virtual") rather than the Java enum constant name.
                        // Accept both representations to remain robust across library releases.
                        val opcodeName = instruction.opcode.name
                        if (!opcodeName.startsWith("invoke-", ignoreCase = true) &&
                            !opcodeName.startsWith("INVOKE_", ignoreCase = true)
                        ) continue
                        val reference = (instruction as? ReferenceInstruction)?.reference
                        if (reference !is MethodReference) continue

                        // Overloads are aggregated by declaring class and method name.
                        val key = reference.definingClass + "->" + reference.name
                        counts[key] = ((counts[key] ?: 0) + 1).coerceAtMost(MAX_COUNT_PER_METHOD)
                    }
                }
            }

            DexMethodCallAnalysis(
                methodCallCounts = counts.toMap(),
                classesVisited = classesVisited,
                methodsVisited = methodsVisited,
                instructionsVisited = instructionsVisited,
                complete = complete,
                errorCode = if (complete) null else "DEX_ANALYSIS_BUDGET_REACHED"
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
