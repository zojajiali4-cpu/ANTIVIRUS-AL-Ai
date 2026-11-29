package com.antivirusalai.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DexMethodCallAnalyzerTest {
    @Test
    fun rejectsNonDexInputWithoutClaimingCoverage() {
        val result = DexMethodCallAnalyzer.analyze(byteArrayOf(1, 2, 3, 4))
        assertFalse(result.complete)
        assertEquals("DEX_HEADER_INVALID", result.errorCode)
        assertTrue(result.methodCallCounts.isEmpty())
    }

    @Test
    fun acceptsEmptyValidDexWithoutInventingMethodCalls() {
        val bytes = DexTestFixtures.emptyValidDex()

        val result = DexMethodCallAnalyzer.analyze(bytes)

        assertTrue(result.complete)
        assertEquals(0, result.classesVisited)
        assertEquals(0, result.methodsVisited)
        assertEquals(0, result.instructionsVisited)
        assertTrue(result.methodCallCounts.isEmpty())
    }

    @Test
    fun marksTruncatedDexAsIncomplete() {
        val bytes = ByteArray(0x40)
        byteArrayOf(0x64, 0x65, 0x78, 0x0a).copyInto(bytes)

        val result = DexMethodCallAnalyzer.analyze(bytes)

        assertFalse(result.complete)
        assertEquals("DEX_HEADER_INVALID", result.errorCode)
    }
}
