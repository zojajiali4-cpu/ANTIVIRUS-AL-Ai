package com.antivirusalai.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MultiSignalRiskScorerTest {
    @Test
    fun oneCapabilityGroupIsNotEnoughForMultiSignalSuspicion() {
        val permission = PermissionAssessment(
            score = 3,
            suspicious = false,
            evidence = listOf(
                ScanEvidence("MANIFEST_SIGNAL", "Manifest signal", "Review context.", EvidenceSeverity.LOW)
            )
        )
        val static = StaticAnalysisReport(
            format = "APK",
            supported = true,
            complete = true,
            entryCount = 3,
            expandedBytes = 1024L,
            evidence = emptyList(),
            signalCategories = emptySet(),
            riskPoints = 0
        )

        val result = MultiSignalRiskScorer.assess(permission, static)

        assertEquals(setOf("MANIFEST_CAPABILITIES"), result.independentSignalGroups)
        assertFalse(result.suspicious)
    }

    @Test
    fun independentManifestAndCodeGroupsProduceReviewSignalAtThreshold() {
        val permission = PermissionAssessment(score = 3, suspicious = false, evidence = emptyList())
        val static = StaticAnalysisReport(
            format = "APK",
            supported = true,
            complete = true,
            entryCount = 12,
            expandedBytes = 4096L,
            evidence = listOf(
                ScanEvidence("DEX_DYNAMIC_CODE_LOADING", "Dynamic loading", "Review source.", EvidenceSeverity.LOW),
                ScanEvidence("DEX_PROCESS_BUILDER_API", "Process builder", "Review use.", EvidenceSeverity.LOW)
            ),
            signalCategories = setOf("SENSITIVE_API", "DYNAMIC_CODE"),
            riskPoints = 5
        )

        val result = MultiSignalRiskScorer.assess(permission, static)

        assertTrue(result.independentSignalGroups.contains("MANIFEST_CAPABILITIES"))
        assertTrue(result.independentSignalGroups.contains("DEX_CAPABILITIES"))
        assertTrue(result.independentSignalGroups.contains("CODE_EXECUTION_OR_LOADING"))
        assertEquals(8, result.score)
        assertTrue(result.suspicious)
        assertTrue(result.evidence.any { it.code == "INDEPENDENT_MULTI_SIGNAL_HEURISTIC" })
    }

    @Test
    fun noSignalsRemainNonSuspiciousAndVersionIsExplicit() {
        val static = StaticAnalysisReport(
            format = "ZIP",
            supported = true,
            complete = true,
            entryCount = 1,
            expandedBytes = 10L,
            evidence = emptyList(),
            signalCategories = emptySet(),
            riskPoints = 0
        )

        val result = MultiSignalRiskScorer.assess(null, static)

        assertEquals(0, result.score)
        assertFalse(result.suspicious)
        assertTrue(result.independentSignalGroups.isEmpty())
        assertEquals("ALAI-LOCAL-EXPERT-1", MultiSignalRiskScorer.VERSION)
    }
}
