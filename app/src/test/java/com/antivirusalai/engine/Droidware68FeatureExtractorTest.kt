package com.antivirusalai.engine

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class Droidware68FeatureExtractorTest {
    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun schemaContainsExactlyThePublished68FeaturesInOrder() {
        assertEquals(68, Droidware68FeatureExtractor.FEATURE_COUNT)
        assertEquals(68, Droidware68FeatureExtractor.FEATURE_NAMES.size)
        assertEquals("IPCAbuse", Droidware68FeatureExtractor.FEATURE_NAMES.first())
        assertEquals("Bluetooth", Droidware68FeatureExtractor.FEATURE_NAMES.last())
        assertEquals(
            "GetConnectionInfoCallCount",
            Droidware68FeatureExtractor.FEATURE_NAMES[37]
        )
    }

    @Test
    fun completeInputsProduceAll68ValuesButRequireParityCertification() {
        val javaFile = File(temporaryFolder.root, "Sample.java").apply {
            writeText(
                """
                // IPC Abuse and ipc abuse
                import java.lang.reflect.Method;
                class Sample { String worker = "WorkManager"; }
                """.trimIndent()
            )
        }

        val input = completeInput(javaFile).copy(
            javaSourceParityVerified = true,
            manifestParityVerified = true,
            dexParityVerified = true
        )

        val result = Droidware68FeatureExtractor.extract(input)

        assertTrue(result.complete)
        assertEquals(68, result.values.size)
        assertEquals(Droidware68FeatureExtractor.FEATURE_NAMES, result.values.keys.toList())
        assertTrue(result.missingFeatures.isEmpty())
        assertEquals(2f, result.values["IPCAbuse"] ?: Float.NaN, 0f)
        assertEquals(1f, result.values["TotalJavaFile"] ?: Float.NaN, 0f)
        assertEquals(1f, result.values["JavaLangReflectMethod"] ?: Float.NaN, 0f)
        assertEquals(1f, result.values["WorkManager"] ?: Float.NaN, 0f)
        assertEquals(1f, result.values["ReadSms"] ?: Float.NaN, 0f)
        assertEquals(1f, result.values["Internet"] ?: Float.NaN, 0f)
        assertEquals(0f, result.values["Bluetooth"] ?: Float.NaN, 0f)
        assertEquals(4f, result.values["GetConnectionInfoCallCount"] ?: Float.NaN, 0f)
        assertEquals(3f, result.values["ConnectOccurrences"] ?: Float.NaN, 0f)
        assertEquals(7f, result.values["RegisterListenerCallCount"] ?: Float.NaN, 0f)
        assertEquals(2f, result.values["RegisterListenerOccurrences"] ?: Float.NaN, 0f)
        assertTrue(result.parityVerified)
        assertTrue(result.modelInputReady)
    }

    @Test
    fun completeExtractionStillRequiresExplicitParityCertification() {
        val javaFile = File(temporaryFolder.root, "Sample.java").apply {
            writeText("class Sample {}")
        }

        val result = Droidware68FeatureExtractor.extract(completeInput(javaFile))

        assertTrue(result.complete)
        assertFalse(result.parityVerified)
        assertFalse(result.modelInputReady)
    }

    @Test
    fun missingJavaCorpusDoesNotBecomeTwentySixSyntheticZeroes() {
        val input = completeInput(javaFile = null).copy(
            javaSourceEnumerationComplete = false,
            javaSourceFiles = null
        )

        val result = Droidware68FeatureExtractor.extract(input)

        assertFalse(result.complete)
        assertFalse(result.modelInputReady)
        assertEquals(42, result.values.size)
        assertEquals(26, result.missingFeatures.size)
        assertFalse(result.values.containsKey("IPCAbuse"))
        assertFalse(result.values.containsKey("TotalJavaFile"))
        assertTrue("JAVA_SOURCE_UNAVAILABLE" in result.diagnostics)
    }

    @Test
    fun incompleteDexOrInvalidCountsAreNotEmittedAsZeroes() {
        val javaFile = File(temporaryFolder.root, "Sample.java").apply {
            writeText("class Sample {}")
        }
        val input = completeInput(javaFile).copy(
            dexMethodDeclarationCounts = mapOf("connect" to 1),
            dexSimpleMethodCallCounts = mapOf("getConnectionInfo" to -1),
            dexAnalysisComplete = true
        )

        val result = Droidware68FeatureExtractor.extract(input)

        assertFalse(result.complete)
        assertFalse(result.modelInputReady)
        assertFalse(result.values.containsKey("GetConnectionInfoCallCount"))
        assertFalse(result.values.containsKey("ConnectOccurrences"))
        assertTrue("DEX_METHOD_COUNTS_INVALID" in result.diagnostics)
    }

    @Test
    fun absentPermissionInACompleteManifestIsARealZero() {
        val javaFile = File(temporaryFolder.root, "Sample.java").apply {
            writeText("class Sample {}")
        }
        val input = completeInput(javaFile).copy(
            manifestPermissions = emptySet()
        )

        val result = Droidware68FeatureExtractor.extract(input)

        assertEquals(0f, result.values["ReadSms"] ?: Float.NaN, 0f)
        assertEquals(0f, result.values["Internet"] ?: Float.NaN, 0f)
        assertEquals(0f, result.values["Bluetooth"] ?: Float.NaN, 0f)
    }

    private fun completeInput(javaFile: File?) = Droidware68ExtractionInput(
        javaSourceFiles = javaFile?.let(::listOf),
        javaSourceEnumerationComplete = javaFile != null,
        manifestPermissions = setOf(
            "android.permission.READ_SMS",
            "android.permission.INTERNET",
            "android.permission.CHANGE_WIFI_STATE",
            "android.permission.USE_BIOMETRIC"
        ),
        manifestComplete = true,
        dexMethodDeclarationCounts = mapOf(
            "connect" to 3,
            "registerListener" to 2,
            "onResume" to 1
        ),
        dexSimpleMethodCallCounts = mapOf(
            "getConnectionInfo" to 4,
            "registerListener" to 7,
            "onPause" to 1
        ),
        dexAnalysisComplete = true
    )
}
