package com.antivirusalai.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OnDeviceMlScorerTest {
    @Test
    fun forestReturnsLeafRiskAndPathExplanation() {
        val index = OnDeviceMlScorer.FEATURE_NAMES.indexOf("permission_count")
        val tree = MlDecisionTree(
            listOf(
                MlTreeNode(index, 2.5f, 1, 2, 0f),
                MlTreeNode(-1, 0f, -1, -1, 0.05f),
                MlTreeNode(-1, 0f, -1, -1, 0.90f)
            )
        )
        val model = MlForestModel(
            version = "unit-test",
            threshold = 0.80f,
            featureNames = OnDeviceMlScorer.FEATURE_NAMES,
            trees = listOf(tree, tree, tree)
        )
        val (score, explanation) = model.predict(
            MlFeatureVector(
                featureCount = OnDeviceMlScorer.FEATURE_NAMES.size,
                values = mapOf("permission_count" to 7f)
            )
        )
        assertEquals(0.90f, score, 0.0001f)
        assertEquals(listOf("permission_count"), explanation)
    }

    @Test
    fun benignBranchRemainsBelowDecisionThreshold() {
        val index = OnDeviceMlScorer.FEATURE_NAMES.indexOf("debuggable")
        val tree = MlDecisionTree(
            listOf(
                MlTreeNode(index, 0.5f, 1, 2, 0f),
                MlTreeNode(-1, 0f, -1, -1, 0.02f),
                MlTreeNode(-1, 0f, -1, -1, 0.95f)
            )
        )
        val model = MlForestModel(
            version = "unit-test",
            threshold = 0.80f,
            featureNames = OnDeviceMlScorer.FEATURE_NAMES,
            trees = listOf(tree)
        )
        val (score, _) = model.predict(featureVector("debuggable" to 0f))
        assertTrue(score < model.threshold)
    }
    @Test
    fun schemaTwoModelLoadsAndLegacySchemaOneIsRejected() {
        val json = modelJson("ALAI-MV-FOREST/2", 2)
        val parsed = MlForestModel.parse(json)
        val (score, _) = parsed.predict(featureVector())
        assertEquals(0.25f, score, 0.0001f)
    }

    @Test(expected = IllegalArgumentException::class)
    fun schemaOneModelIsRejectedAfterDexFeatureSemanticsChange() {
        MlForestModel.parse(modelJson("ALAI-MV-FOREST/1", 1))
    }

    @Test
    fun dexCapabilityFeatureRequiresAnObservedInvokeInstruction() {
        val report = StaticAnalysisReport(
            format = "APK",
            supported = true,
            complete = true,
            entryCount = 1,
            expandedBytes = 128L,
            evidence = emptyList(),
            signalCategories = emptySet(),
            riskPoints = 0,
            dexMethodCallCounts = mapOf("Landroid/telephony/SmsManager;->sendTextMessage" to 2)
        )

        val features = OnDeviceMlScorer.extractFeatures(
            apk = null,
            static = report,
            fileSizeBytes = 128L,
            contentEngineState = ContentEngineState.UNAVAILABLE
        )

        assertEquals(1f, features.values["dex_sms_api"] ?: 0f, 0f)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsIncompleteFeatureVectorInsteadOfSilentlyZeroFilling() {
        testModel().predict(
            MlFeatureVector(
                featureCount = OnDeviceMlScorer.FEATURE_NAMES.size,
                values = mapOf("permission_count" to 2f)
            )
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsNonFiniteFeatureValues() {
        val values = OnDeviceMlScorer.FEATURE_NAMES.associateWith { 0f }.toMutableMap()
        values["permission_count"] = Float.NaN
        testModel().predict(MlFeatureVector(OnDeviceMlScorer.FEATURE_NAMES.size, values))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsDexStyleForestTreeBackEdgeBeforeInference() {
        val index = OnDeviceMlScorer.FEATURE_NAMES.indexOf("permission_count")
        MlForestModel.parse(
            modelJsonWithTree(
                "[[$index,0.5,0,2,0.0],[-1,0.0,-1,-1,0.1],[-1,0.0,-1,-1,0.9]]"
            )
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsSharedChildNodesInForestTree() {
        val index = OnDeviceMlScorer.FEATURE_NAMES.indexOf("permission_count")
        MlForestModel.parse(
            modelJsonWithTree(
                "[[$index,0.5,1,2,0.0],[$index,0.5,3,4,0.0]," +
                    "[$index,0.5,3,5,0.0],[-1,0.0,-1,-1,0.1]," +
                    "[-1,0.0,-1,-1,0.2],[-1,0.0,-1,-1,0.9]]"
            )
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsUnreachableNodesInForestTree() {
        val index = OnDeviceMlScorer.FEATURE_NAMES.indexOf("permission_count")
        MlForestModel.parse(
            modelJsonWithTree(
                "[[$index,0.5,1,2,0.0],[-1,0.0,-1,-1,0.1]," +
                    "[$index,0.5,3,4,0.0],[-1,0.0,-1,-1,0.2]," +
                    "[-1,0.0,-1,-1,0.9],[-1,0.0,-1,-1,0.3]]"
            )
        )
    }

    private fun testModel() = MlForestModel(
        version = "unit-test",
        threshold = 0.5f,
        featureNames = OnDeviceMlScorer.FEATURE_NAMES,
        trees = listOf(
            MlDecisionTree(listOf(MlTreeNode(-1, 0f, -1, -1, 0.25f)))
        )
    )

    private fun featureVector(vararg overrides: Pair<String, Float>): MlFeatureVector {
        val values = OnDeviceMlScorer.FEATURE_NAMES.associateWith { 0f }.toMutableMap()
        values.putAll(overrides)
        return MlFeatureVector(OnDeviceMlScorer.FEATURE_NAMES.size, values)
    }

    private fun modelJsonWithTree(
        tree: String,
        format: String = "ALAI-MV-FOREST/2",
        schemaVersion: Int = 2
    ): String {
        val features = OnDeviceMlScorer.FEATURE_NAMES.joinToString(",") { "\\\"$it\\\"" }
        return """{"format":"$format","model_version":"2.0.0","feature_schema_version":$schemaVersion,"decision_threshold":0.5,"features":[$features],"trees":[$tree]}"""
    }

    private fun modelJson(format: String, schemaVersion: Int): String {
        val features = OnDeviceMlScorer.FEATURE_NAMES.joinToString(",") { "\"$it\"" }
        return """{"format":"$format","model_version":"2.0.0","feature_schema_version":$schemaVersion,"decision_threshold":0.5,"features":[$features],"trees":[[[-1,0.0,-1,-1,0.25]]]}"""
    }

}
