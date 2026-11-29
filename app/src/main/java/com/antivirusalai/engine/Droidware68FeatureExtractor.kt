package com.antivirusalai.engine

import java.io.File
import java.util.Locale

/**
 * Reconstructs the published 68-column Droidware feature contract from its
 * three source modalities: decompiled Java text, DEX method references, and
 * AndroidManifest permissions.
 *
 * This adapter deliberately fails closed. A missing source modality is not
 * converted to zeroes. The app must not feed a partial vector to the model.
 * Source-parity flags default to false and may only be enabled after parity
 * tests against the exact reference extractor and APK corpus have passed.
 */
internal data class Droidware68ExtractionInput(
    val javaSourceFiles: List<File>? = null,
    val javaSourceEnumerationComplete: Boolean = false,
    val manifestPermissions: Set<String>? = null,
    val manifestComplete: Boolean = false,
    val dexMethodDeclarationCounts: Map<String, Int>? = null,
    val dexSimpleMethodCallCounts: Map<String, Int>? = null,
    val dexAnalysisComplete: Boolean = false,
    val javaSourceParityVerified: Boolean = false,
    val manifestParityVerified: Boolean = false,
    val dexParityVerified: Boolean = false
)

internal data class Droidware68ExtractionResult(
    /** Only features backed by a complete source modality are included. */
    val values: Map<String, Float>,
    val missingFeatures: List<String>,
    /** True means all 68 values were extracted, not that parity is certified. */
    val complete: Boolean,
    val parityVerified: Boolean,
    /** This is the only state that may be passed to a production model. */
    val modelInputReady: Boolean,
    val diagnostics: List<String>
)

internal object Droidware68FeatureExtractor {
    const val FEATURE_COUNT = 68
    private const val MAX_JAVA_SOURCE_FILES = 50_000
    private const val MAX_JAVA_SOURCE_BYTES = 128L * 1024L * 1024L
    private const val MAX_FEATURE_COUNT = 1_000_000

    val FEATURE_NAMES = listOf(
        "IPCAbuse",
        "NDK",
        "ServiceLifecycle",
        "WorkManager",
        "TotalJavaFile",
        "JavaLangReflectMethod",
        "RootAccess",
        "ReadSms",
        "ContentResolver",
        "UseFingerprint",
        "JavaSecurityCertX509Certificate",
        "ReceiveSms",
        "CustomPermission",
        "BluetoothAdmin",
        "JavaNetSocket",
        "UpdateAppOpsStats",
        "IntentSniffing",
        "JavaNetUrl",
        "UseBiometric",
        "AccessNetworkState",
        "AccountManager",
        "WebViewExploits",
        "ReadUserDictionary",
        "ContentProvider",
        "Vibrate1",
        "ChangeWifiState1",
        "JavaxNetSslSslsocket",
        "JavaSecurityCertCertificateFactory",
        "JavaNioFileAttributeFileTime",
        "JavaNetHttpURLConnection",
        "JavaNetUri",
        "JavaSecurityKeyPair",
        "JavaNioFileStandardCopyOption",
        "JavaSecurityKeyFactory",
        "JavaNetInetAddress",
        "JavaNioFileAttributeUserPrincipal",
        "CheckSelfPermissionCallCount",
        "GetConnectionInfoCallCount",
        "GetSubscriberIdCallCount",
        "GetDeviceIdCallCount",
        "GetDrawableOccurrences",
        "OnResumeOccurrences",
        "ConnectOccurrences",
        "OnTouchCallCount",
        "NewWakeLockCallCount",
        "SetProgressOccurrences",
        "GetPackageInfoCallCount",
        "RemoveOccurrences",
        "EnqueueOccurrences",
        "GetSystemServiceCallCount",
        "CancelOccurrences",
        "SetAccessibleCallCount",
        "OpenConnectionCallCount",
        "RegisterListenerCallCount",
        "GetContentResolverCallCount",
        "RegisterListenerOccurrences",
        "RequestPermissionsCallCount",
        "GetPrimaryClipCallCount",
        "GetPrimaryClipOccurrences",
        "OnPauseCallCount",
        "GetSimSerialNumberCallCount",
        "Internet",
        "AccessCoarseLocation",
        "Vibrate",
        "AccessFineLocation",
        "SendSms",
        "ChangeWifiState",
        "Bluetooth"
    )

    /**
     * These 26 columns are raw, case-insensitive substring counts over each
     * decompiled .java line, matching the published Python implementation's
     * line.lower().count(keyword) behavior (non-overlapping occurrences).
     */
    private val javaKeywords = linkedMapOf(
        "IPCAbuse" to "ipc abuse",
        "NDK" to "ndk",
        "ServiceLifecycle" to "service lifecycle",
        "WorkManager" to "workmanager",
        "JavaLangReflectMethod" to "java.lang.reflect.method",
        "RootAccess" to "root access",
        "ContentResolver" to "contentresolver",
        "JavaSecurityCertX509Certificate" to "java.security.cert.x509certificate",
        "CustomPermission" to "custom permission",
        "JavaNetSocket" to "java.net.socket",
        "IntentSniffing" to "intent sniffing",
        "JavaNetUrl" to "java.net.url",
        "AccountManager" to "accountmanager",
        "WebViewExploits" to "webview exploits",
        "ContentProvider" to "contentprovider",
        "JavaxNetSslSslsocket" to "javax.net.ssl.sslsocket",
        "JavaSecurityCertCertificateFactory" to "java.security.cert.certificatefactory",
        "JavaNioFileAttributeFileTime" to "java.nio.file.attribute.filetime",
        "JavaNetHttpURLConnection" to "java.net.httpurlconnection",
        "JavaNetUri" to "java.net.uri",
        "JavaSecurityKeyPair" to "java.security.keypair",
        "JavaNioFileStandardCopyOption" to "java.nio.file.standardcopyoption",
        "JavaSecurityKeyFactory" to "java.security.keyfactory",
        "JavaNetInetAddress" to "java.net.inetaddress",
        "JavaNioFileAttributeUserPrincipal" to "java.nio.file.attribute.userprincipal"
    )

    /** Manifest permission flags selected from the Droidware feature recipe. */
    private val manifestPermissions = linkedMapOf(
        "ReadSms" to "READ_SMS",
        "UseFingerprint" to "USE_FINGERPRINT",
        "ReceiveSms" to "RECEIVE_SMS",
        "BluetoothAdmin" to "BLUETOOTH_ADMIN",
        "UpdateAppOpsStats" to "UPDATE_APP_OPS_STATS",
        "UseBiometric" to "USE_BIOMETRIC",
        "AccessNetworkState" to "ACCESS_NETWORK_STATE",
        "ReadUserDictionary" to "READ_USER_DICTIONARY",
        "Vibrate1" to "VIBRATE",
        "ChangeWifiState1" to "CHANGE_WIFI_STATE",
        "Internet" to "INTERNET",
        "AccessCoarseLocation" to "ACCESS_COARSE_LOCATION",
        "Vibrate" to "VIBRATE",
        "AccessFineLocation" to "ACCESS_FINE_LOCATION",
        "SendSms" to "SEND_SMS",
        "ChangeWifiState" to "CHANGE_WIFI_STATE",
        "Bluetooth" to "BLUETOOTH"
    )

    private enum class DexMetric { DECLARATION_OCCURRENCES, INVOKE_CALL_COUNT }

    private data class DexFeature(val methodName: String, val metric: DexMetric)

    /** The source pipeline separates method declaration occurrences and XREF call counts. */
    private val dexFeatures = linkedMapOf(
        "CheckSelfPermissionCallCount" to DexFeature("checkSelfPermission", DexMetric.INVOKE_CALL_COUNT),
        "GetConnectionInfoCallCount" to DexFeature("getConnectionInfo", DexMetric.INVOKE_CALL_COUNT),
        "GetSubscriberIdCallCount" to DexFeature("getSubscriberId", DexMetric.INVOKE_CALL_COUNT),
        "GetDeviceIdCallCount" to DexFeature("getDeviceId", DexMetric.INVOKE_CALL_COUNT),
        "GetDrawableOccurrences" to DexFeature("getDrawable", DexMetric.DECLARATION_OCCURRENCES),
        "OnResumeOccurrences" to DexFeature("onResume", DexMetric.DECLARATION_OCCURRENCES),
        "ConnectOccurrences" to DexFeature("connect", DexMetric.DECLARATION_OCCURRENCES),
        "OnTouchCallCount" to DexFeature("onTouch", DexMetric.INVOKE_CALL_COUNT),
        "NewWakeLockCallCount" to DexFeature("newWakeLock", DexMetric.INVOKE_CALL_COUNT),
        "SetProgressOccurrences" to DexFeature("setProgress", DexMetric.DECLARATION_OCCURRENCES),
        "GetPackageInfoCallCount" to DexFeature("getPackageInfo", DexMetric.INVOKE_CALL_COUNT),
        "RemoveOccurrences" to DexFeature("remove", DexMetric.DECLARATION_OCCURRENCES),
        "EnqueueOccurrences" to DexFeature("enqueue", DexMetric.DECLARATION_OCCURRENCES),
        "GetSystemServiceCallCount" to DexFeature("getSystemService", DexMetric.INVOKE_CALL_COUNT),
        "CancelOccurrences" to DexFeature("cancel", DexMetric.DECLARATION_OCCURRENCES),
        "SetAccessibleCallCount" to DexFeature("setAccessible", DexMetric.INVOKE_CALL_COUNT),
        "OpenConnectionCallCount" to DexFeature("openConnection", DexMetric.INVOKE_CALL_COUNT),
        "RegisterListenerCallCount" to DexFeature("registerListener", DexMetric.INVOKE_CALL_COUNT),
        "GetContentResolverCallCount" to DexFeature("getContentResolver", DexMetric.INVOKE_CALL_COUNT),
        "RegisterListenerOccurrences" to DexFeature("registerListener", DexMetric.DECLARATION_OCCURRENCES),
        "RequestPermissionsCallCount" to DexFeature("requestPermissions", DexMetric.INVOKE_CALL_COUNT),
        "GetPrimaryClipCallCount" to DexFeature("getPrimaryClip", DexMetric.INVOKE_CALL_COUNT),
        "GetPrimaryClipOccurrences" to DexFeature("getPrimaryClip", DexMetric.DECLARATION_OCCURRENCES),
        "OnPauseCallCount" to DexFeature("onPause", DexMetric.INVOKE_CALL_COUNT),
        "GetSimSerialNumberCallCount" to DexFeature("getSimSerialNumber", DexMetric.INVOKE_CALL_COUNT)
    )

    init {
        check(FEATURE_NAMES.size == FEATURE_COUNT)
        check(javaKeywords.size + 1 + manifestPermissions.size + dexFeatures.size == FEATURE_COUNT)
        check((javaKeywords.keys + "TotalJavaFile" + manifestPermissions.keys + dexFeatures.keys).toSet().size == FEATURE_COUNT)
    }

    fun extract(input: Droidware68ExtractionInput): Droidware68ExtractionResult {
        val values = linkedMapOf<String, Float>()
        val diagnostics = mutableListOf<String>()

        extractJavaFeatures(input, values, diagnostics)
        extractManifestFeatures(input, values, diagnostics)
        extractDexFeatures(input, values, diagnostics)

        val missing = FEATURE_NAMES.filterNot(values::containsKey)
        // The linked map is deliberately emitted in the exact CSV/model column
        // order. Never rely on modality processing order when serializing input.
        val orderedValues = linkedMapOf<String, Float>()
        FEATURE_NAMES.forEach { feature ->
            values[feature]?.let { orderedValues[feature] = it }
        }
        val parityVerified = input.javaSourceParityVerified &&
            input.manifestParityVerified &&
            input.dexParityVerified
        return Droidware68ExtractionResult(
            values = orderedValues,
            missingFeatures = missing,
            complete = missing.isEmpty(),
            parityVerified = parityVerified,
            modelInputReady = missing.isEmpty() && parityVerified,
            diagnostics = diagnostics.toList()
        )
    }

    private fun extractJavaFeatures(
        input: Droidware68ExtractionInput,
        values: MutableMap<String, Float>,
        diagnostics: MutableList<String>
    ) {
        val files = input.javaSourceFiles
        if (!input.javaSourceEnumerationComplete || files == null) {
            diagnostics += "JAVA_SOURCE_UNAVAILABLE"
            return
        }

        val javaFiles = files.filter { it.isFile && it.name.endsWith(".java") }
        if (javaFiles.size > MAX_JAVA_SOURCE_FILES) {
            diagnostics += "JAVA_SOURCE_FILE_BUDGET_REACHED"
            return
        }

        val counts = javaKeywords.keys.associateWith { 0 }.toMutableMap()
        var totalBytes = 0L
        try {
            for (file in javaFiles) {
                if (!file.canRead()) throw IllegalStateException("JAVA_SOURCE_UNREADABLE")
                val fileBytes = file.length()
                if (fileBytes < 0L || fileBytes > MAX_JAVA_SOURCE_BYTES - totalBytes) {
                    throw IllegalStateException("JAVA_SOURCE_BYTE_BUDGET_REACHED")
                }
                totalBytes += fileBytes
                file.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line ->
                        val normalized = line.lowercase(Locale.ROOT)
                        javaKeywords.forEach { (feature, keyword) ->
                            val occurrences = countNonOverlapping(normalized, keyword)
                            if (occurrences > 0) {
                                counts[feature] = ((counts[feature] ?: 0) + occurrences)
                                    .coerceAtMost(MAX_FEATURE_COUNT)
                            }
                        }
                    }
                }
            }
        } catch (error: Exception) {
            diagnostics += when (error.message) {
                "JAVA_SOURCE_BYTE_BUDGET_REACHED" -> "JAVA_SOURCE_BYTE_BUDGET_REACHED"
                "JAVA_SOURCE_UNREADABLE" -> "JAVA_SOURCE_UNREADABLE"
                else -> "JAVA_SOURCE_READ_FAILED"
            }
            return
        }

        values["TotalJavaFile"] = javaFiles.size.toFloat()
        javaKeywords.keys.forEach { feature -> values[feature] = (counts[feature] ?: 0).toFloat() }
    }

    private fun extractManifestFeatures(
        input: Droidware68ExtractionInput,
        values: MutableMap<String, Float>,
        diagnostics: MutableList<String>
    ) {
        val permissions = input.manifestPermissions
        if (!input.manifestComplete || permissions == null) {
            diagnostics += "MANIFEST_PERMISSIONS_UNAVAILABLE"
            return
        }
        manifestPermissions.forEach { (feature, permission) ->
            values[feature] = if ("android.permission.$permission" in permissions) 1f else 0f
        }
    }

    private fun extractDexFeatures(
        input: Droidware68ExtractionInput,
        values: MutableMap<String, Float>,
        diagnostics: MutableList<String>
    ) {
        val declarations = input.dexMethodDeclarationCounts
        val invokes = input.dexSimpleMethodCallCounts
        if (!input.dexAnalysisComplete || declarations == null || invokes == null) {
            diagnostics += "DEX_METHOD_COUNTS_UNAVAILABLE"
            return
        }
        if (!isValidCountMap(declarations) || !isValidCountMap(invokes)) {
            diagnostics += "DEX_METHOD_COUNTS_INVALID"
            return
        }

        dexFeatures.forEach { (feature, descriptor) ->
            val count = when (descriptor.metric) {
                DexMetric.DECLARATION_OCCURRENCES -> declarations[descriptor.methodName] ?: 0
                DexMetric.INVOKE_CALL_COUNT -> invokes[descriptor.methodName] ?: 0
            }
            values[feature] = count.toFloat()
        }
    }

    private fun isValidCountMap(values: Map<String, Int>): Boolean =
        values.values.all { it in 0..MAX_FEATURE_COUNT }

    private fun countNonOverlapping(text: String, token: String): Int {
        var cursor = 0
        var count = 0
        while (true) {
            val index = text.indexOf(token, cursor)
            if (index < 0) return count
            count++
            cursor = index + token.length
        }
    }
}
