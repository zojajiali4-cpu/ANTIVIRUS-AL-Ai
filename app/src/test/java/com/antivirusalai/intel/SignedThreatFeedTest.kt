package com.antivirusalai.intel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class SignedThreatFeedTest {
    private val now = 1_800_000_000L
    private val keyId = "release-test-2026"

    private fun keyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }

    private fun verifier(pair: KeyPair, id: String = keyId) =
        EcdsaP256KeyringVerifier(mapOf(id to pair.public))

    private fun signedFeed(
        pair: KeyPair,
        version: Long,
        issuedAt: Long = now - 60,
        expiresAt: Long = now + 86_400,
        entries: List<Triple<String, String, String>> = listOf(
            Triple("a".repeat(64), "TEST.FAMILY", "MALWARE")
        ),
        id: String = keyId
    ): ByteArray {
        val payload = buildString {
            append(SignedThreatFeedParser.FORMAT_HEADER).append('\n')
            append("key_id=").append(id).append('\n')
            append("version=").append(version).append('\n')
            append("issued_at=").append(issuedAt).append('\n')
            append("expires_at=").append(expiresAt).append('\n')
            entries.sortedBy { it.first }.forEach { (hash, family, classification) ->
                append("entry=").append(hash).append('|')
                    .append(family).append('|').append(classification).append('\n')
            }
        }.toByteArray(StandardCharsets.UTF_8)

        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return payload + "signature=${Base64.getEncoder().encodeToString(signature)}\n"
            .toByteArray(StandardCharsets.UTF_8)
    }

    private fun expectCode(expected: FeedValidationCode, action: () -> Unit) {
        try {
            action()
            fail("Expected FeedValidationException with code $expected.")
        } catch (error: FeedValidationException) {
            assertEquals(expected, error.code)
        }
    }

    @Test
    fun acceptsValidSignedFeedAndParsesIndicator() {
        val pair = keyPair()
        val feed = SignedThreatFeedParser.parse(
            signedFeed(pair, version = 1),
            verifier(pair),
            nowEpochSeconds = now
        )

        assertEquals(1L, feed.version)
        assertEquals(keyId, feed.keyId)
        assertEquals(1, feed.indicators.size)
        assertEquals(
            ThreatClassification.MALWARE,
            feed.indicators["a".repeat(64)]?.classification
        )
    }

    @Test
    fun rejectsPayloadTampering() {
        val pair = keyPair()
        val changed = String(signedFeed(pair, version = 1), StandardCharsets.UTF_8)
            .replace("version=1\n", "version=2\n")
            .toByteArray(StandardCharsets.UTF_8)

        expectCode(FeedValidationCode.INVALID_SIGNATURE) {
            SignedThreatFeedParser.parse(changed, verifier(pair), now)
        }
    }

    @Test
    fun rejectsUnknownKeyId() {
        val signingPair = keyPair()
        val otherPair = keyPair()
        expectCode(FeedValidationCode.INVALID_SIGNATURE) {
            SignedThreatFeedParser.parse(
                signedFeed(signingPair, version = 1),
                verifier(otherPair, id = "another-key"),
                now
            )
        }
    }

    @Test
    fun rejectsExpiredFeed() {
        val pair = keyPair()
        expectCode(FeedValidationCode.FEED_EXPIRED) {
            SignedThreatFeedParser.parse(
                signedFeed(pair, version = 1, issuedAt = now - 100_000, expiresAt = now - 1),
                verifier(pair),
                now
            )
        }
    }

    @Test
    fun rejectsFeedIssuedTooFarInFuture() {
        val pair = keyPair()
        expectCode(FeedValidationCode.FEED_ISSUED_IN_FUTURE) {
            SignedThreatFeedParser.parse(
                signedFeed(pair, version = 1, issuedAt = now + 301, expiresAt = now + 86_400),
                verifier(pair),
                now
            )
        }
    }

    @Test
    fun rejectsDuplicateOrUnsortedIndicatorHashes() {
        val pair = keyPair()
        val duplicate = listOf(
            Triple("a".repeat(64), "FAMILY.A", "MALWARE"),
            Triple("a".repeat(64), "FAMILY.B", "PUA")
        )
        expectCode(FeedValidationCode.DUPLICATE_OR_UNSORTED_INDICATOR) {
            SignedThreatFeedParser.parse(
                signedFeed(pair, version = 1, entries = duplicate),
                verifier(pair),
                now
            )
        }
    }

    @Test
    fun rejectsRollbackVersion() {
        val pair = keyPair()
        expectCode(FeedValidationCode.VERSION_ROLLBACK) {
            SignedThreatFeedParser.parse(
                signedFeed(pair, version = 4),
                verifier(pair),
                now,
                minimumVersionExclusive = 4
            )
        }
    }

    private fun signedMultiSourceFeed(
        pair: KeyPair,
        version: Long,
        invalidDomain: Boolean = false,
        itemExpiresAtEpochSeconds: Long = now + 43_200
    ): ByteArray {
        val rows = listOf(
            listOf("DOMAIN", if (invalidDomain) "bad..example" else "bad.example", "THREATFOX.TEST", "SUSPICIOUS", "THREATFOX", "80"),
            listOf("IPV4", "203.0.113.9", "FEODO_TRACKER.TEST", "SUSPICIOUS", "FEODO_TRACKER", "95"),
            listOf("SHA256", "a".repeat(64), "MALWAREBAZAAR.TEST", "MALWARE", "MALWAREBAZAAR", "100"),
            listOf("URL", "https://download.example/payload.apk", "URLHAUS.TEST", "MALWARE", "URLHAUS", "95")
        ).sortedBy { it[0] + "|" + it[1] }
        val counts = rows.groupingBy { it[4] }.eachCount()
        val payload = buildString {
            append(SignedThreatFeedParser.MULTI_SOURCE_FORMAT_HEADER).append('\n')
            append("key_id=").append(keyId).append('\n')
            append("version=").append(version).append('\n')
            append("issued_at=").append(now - 60).append('\n')
            append("expires_at=").append(now + 86400).append('\n')
            listOf("FEODO_TRACKER", "MALWAREBAZAAR", "THREATFOX", "URLHAUS").forEach { source ->
                append("source_count=").append(source).append('|').append(counts[source] ?: 0).append('\n')
            }
            append("feed_truncated=0\n")
            rows.forEach { row ->
                val encoded = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(row[1].toByteArray(StandardCharsets.UTF_8))
                append("entry=").append(row[0]).append('|').append(encoded).append('|')
                    .append(row[2]).append('|').append(row[3]).append('|').append(row[4]).append('|')
                    .append(row[5]).append('|').append(now - 30).append('|').append(itemExpiresAtEpochSeconds).append('\n')
            }
        }.toByteArray(StandardCharsets.UTF_8)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return payload + (
            "signature=" + Base64.getEncoder().encodeToString(signature) + "\n"
        ).toByteArray(StandardCharsets.UTF_8)
    }

    @Test
    fun acceptsTypedIocsAndValidatesSourceCoverage() {
        val pair = keyPair()
        val feed = SignedThreatFeedParser.parse(signedMultiSourceFeed(pair, 1), verifier(pair), now)
        assertEquals(1, feed.indicators.size)
        assertEquals(3, feed.networkIndicators.size)
        assertEquals(1, feed.sourceCounts["MALWAREBAZAAR"])
        assertEquals(1, feed.sourceCounts["THREATFOX"])
        assertEquals(1, feed.sourceCounts["URLHAUS"])
        assertEquals(1, feed.sourceCounts["FEODO_TRACKER"])
        assertEquals(false, feed.truncated)
    }

    @Test
    fun expiredIndividualIndicatorsAreIgnoredWithoutInvalidatingFreshFeed() {
        val pair = keyPair()
        val feed = SignedThreatFeedParser.parse(
            signedMultiSourceFeed(pair, version = 1, itemExpiresAtEpochSeconds = now - 1),
            verifier(pair),
            now
        )

        assertEquals(1L, feed.version)
        assertEquals(0, feed.indicators.size)
        assertEquals(0, feed.networkIndicators.size)
        // Signed source counts cover every signed row, including expired rows.
        assertEquals(1, feed.sourceCounts["MALWAREBAZAAR"])
        assertEquals(1, feed.sourceCounts["THREATFOX"])
        assertEquals(1, feed.sourceCounts["URLHAUS"])
        assertEquals(1, feed.sourceCounts["FEODO_TRACKER"])
    }

    @Test
    fun releaseTrustAnchorIsAValidPinnedP256Key() {
        assertEquals("alai-release-2026b", ThreatFeedReleaseTrustAnchor.KEY_ID)
        EcdsaP256KeyringVerifier(
            mapOf(ThreatFeedReleaseTrustAnchor.KEY_ID to ThreatFeedReleaseTrustAnchor.publicKey)
        )
    }

    @Test
    fun rejectsInvalidDomainInSignedTypedFeed() {
        val pair = keyPair()
        expectCode(FeedValidationCode.INVALID_INDICATOR) {
            SignedThreatFeedParser.parse(signedMultiSourceFeed(pair, 1, true), verifier(pair), now)
        }
    }

    @Test
    fun storeAcceptsExactCurrentSnapshotReplayButRejectsConflictingPayload() {
        val pair = keyPair()
        val directory = Files.createTempDirectory("alai-threat-feed-").toFile()
        try {
            val acceptedBytes = signedFeed(pair, version = 1)
            val firstStore = SignedThreatFeedStore(directory, verifier(pair)) { now }
            firstStore.install(acceptedBytes)
            assertNotNull(firstStore.lookup("A".repeat(64)))

            val restartedStore = SignedThreatFeedStore(directory, verifier(pair)) { now }
            assertEquals(1L, restartedStore.loadCurrent()?.version)

            // Re-downloading the exact signed snapshot is a normal no-change update.
            assertEquals(1L, restartedStore.install(acceptedBytes).version)

            // A different signed payload may never reuse an already accepted version.
            val conflictingBytes = signedFeed(
                pair,
                version = 1,
                entries = listOf(Triple("b".repeat(64), "OTHER.FAMILY", "MALWARE"))
            )
            expectCode(FeedValidationCode.VERSION_ROLLBACK) {
                restartedStore.install(conflictingBytes)
            }
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun storeRepairsVersionMarkerAfterInterruptedInstall() {
        val pair = keyPair()
        val directory = Files.createTempDirectory("alai-threat-feed-").toFile()
        try {
            val store = SignedThreatFeedStore(directory, verifier(pair)) { now }
            store.install(signedFeed(pair, version = 7))
            assertEquals(true, File(directory, "highest-version").delete())

            val restartedStore = SignedThreatFeedStore(directory, verifier(pair)) { now }
            assertEquals(7L, restartedStore.loadCurrent()?.version)
            assertEquals("7", File(directory, "highest-version").readText(StandardCharsets.US_ASCII).trim())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun unknownHashIsNotReportedByFeedStore() {
        val pair = keyPair()
        val directory = Files.createTempDirectory("alai-threat-feed-").toFile()
        try {
            val store = SignedThreatFeedStore(directory, verifier(pair)) { now }
            store.install(signedFeed(pair, version = 1))
            assertNull(store.lookup("b".repeat(64)))
            assertNull(store.lookup("not-a-sha256"))
        } finally {
            directory.deleteRecursively()
        }
    }
}
