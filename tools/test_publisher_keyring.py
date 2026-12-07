import base64
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from publisher_keyring import match_private_key_to_android, read_android_trusted_publisher_keys


def public_b64(private_key):
    der = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode("ascii")


def trust_anchor_source(active_key, legacy_key):
    return f'''
object ThreatFeedReleaseTrustAnchor {{
    const val KEY_ID = "test-active"
    const val PUBLIC_KEY_X509_B64 = "{public_b64(active_key)}"
    private const val LEGACY_KEY_ID = "test-legacy"
    private const val LEGACY_PUBLIC_KEY_X509_B64 = "{public_b64(legacy_key)}"
}}
'''


class PublisherKeyringTests(unittest.TestCase):
    def setUp(self):
        self.active = ec.generate_private_key(ec.SECP256R1())
        self.legacy = ec.generate_private_key(ec.SECP256R1())
        self.unknown = ec.generate_private_key(ec.SECP256R1())
        self.temp = tempfile.TemporaryDirectory()
        self.source = Path(self.temp.name) / "SignedThreatFeed.kt"
        self.source.write_text(trust_anchor_source(self.active, self.legacy), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_reads_both_android_pinned_keys(self):
        keys = read_android_trusted_publisher_keys(self.source)
        self.assertEqual(set(keys), {"test-active", "test-legacy"})

    def test_selects_active_android_key(self):
        self.assertEqual(match_private_key_to_android(self.active, self.source), "test-active")

    def test_selects_retained_legacy_android_key(self):
        self.assertEqual(match_private_key_to_android(self.legacy, self.source), "test-legacy")

    def test_rejects_unpinned_private_key(self):
        with self.assertRaisesRegex(ValueError, "matches neither"):
            match_private_key_to_android(self.unknown, self.source)

    def test_repository_has_valid_active_and_legacy_anchors(self):
        root = Path(__file__).resolve().parents[1]
        keys = read_android_trusted_publisher_keys()
        self.assertIn("alai-release-2026b", keys)
        self.assertIn("alai-release-2026", keys)
        wrangler = tomllib.loads((root / "cloud-api/wrangler.toml").read_text(encoding="utf-8"))
        worker_keys = json.loads(wrangler["vars"]["FEED_TRUSTED_KEYS_JSON"])
        self.assertEqual(worker_keys, {
            "alai-release-2026b": keys["alai-release-2026b"],
            "alai-release-2026": keys["alai-release-2026"],
        })


if __name__ == "__main__":
    unittest.main()
