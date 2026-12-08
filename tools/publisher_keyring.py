#!/usr/bin/env python3
"""Resolve publisher signing keys only from public keys pinned in the Android app."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ANDROID_TRUST_ANCHOR = (
    Path(__file__).resolve().parents[1]
    / "app/src/main/java/com/antivirusalai/intel/SignedThreatFeed.kt"
)


def read_android_trusted_publisher_keys(source_path: Path | None = None) -> dict[str, str]:
    """Return {key_id: X.509 SPKI Base64} from Android's single trust-anchor source."""
    source = (source_path or ANDROID_TRUST_ANCHOR).read_text(encoding="utf-8")
    match = re.search(
        r"object\\s+ThreatFeedReleaseTrustAnchor\\s*\\{(?P<body>.*?)\\n\\}",
        source,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Android publisher trust anchor was not found.")
    body = match.group("body")
    names = (
        ("KEY_ID", "PUBLIC_KEY_X509_B64"),
        ("LEGACY_KEY_ID", "LEGACY_PUBLIC_KEY_X509_B64"),
    )
    trusted: dict[str, str] = {}
    for id_name, public_name in names:
        id_match = re.search(
            rf"(?:private\\s+)?const\\s+val\\s+{id_name}\\s*=\\s*\"([^\"]+)\"",
            body,
        )
        public_match = re.search(
            rf"(?:private\\s+)?const\\s+val\\s+{public_name}\\s*=\\s*(?:\\n\\s*)?\"([^\"]+)\"",
            body,
        )
        if not id_match and not public_match:
            continue
        if not id_match or not public_match:
            raise ValueError(f"Android trust anchor is incomplete for {id_name}.")
        key_id, public_b64 = id_match.group(1), public_match.group(1)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", key_id):
            raise ValueError("Android trust anchor contains an invalid key ID.")
        try:
            der = base64.b64decode(public_b64, validate=True)
            public_key = serialization.load_der_public_key(der)
        except Exception as exc:
            raise ValueError(f"Android public key {key_id} is malformed.") from exc
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or public_key.curve.key_size != 256:
            raise ValueError(f"Android public key {key_id} is not ECDSA P-256.")
        if key_id in trusted:
            raise ValueError("Android trust anchor contains duplicate key IDs.")
        trusted[key_id] = public_b64
    if not trusted:
        raise ValueError("Android trust anchor contains no publisher public keys.")
    return trusted


def match_private_key_to_android(key, source_path: Path | None = None) -> str:
    """Return the matching pinned Android key ID; reject every unknown private key."""
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.key_size != 256:
        raise ValueError("Publisher key must be an ECDSA P-256 private key.")
    derived = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    actual = base64.b64encode(derived).decode("ascii")
    for key_id, public_b64 in read_android_trusted_publisher_keys(source_path).items():
        if actual == public_b64:
            return key_id
    raise ValueError(
        "ALAI_FEED_SIGNING_KEY_PEM matches neither the active nor retained legacy "
        "public key pinned in Android. Replace the GitHub secret with the matching "
        "P-256 private key; no bundle was signed or published."
    )
