# Threat intelligence operations

## Active signed file-hash feed

The public feed consumed by Android is:

`https://antivirus-al-ai-api.zojajiali4.workers.dev/v1/threat-feed/latest`

The API is served by the existing Cloudflare Worker `antivirus-al-ai-api`. It reads the newest unexpired signed snapshot from the D1 table `signed_feeds`. The independent publisher is `antivirus-al-ai-threat-publisher`, bound to the same D1 database and scheduled by Cloudflare Cron every 15 minutes (`*/15 * * * *`).

The publisher source is `https://api.tweetfeed.live/v1/week/sha256`. It imports only syntactically valid SHA-256 values carrying an explicit malware-related tag: malware, ransomware, trojan, virus, infostealer, or backdoor. It does not download, execute, or bundle sample files. Hashes are deduplicated and bounded to 16,000 entries. The publisher preserves last-seen expiry, marks the feed truncated when its retention cap is reached, and refuses to replace the current feed with an empty or failed candidate.

TweetFeed metadata is treated as community OSINT, not as an independently confirmed malware verdict. Every imported hash is classified `SUSPICIOUS` with confidence 60. The app must not automatically quarantine a file solely because it matches this source; it should use the match as an evidence signal and keep the provenance visible.

The source metadata is distributed under CC0-1.0 according to the publisher's source record. No malware payload bytes are redistributed.

## Signature, trust and storage

- Feed format: `ALAI-THREAT-FEED/2`.
- Signature: ECDSA P-256 with SHA-256 over the exact UTF-8 payload bytes.
- Active key ID: `alai-release-2026b`.
- Android pins the matching X.509 SubjectPublicKeyInfo public key in `ThreatFeedReleaseTrustAnchor`. The private signing key remains a Cloudflare Worker secret and is never packaged in the app or repository.
- The previous key ID `alai-release-2026` remains in the Android keyring for backward compatibility with older signed content-rule bundles.
- D1 `signed_feeds` is the source of truth for published v2 feed snapshots. The older `hash_reputation` table is not the v2 signed-feed store.
- Feed envelope validity is 48 hours; individual hash entries expire no later than their signed entry expiry.

At the 2026-12-05 verification, D1 contained a current, non-truncated snapshot with 105 SHA-256 entries and `source_count=TWEETFEED|105`. The signature was independently verified against the Android-pinned `alai-release-2026b` public key.

## Android consumption and verdict policy

Android downloads over HTTPS from the exact Cloudflare API host above. Before accepting a feed, it validates the format, key ID, ECDSA signature, expiry, version monotonicity, source counts, indicator ordering, field bounds, and the 4 MiB download limit. The downloader installs a feed only after successful validation.

The scanner performs exact SHA-256 lookups and rechecks each indicator's own expiry. A missing, invalid, expired, or truncated feed cannot enable a definitive no-known-indicator result. A fresh non-match means only that no matching indicator was found in the declared feed coverage; it is not proof that the file is safe.

The Android WorkManager refresh runs independently of the Cloudflare publisher schedule and can also be started manually in the app. A successful cloud publication does not prove that a particular handset has downloaded and accepted that release; the app's local version, count, freshness and error state remain authoritative for that handset.

## Content rules remain a separate channel

The signed content-rule bundle currently uses this separate URL:

`https://raw.githubusercontent.com/zojajiali4-cpu/ANTIVIRUS-AL-Ai/security-feed/content-rules/latest.alrules`

The `security-feed` branch and a current signed rule bundle were not verified during this repair. Therefore the live hash feed must not be presented as proof that the native content-rule channel is also current. The content-rule parser now uses the shared pinned keyring so both active and retained legacy key IDs are verified against their own corresponding public keys.

The native C++ matcher remains a separate analysis layer. URL, domain, IPv4 and IP:port entries in a threat feed are metadata only; they do not enable VPN, DNS, browser, socket-monitoring or network-blocking protection.

## Coverage, expiry and operational limits

- Maximum signed feed size: 4 MiB.
- Maximum retained indicators: 20,000.
- Hash feed publisher cap: 16,000 SHA-256 entries.
- Feed envelope validity: 48 hours.
- Each entry is independently expired and excluded from lookup after its expiry.
- Truncated coverage is displayed as incomplete and cannot produce a definitive no-match verdict.
- No malware samples or payload bytes are sent from the handset to the publisher.

Tests for the repair branch have been added but have not been executed. No Android build, CI run, APK, AAB, or store release was started as part of this source repair.
