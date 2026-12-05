# Threat-intelligence chain repair plan

Branch: `maintenance/threat-feed-chain-no-output`

This is a source-repair branch only. Do not build APK/AAB, run Android CI, create a release, or merge this branch without the owner's explicit instruction.

## Ordered work and acceptance gates

| Step | Work | Current status | Acceptance gate |
|---|---|---|---|
| 1 | Publish a real signed threat database and make both feed URLs available | **Hash feed live; signed content-rule feed pending** | The public hash endpoint returns a current non-empty signed snapshot and Android trusts its active key; the separate content-rule bundle must also be published and fetched before full chain readiness |
| 2 | Centralize the pinned public key and verify signatures | **Active feed signature verified; automated tests pending** | The current D1 snapshot verifies against the Android-pinned P-256 key; tamper, expiry, rollback, and per-indicator expiry regression tests still need execution |
| 3 | Connect signed SHA-256 indicators to file scanning | **Source integration committed; handset validation pending** | A handset downloads the live endpoint, accepts the signature, matches a known hash with provenance, and rejects expired or invalid entries |
| 4 | Connect signed content rules to the native C++ matcher | **Source integration present; live bundle pending** | A signed rule bundle is installed; C++ reports pattern IDs; Kotlin applies group thresholds; incomplete groups remain informational; native failure blocks a no-match verdict |
| 5 | Display actual threat-intelligence state | **Source changes complete; runtime UI validation pending** | Dashboard and Security Tools show hash-feed freshness/count/version, truncation, content-rule state/count/version, and update errors separately |
| 6 | Prevent clean/no-match conclusions without valid coverage | **Source policy strengthened; test execution pending** | Fresh non-truncated hash feed with active file-hash entries, current signed content rules, complete native engine, supported and complete format analysis, and all required stages are necessary for `NO_KNOWN_INDICATOR`; otherwise the result remains unknown/incomplete/suspicious as appropriate |

## Completed source changes on this branch

- Feodo Tracker ingestion now defaults off and requires a separate explicit commercial-use approval in addition to the enable flag.
- Hash-feed and content-rule verification share one Android P-256 keyring. The current key ID is `alai-release-2026b`; the prior `alai-release-2026` key remains available for older signed rule bundles.
- Expired per-indicator URL/IP/hash rows are excluded from lookup without invalidating the rest of a still-current signed feed; signed source-count validation still covers all signed rows.
- File-hash matching rechecks the indicator's own expiry at scan time.
- A signed feed with zero active file-hash indicators cannot enable `NO_KNOWN_INDICATOR`.
- Dashboard and Security Tools distinguish hash-feed state from signed content-rule state, display network IOCs as metadata only, show background refresh errors, and refresh after WorkManager updates. Manual refresh attempts both channels independently.
- `ThreatFeedRuntime` now targets the active Cloudflare API endpoint and validates that exact HTTPS host before downloading. The Android downloader and active Cloudflare publisher use key ID `alai-release-2026b`.
- Regression tests were added for per-indicator expiry, trust-anchor consistency, and empty active hash coverage. Folder scans now capture one verified intelligence snapshot for the full selected-folder run, matching device-wide scans. Background refresh errors are persisted and surfaced in Security Tools. Tests have **not** been executed.

## Confirmed blockers

- The hash feed is published independently by Cloudflare Worker `antivirus-al-ai-threat-publisher` every 15 minutes. Its D1 snapshot is exposed through `https://antivirus-al-ai-api.zojajiali4.workers.dev/v1/threat-feed/latest`.
- The separate signed content-rule bundle URL still points to the GitHub `security-feed` branch. That branch and a current rule bundle were not verified, so content-rule coverage remains unavailable until its publisher is connected and a valid bundle is published.
- This repair branch starts from the current head of draft PR #36 (`hardening/daily-antivirus-upgrades`) and is not merged into that branch, PR #37, or `main`. No PR was opened because the repository's Android pull-request workflow builds APK/AAB artifacts. The repair branch has no associated workflow runs. No build, CI run, APK/AAB, or release was started.

## Safety and product claims

- URL/domain/IP indicators are stored as metadata only. They are not active VPN, DNS, browser, socket, or network blocking.
- The initial reviewed FallSpy content rule is a conservative byte-pattern adaptation with a 4-of-10 group threshold and a `SUSPICIOUS` classification, not a confirmed-malware signature. It does not preserve YARA's `fullword` semantics.
- `NO_KNOWN_INDICATOR` means no match in the declared, completed coverage; it is not a guarantee that a file is safe.


## Live feed publication status (2026-12-05)

- The active Cloudflare publisher is `antivirus-al-ai-threat-publisher`; its verified Cron schedule is `*/15 * * * *` (every 15 minutes).
- It reads `https://api.tweetfeed.live/v1/week/sha256`, retains SHA-256 values with explicit malware-related tags, and publishes only metadata. Source entries are `SUSPICIOUS` with confidence 60, not confirmed-malware verdicts.
- The active API endpoint used by Android is `https://antivirus-al-ai-api.zojajiali4.workers.dev/v1/threat-feed/latest`. The API Worker reads the latest unexpired signed v2 snapshot from D1 `signed_feeds`.
- At verification, the latest snapshot was issued at `2026-12-05 14:10:42 UTC`, contained 105 unique SHA-256 entries, was not truncated, and expired 48 hours after issue time. Its ECDSA P-256/SHA-256 signature was independently verified against the Android-pinned `alai-release-2026b` public key.
- Android source on this branch now uses the matching endpoint and exact host allowlist. The shared trust keyring retains `alai-release-2026` for older signed bundles. Content-rule signature verification now resolves each accepted key ID through that keyring.
- The separate content-rule file at `security-feed/content-rules/latest.alrules` has not been published or verified. The full threat-intelligence readiness gate therefore remains incomplete until a current signed rule bundle is available.
- No Android build, tests, CI run, APK, AAB, or release was started. The repair branch is still separate from PR #36, PR #37, and `main`.

## Safety and product claims

- The current hash feed is community OSINT and must remain a `SUSPICIOUS` signal; a hash match from this source alone is not sufficient to auto-quarantine a file as confirmed malware.
- URL/domain/IP indicators are metadata only. They are not active VPN, DNS, browser, socket, or network blocking.
- The initial reviewed FallSpy content rule is a conservative byte-pattern adaptation with a 4-of-10 group threshold and a `SUSPICIOUS` classification, not a confirmed-malware signature. It does not preserve YARA's `fullword` semantics.
- `NO_KNOWN_INDICATOR` means no match in the declared, completed coverage; it is not a guarantee that a file is safe.
