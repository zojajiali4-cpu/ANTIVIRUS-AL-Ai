# Threat-intelligence chain repair plan

Branch: `maintenance/threat-feed-chain-no-output`

This is a source-repair branch only. Do not build APK/AAB, run Android CI, create a release, or merge this branch without the owner's explicit instruction.

## Ordered work and acceptance gates

| Step | Work | Current status | Acceptance gate |
|---|---|---|---|
| 1 | Publish a real signed threat database and make both feed URLs available | **Prepared; publication blocked** | Publisher is integrated on the eventual release line, protected signing/provider secrets and commercial-use approvals are verified, a non-empty signed feed and signed rule bundle are published to `security-feed`, and both raw URLs return HTTP 200 |
| 2 | Centralize the pinned public key and verify signatures | **Source changes complete; runtime/key check pending** | Hash feed and content rules use the same pinned P-256 trust anchor; publisher private key matches it; tamper, expiry, rollback, and per-indicator expiry tests pass |
| 3 | Connect signed SHA-256 indicators to file scanning | **Source integration present and hardened** | A fresh signed feed is installed; exact known hashes are reported with provenance; expired or absent hash indicators never produce a clean/no-match conclusion |
| 4 | Connect signed content rules to the native C++ matcher | **Source integration present; live bundle pending** | A signed rule bundle is installed; C++ reports pattern IDs; Kotlin applies group thresholds; incomplete groups remain informational; native failure blocks a no-match verdict |
| 5 | Display actual threat-intelligence state | **Source changes complete; runtime UI validation pending** | Dashboard and Security Tools show hash-feed freshness/count/version, truncation, content-rule state/count/version, and update errors separately |
| 6 | Prevent clean/no-match conclusions without valid coverage | **Source policy strengthened; test execution pending** | Fresh non-truncated hash feed with active file-hash entries, current signed content rules, complete native engine, supported and complete format analysis, and all required stages are necessary for `NO_KNOWN_INDICATOR`; otherwise the result remains unknown/incomplete/suspicious as appropriate |

## Completed source changes on this branch

- Feodo Tracker ingestion now defaults off and requires a separate explicit commercial-use approval in addition to the enable flag.
- Hash-feed and content-rule verification now share one Android P-256 release trust anchor.
- Expired per-indicator URL/IP/hash rows are excluded from lookup without invalidating the rest of a still-current signed feed; signed source-count validation still covers all signed rows.
- File-hash matching rechecks the indicator's own expiry at scan time.
- A signed feed with zero active file-hash indicators cannot enable `NO_KNOWN_INDICATOR`.
- Dashboard and Security Tools now distinguish hash-feed state from signed content-rule state, display network IOCs as metadata only, show background refresh errors, and refresh after WorkManager updates. Manual refresh attempts both channels independently.
- Regression tests were added for per-indicator expiry, trust-anchor consistency, and empty active hash coverage. Folder scans now capture one verified intelligence snapshot for the full selected-folder run, matching device-wide scans. Background refresh errors are persisted and surfaced in Security Tools. Tests have **not** been executed.

## Confirmed blockers

- The repository currently has no `security-feed` branch. The configured raw feed URLs therefore return 404 until a successful publisher operation creates the branch and writes the signed files.
- Publisher workflows are present on this repair branch but are absent from `main` at the audited revision. They are restricted to `main` and use the protected `threat-feed-publisher` environment. Required private signing key, provider credentials, and operator approval settings cannot be read or verified through the connected GitHub source interface.
- This repair branch starts from the current head of draft PR #36 (`hardening/daily-antivirus-upgrades`) and is not merged into that branch, PR #37, or `main`. No PR was opened because the repository's Android pull-request workflow builds APK/AAB artifacts. The repair branch has no associated workflow runs. No build, CI run, APK/AAB, or release was started.

## Safety and product claims

- URL/domain/IP indicators are stored as metadata only. They are not active VPN, DNS, browser, socket, or network blocking.
- The initial reviewed FallSpy content rule is a conservative byte-pattern adaptation with a 4-of-10 group threshold and a `SUSPICIOUS` classification, not a confirmed-malware signature. It does not preserve YARA's `fullword` semantics.
- `NO_KNOWN_INDICATOR` means no match in the declared, completed coverage; it is not a guarantee that a file is safe.


## Live feed publication status (2026-12-05)

- Published a signed `ALAI-THREAT-FEED/2` snapshot to Cloudflare D1 `signed_feeds` through the public feed API data path.
- Initial snapshot: 105 unique SHA-256 indicators from seven dated TweetFeed daily CSV files; phishing-only hashes excluded.
- Source classification is `SUSPICIOUS` (community OSINT), confidence 60; no unverified social report is labelled confirmed malware.
- Active key ID: `alai-release-2026b`; Android keeps the prior key as a legacy trusted key for existing content-rule bundles.
- Public app feed URL: `https://antivirus-al-ai-api.zojajiali4.workers.dev/v1/threat-feed/latest`.
- Isolated publisher Worker: `antivirus-al-ai-threat-publisher`, hourly Cron `0 * * * *`, D1 binding to `signed_feeds`.
- Publisher source: `cloudflare/threat-feed-publisher/worker.js`.
- Runtime publication is configured. A first successful Cron execution still must be observed in Cloudflare logs; the already-published initial snapshot has been checked directly in D1.
- No Android build, CI, APK, AAB, or release was started.
