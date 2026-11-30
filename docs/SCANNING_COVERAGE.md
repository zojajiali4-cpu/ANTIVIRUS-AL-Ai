# Scanning coverage and known limitations

Reviewed: 2026-11-30

## File coverage limits

Quick scan is a bounded **priority pass**, not a full-storage scan. It visits Downloads, Documents, Bluetooth and Android/media, and prioritizes executable/archive formats before ordinary files. It does not recursively traverse bulk media folders such as DCIM, Pictures, Movies or Music, nor Android/data or Android/obb. Deep scan uses the broader Android-accessible shared-storage scope up to the table limits; OS/provider restrictions still apply.

| Mode | Maximum files | Maximum total data | Per-file maximum |
|---|---:|---:|---:|
| Device quick scan | 1,500 | 512 MiB | 200 MiB |
| Device deep scan | 100,000 | 25 GiB | 200 MiB |
| User-selected SAF folder | 100,000 | 25 GiB | 200 MiB |

Deep-device and user-selected-folder scans are configured to handle libraries of 60,000 files. They are still bounded: directory depth/visit limits, permission denials, provider errors, the total-byte ceiling, and Android protected locations can make a scan incomplete. Any such condition must be reflected in the report; it must not be described as a complete clean scan.

Android does not expose other apps' private data. In particular, `Android/data` and `Android/obb` are excluded from shared-storage traversal even when the user grants All files access. The app can inspect only files and installed APK components Android makes readable.

The UI keeps at most 60 result details in memory, prioritizes threat findings when selecting those details, and maintains aggregate scanned/threat/unknown/test counts over the full run. The preview is not a complete per-file audit log.

## What the current detection engine actually detects

- Every supported scan path computes a SHA-256 digest.
- A file can be classified as known malware, PUA, or suspicious by an exact SHA-256 match in a successfully authenticated, unexpired signed feed.
- The local indicator database currently contains a benign development fixture only. It is not a production malware-signature database. The native C++ matcher currently contains only a harmless engine self-test rule.
- EICAR recognition is a harmless scanner self-test, not a real malware family.
- APK/ZIP analysis enforces entry-count, per-entry, total-expanded-byte, compression-ratio, and nested-depth limits. It validates DEX headers and records selected sensitive API references; it does not execute bytecode.
- The C++ Aho-Corasick multi-pattern matcher is invoked on the same bounded read pass as SHA-256. It retains rule automaton state, not file contents, and accepts rules only from a validated signed bundle. Until such a bundle is published, the only active built-in pattern is a harmless self-test marker reported as `TEST_MARKER_MATCH`.
- The signed offline content-rule parser, anti-rollback storage, and HTTPS refresh client are implemented. The published bundle is not yet available, so no production content signatures are active. A native-engine no-match is not a clean verdict. ZIP/APK and ELF structure can be inspected, but no-format-match remains incomplete until a production ruleset and coverage benchmark exist.

## Real-time monitoring boundary

The visible protection service watches only selected common shared-storage directories (Download, Downloads, Documents, Bluetooth, DCIM, Pictures, Movies, and Android/media), with a maximum depth of 2 and 96 active FileObserver instances. It does not monitor every directory or every file on the device. File events enter a bounded 64-item queue with one scanner consumer; duplicate paths are coalesced. If the queue is full, the event is explicitly reported as unverified rather than being treated as scanned or clean. Newly installed package events are checked only while the user-enabled foreground service is running and only for APK components Android exposes as readable.

## Static and behavioral analysis boundary\n\nDEX API references and ELF symbol strings are static capability indicators only. They do not prove that code ran. This app does not execute selected APKs in a dynamic sandbox and cannot instrument other apps’ private processes. True behavioral sandboxing requires a separately isolated emulator service.\n\nML feature extraction is available, but inference remains `NOT_CONFIGURED`; no model score is used in verdicts.\n\n## Threat-feed activation state

The Android client is pinned to:

`https://raw.githubusercontent.com/zojajiali4-cpu/ANTIVIRUS-AL-Ai/security-feed/threat-feed/latest.alfeed`

As of this review, the repository has no `security-feed` branch, so that URL has no published signed feed. The client must report threat intelligence as unavailable until a valid feed is published and installed. An unavailable feed is never equivalent to a clean verdict.

The feed publisher must not be activated for commercial distribution until the enabled providers' current terms and required paid/commercial permissions have been verified. A configured signing key alone does not populate a malware database.

## Required validation before calling this production-ready

1. Run the automated unit tests, lint, APK build, and emulator instrumentation on the exact commit.
2. On real devices, scan a controlled 60,000-file corpus and verify discovered, scanned, unknown, skipped, and detected totals against an external manifest.
3. Use a lawful, independently curated benchmark with verified benign and malicious hashes/signatures. Report coverage, recall, false negatives, false positives, and performance by file type.
4. Validate fresh-feed update, expiry, invalid signature, offline mode, rollback, and no-feed states.
5. Keep the app's wording aligned with the actual formats and detection layers implemented.

Until the production threat source or an embedded licensed signature engine is active and independently evaluated, the project must be described as an early scanning MVP, not a competitive full antivirus.

## Per-file accounting and engine failover

The current scan pipeline isolates optional engines. Failure in one stage (such as native JNI, APK metadata parsing, structured format parsing, heuristic fusion, ML inference, or a local intelligence read) is recorded as a stage-specific evidence item; it does not automatically abort the other independent stages. Coroutine cancellation is still propagated, and fatal VM errors are not swallowed.

For device and user-selected-folder reports:

- `scanCoveragePercent` is the percentage of discovered candidates for which the main scanner completed successfully. It is not a malware-detection rate.
- `skippedFiles` records candidates that could not be scanned because of access, per-file, aggregate-size, or other scan errors.
- `unaccountedFiles` is the number of discovered candidates with neither a completed scan nor an explicit skip disposition.
- `allDiscoveredFilesAccounted` is true only when every discovered candidate has either a completed scan or an explicit skip disposition.
- `inventoryComplete` means the accessible inventory was fully enumerated and every discovered candidate has a final disposition; it can be true even when files were skipped.
- `completionPercent` measures inventory dispositions (scanned or explicitly skipped), not successful scan coverage.
- `fullScanCoverage` is stricter: every discovered candidate was actually scanned, no candidate was skipped, and traversal reported no gaps. A skipped file therefore prevents a full-coverage result even when inventory completion reaches 100%.

The result preview remains bounded to 60 entries for memory safety; aggregate counters cover the full candidate batch. If traversal is truncated, permission is denied, a provider fails, or a safety cap is reached, the report remains incomplete even if all candidates already enumerated have been processed. Items outside the user-authorized Android scope cannot be enumerated or scanned.

This change improves fault isolation and accounting; it does not create new malware signatures, activate a missing production rule bundle, create a trained ML model, or prove unknown files benign.
