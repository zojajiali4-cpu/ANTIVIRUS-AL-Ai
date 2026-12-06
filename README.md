# Antivirus al ai

## Support

For support requests, bug reports, and product feedback, contact **Zojajiali4@gmail.com**. The Android Settings → Support screen opens the device's email app when available.

## CafeBazaar release preparation

- Public privacy policy (Persian and English): https://antivirus-al-ai-privacy.zojajiali4.workers.dev/
- Release checklist and signing setup: [docs/CAFEBAZAAR_RELEASE_CHECKLIST.md](docs/CAFEBAZAAR_RELEASE_CHECKLIST.md)
- The privacy policy is also linked from the app's Settings screen.
- The signed release workflow does not upload packages to CafeBazaar or publish automatically. The publisher must review and upload the signed package through the developer dashboard.
- Enter sensitive Android permission declarations and Accessibility cleanup details accurately wherever CafeBazaar requests them in its submission or reviewer forms; keep long technical explanations out of the promotional store copy. A physical Samsung One UI test remains required before public distribution.

Privacy-first Android security scanner. Current Android milestone: **0.3.0 (versionCode 3)**. The app includes a bilingual Persian/English dashboard, automatic quick/deep shared-storage scanning, a bounded local scan pipeline, an authenticated threat-feed client, and an encrypted quarantine vault.

## Implemented security layers

- Bounded device scanning: quick triage checks readable installed APK components and priority folders (Download, Downloads, Documents, Bluetooth, Android/media), up to 1,500 files/512 MiB; deep and user-selected folder scans cover the full Android-accessible scope up to 100,000 files/25 GiB; 200 MiB per file. Quick scan is not a full-storage scan. Results disclose skipped files and incomplete coverage.
- EICAR harmless antivirus test-string detection for scanner regression checks. EICAR is not live malware and is never described as malware.
- A native C++ Aho-Corasick multi-pattern matcher is wired into the bounded file-read pass through JNI. It accepts reviewed patterns from a signed, expiring offline content-rule bundle; until a production bundle is published, only the harmless built-in self-test rule is active.
- Bounded ZIP/APK structure analysis, DEX header validation, selected static API-reference checks, and ELF header/symbol inspection. No archive entry or native library is extracted for execution.
- Multi-signal heuristics combine manifest capabilities, DEX API references, native symbol references, and archive anomalies. Static references are leads for review, not proof of execution or malware.
- ECDSA P-256 signed-feed verification with a pinned public key, strict format, expiry, monotonic version checks, and atomic private-storage replacement.
- Hash-reputation and content-signature verdicts are separate evidence sources. ML feature extraction is implemented, but model inference is NOT_CONFIGURED until a licensed labelled dataset and independent validation exist.
- WorkManager refresh scheduling for both signed hash intelligence and the optional signed content-rule bundle. Network/battery constraints and Android Doze may delay work; this is not continuous device monitoring.
- AES-GCM private quarantine vault with verified-copy creation, listing, restore, and removal APIs. Source-removal action is restricted to malware/PUA/suspicious verdicts, requires explicit user confirmation and a verified copy, and can still be refused by Android or the document provider. A full quarantine-management screen remains outstanding.
- File contents and file hashes are not uploaded by the scanning path. The app downloads only public signed hash-intelligence and content-rule metadata bundles.

## Live threat-feed status (verified 2026-12-06)

The deployed Android client downloads a signed feed from:

`https://antivirus-al-ai-api.zojajiali4.workers.dev/v1/threat-feed/latest`

The latest D1 snapshot inspected on 2026-12-06 is signed with key ID `alai-release-2026b`, has 106 SHA-256 indicators attributed to the single active upstream source `TWEETFEED`, and reports `feed_truncated=0`. The feed is live and signed, but it is **not yet a multi-provider malware database**. The D1 `hash_reputation` and `url_reputation` enrichment tables were empty at the time of this check.

The app verifies the feed signature, pinned key ID, expiry, version monotonicity and strict format before accepting it. It keeps an already accepted feed if a network refresh fails. An exact repeat of the same signed snapshot is treated as an idempotent no-change update; conflicting or older versions remain rejected.

The publisher source code contains adapters for MalwareBazaar, ThreatFox, URLhaus and Feodo Tracker, but their use requires provider credentials and an owner-reviewed decision about the applicable service terms and commercial permissions. Do not advertise these sources as active until they actually appear in the signed feed's source counts. Private signing keys and provider credentials must remain in GitHub/Cloudflare secrets, never in the app or repository.

The signed production content-rule bundle is not yet confirmed as active on devices. The ML inference model is not configured with a packaged, independently validated model. Network IOC metadata is parsed separately; the Android app does not currently inspect device-wide DNS, VPN, socket or packet traffic.

## Threat-intelligence source roles

The publisher can combine four metadata sources into the signed v2 feed:

- MalwareBazaar: recent family-labelled SHA-256 file hashes.
- ThreatFox: typed SHA-256, URL, domain, IPv4, and IPv4:port IOCs, plus linked sample hashes when present.
- URLhaus: active/online malware-distribution URLs when its credential and separate commercial-use approval are configured.
- Feodo Tracker: online botnet command-and-control IPv4 indicators.

Entries retain source provenance, confidence, first-seen and expiry timestamps. Duplicate indicators are merged; the feed is capped at 20,000 entries / 4 MiB and marks truncated coverage. No malware sample bytes are downloaded.

Android uses SHA-256 entries for local file reputation. It parses network IOCs separately, but browser, DNS, VPN, socket, and traffic-blocking protection are not yet connected. Network IOCs are therefore not advertised as active network protection. Commercial-use permission must be confirmed for each enabled provider before a commercial feed is published.

## Scanning coverage and current detection limits

- Quick device scan: priority locations only, up to 1,500 files / 512 MiB; deep scan is required for the full accessible-storage scope.
- Deep device scan and user-selected folder scan: up to 100,000 files / 25 GiB.
- Maximum individual file size: 200 MiB.
- Android-protected private app locations remain inaccessible and excluded.
- The client does not bundle an independently validated production malware-hash corpus. It downloads an authenticated online SHA-256 feed; the inspected 2026-12-06 snapshot contained 106 indicators from TWEETFEED only, not a broad corpus.
- The C++ matcher currently has only the harmless built-in self-test rule. A reviewed FallSpy-derived rule seed exists at `threat-intel/content-rules-reviewed.csv`, but it is not active on devices until a production `latest.alrules` bundle is signed, published and accepted by the client.
- APK/DEX/ELF/ZIP structural checks and bounded nested-archive inspection are implemented, but are not a substitute for an independently validated malware signature corpus.
- ML feature extraction exists, but model inference remains NOT_CONFIGURED until an appropriately licensed and independently validated model artifact is packaged.

See [Scanning coverage and known limitations](docs/SCANNING_COVERAGE.md) for the exact boundaries and release gates. These limits do not make the app a full or independently validated antivirus product.

## Important Android and detection boundaries

A clean result means only that no currently loaded feed hash or configured static signal matched. It is **not** a guarantee that a file is safe. Hash matching misses unknown, modified, packed, or polymorphic files. The app does not inspect other apps' private data or live process memory, does not replace Google Play Protect, and does not currently provide real-time protection for every app or network connection.

The manifest requests `MANAGE_EXTERNAL_STORAGE` and `QUERY_ALL_PACKAGES` for shared-storage and installed-app security scans, plus `PACKAGE_USAGE_STATS` for Android-reported cache sizes and an AccessibilityService restricted to selected-app cache cleanup in Android Settings. Installed-app inventory and the cleanup workflow require separate, revocable in-app consent; special Android access must also be enabled by the user in Settings. These sensitive permissions must be accurately described in the CafeBazaar submission and review notes. CafeBazaar's official developer channel states that updates adding sensitive permissions are subject to review before automatic publication; confirm the current declaration requirements with CafeBazaar. For Google Play distribution, separate Play declarations and review also apply. Android continues to restrict other apps' private storage and protected directories such as `Android/data` and `Android/obb`.

Quarantine can remove an accessible source file only when Android/the provider permits deletion. It cannot silently uninstall installed packages, remove system apps, or guarantee physical secure erasure on flash storage.

## Validation status

Automated unit tests cover the signed-feed parser, signature tampering/replay/expiry rejection, idempotent feed installation, recovery of the monotonic version marker, EICAR stream matching, and selected static heuristics. GitHub Actions run #723 for commit `17d79403d3b3275ddeb3b4c6eb7c669bfccdbd81` completed successfully on 2026-12-06: APK assembly/signature verification, native C++ tests, source-merging tests, unit tests, Android lint, and emulator startup/instrumentation on API 33, 35, and 36 all passed. This CI result does not replace a physical Samsung One UI test of the selected-app cache accessibility flow. No independent AV-TEST/AV-Comparatives-style malware detection report has been completed; no detection-rate or false-positive-rate claim is made.

See `docs/DETECTION_VALIDATION.md`, `docs/THREAT_INTEL_OPERATIONS.md`, and `docs/ANDROID_LIMITATIONS.md`.

## Build

The Android package version is `0.3.0` (`versionCode=3`). The normal CI pipeline produces a debug APK and an **unsigned AAB preflight** only; neither is suitable for the public store. For CafeBazaar release preparation see [`docs/CAFEBAZAAR_RELEASE_CHECKLIST.md`](docs/CAFEBAZAAR_RELEASE_CHECKLIST.md). The manual workflow `.github/workflows/cafebazaar-release.yml` builds and verifies a release-signed APK and AAB only after the four `ALAI_RELEASE_*` GitHub Actions secrets are configured and the workflow is manually confirmed. It does not publish to CafeBazaar automatically. Existing installations must be updated with the same signing key as the previously published application.


## Reviewed Android content-rule seed

This implementation branch now includes a reviewed, grouped Android indicator rule adapted from WithSecure Labs' `WITHSECURELABS_Fallspy` rule in the `WithSecureLabs/iocs` repository (pinned commit `1a8384468dd292c6d2c5114c32e42dc0da1f5ae1`, BSD 2-Clause). The source rule requires **4 of 10** string indicators. ANTIVIRUS AL AI preserves that grouping, classifies the adaptation as **SUSPICIOUS** rather than confirmed malware, and records source and licence metadata. The current matcher does not implement YARA's `fullword` modifier, so the adaptation is deliberately conservative and is not equivalent to running the original YARA rule.

The reviewed CSV source is `threat-intel/content-rules-reviewed.csv`; the publishing workflow runs only from `main` and writes the signed bundle to `security-feed/content-rules/latest.alrules`. It does not activate signatures by itself. Publishing requires the matching `ALAI_FEED_SIGNING_KEY_PEM` GitHub Secret and the owner attestation secrets `ALAI_CONTENT_RULES_REVIEWED=true` and `ALAI_CONTENT_RULES_COMMERCIAL_USE_APPROVED=true`. The Android client fetches the published file from the `security-feed` branch. Until that signed bundle has been published and accepted by a device, only the built-in harmless self-test marker remains active.
