# Android security boundaries

## Requested capabilities and user consent

The manifest requests `MANAGE_EXTERNAL_STORAGE` for broad shared-storage scanning, `QUERY_ALL_PACKAGES` for installed-app APK inventory, and `PACKAGE_USAGE_STATS` for the user-approved per-app cache-size list. These are sensitive access paths. The app explains their purpose, keeps installed-app inventory and cache statistics on-device, and sends the user to Android Settings for special access. Google Play declaration/review remains required where applicable.

## What the current app can inspect

- Readable shared-storage files Android exposes after the user grants the relevant access, within explicit scan limits: quick scan 1,500 files/512 MiB/1,200 directory visits; deep scan 100,000 files/25 GiB/20,000 directory visits. Per-file limits are enforced by the scanner policy.
- APK archives that are readable from shared storage or exposed through package metadata.
- Package metadata exposed by Android's PackageManager: declared permissions, components, target SDK, and signing-certificate information where available.
- Per-app cache sizes from `StorageStatsManager.queryStatsForPackage`, after explicit in-app consent and the user enabling Android's Usage Access special access.

## Per-app cache cleanup

- The cleaner lists installed packages, displays Android-reported cache sizes, supports search and multi-selection, and can automate the selected-package Settings flow only after a separate in-app disclosure and the user enabling its Accessibility service in Android Settings.
- The service is package-scoped to `com.android.settings` and `com.samsung.android.settings`. During a cleanup explicitly started by the user, it recognizes only the Storage section and the exact localized **Clear cache** control. It does not tap Clear data, Clear storage, Uninstall, permissions, or controls in other applications.
- After each action, the cleaner re-reads `StorageStatsManager` cache statistics. It distinguishes a measured cache reduction from an unverified tap; a tap alone is never reported as confirmed deletion.
- The user can stop a run or revoke the in-app consent and disable the Accessibility service in Android Settings. This narrow automation requires a prominent disclosure and affirmative consent, plus the required Google Play Accessibility API declaration and review before Play distribution.
- The separate `StorageManager.ACTION_CLEAR_APP_CACHE` action requests system-managed cleanup of eligible external app caches; it does not offer per-app selection and does not clear private app data or the system cache partition.
- **Clear data** must never be used for cache cleanup. Accounts, settings, app data and personal files remain untouched.

- SHA-256 hashes calculated locally, then checked against the currently installed authenticated feed.
- A harmless EICAR test string used only for scanner regression checks.

## What it cannot claim

- It cannot inspect other applications' private data directories or their live process memory.
- It cannot guarantee detection of unknown, modified, obfuscated, packed, runtime-loaded, or polymorphic malware.
- It does not continuously monitor every app, file write, or network connection.
- A hash match is a reputation signal; a no-match is not proof of safety.
- It does not replace Google Play Protect or a professionally validated commercial antivirus engine.
- Scheduled WorkManager refreshes are deferrable and may be delayed by connectivity, battery constraints, or Doze. They update threat intelligence; they do not provide real-time protection.

## Remediation and quarantine

The AES-GCM vault creates and verifies an encrypted app-private copy before attempting source deletion. The UI requires explicit user confirmation. Android or the document provider can reject deletion; the app reports whether the source was actually removed. Listing, restore, and delete APIs are present. Emulator tests cover the encrypted vault's core file-URI flow; provider-specific restore tests and a complete quarantine-management UI remain outstanding. The UI only offers source-removal quarantine for malware/PUA/suspicious verdicts, never for unknown, unsupported, clean-labelled or harmless test-marker results.

This does not silently uninstall applications. An ordinary app cannot remove system apps or bypass Android's package manager confirmation. Deleting a file from flash storage also cannot guarantee physical secure overwrite because of wear levelling and filesystem behavior.

## Network and privacy

The app downloads a public, publisher-signed hash feed over HTTPS. The scanning path does not send file contents or file hashes to the publisher. The publisher workflow queries hash/family metadata from its licensed source and signs the exact feed bytes outside the APK. Provider credentials and the ECDSA private signing key must be stored as GitHub Actions secrets, never in source code or client resources.
