# Android security boundaries

## Requested capabilities and user consent

The manifest requests `MANAGE_EXTERNAL_STORAGE` for broad shared-storage scanning, `QUERY_ALL_PACKAGES` for installed-app APK inventory, and `PACKAGE_USAGE_STATS` for the user-approved per-app cache-size list. These are sensitive access paths. The app explains their purpose, keeps installed-app inventory and cache statistics on-device, and sends the user to Android Settings for special access. Google Play declaration/review remains required where applicable.

## What the current app can inspect

- Readable shared-storage files Android exposes after the user grants the relevant access, within explicit scan limits: quick scan 350 files/1 GiB; deep scan 10,000 files/5 GiB; 200 MiB per file.
- APK archives that are readable from shared storage or exposed through package metadata.
- Package metadata exposed by Android's PackageManager: declared permissions, components, target SDK, and signing-certificate information where available.
- Per-app cache sizes from `StorageStatsManager.queryStatsForPackage`, after explicit in-app consent and the user enabling Android's Usage Access special access.

## Per-app cache cleanup

- The cleaner lists installed packages, displays Android-reported cache sizes, supports search and multi-selection, and opens each selected package's Android App Info screen in sequence.
- On that screen the user must choose Storage and tap **Clear cache**. The app cannot silently invoke that button or directly delete another app's private internal cache.
- Cache statistics are read again after returning from Settings. The cleaner reports only a measured decrease and does not claim that opening App Info itself cleared anything.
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
