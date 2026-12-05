# Android security boundaries

## Requested capabilities and user consent

The manifest requests `MANAGE_EXTERNAL_STORAGE` for broad shared-storage scanning, `QUERY_ALL_PACKAGES` for installed-app APK inventory, and `PACKAGE_USAGE_STATS` for the user-approved per-app cache-size list. All are sensitive access paths. The app discloses their purpose, keeps installed-app inventory and cache statistics on-device, and sends the user to Android Settings for special access. Google Play declaration/review is still required where applicable; technical availability does not mean Play has approved use.

## What the current app can inspect

- Readable shared-storage files Android exposes after the user grants the relevant access, within explicit scan limits: quick scan 1,500 files / 512 MiB / 1,200 directory visits; deep scan 100,000 files / 25 GiB / 20,000 directory visits. Reaching a ceiling marks the scan incomplete; it must not be reported as a complete clean result.
- APK archives that are readable from shared storage or exposed through package metadata.
- Package metadata exposed by Android's PackageManager: declared permissions, components, target SDK, and signing-certificate information where available.
- Installed-app cache statistics after explicit in-app consent and the user enabling Android's Usage Access special access. Cache-size estimates come from `StorageStatsManager.queryStatsForPackage`; values can be unavailable for an individual package or volume.

## Per-app cache cleanup

- The cleaner can list installed apps, show Android-reported cache sizes, search, and let the user select one or more packages.
- For each selected package, the app opens that package's Android App Info screen. The user must open Storage and tap **Clear cache** in Android's UI. The app cannot press that system button or directly delete another app's private internal cache.
- The cleaner compares reported cache statistics before and after the Settings handoff and reports only an observed decrease. This is an estimate; Android may refresh or recreate cache data.
- The separate `StorageManager.ACTION_CLEAR_APP_CACHE` path requests Android's system-managed cleanup of eligible app external-cache directories. It does not provide per-app selection, does not clear app data, and does not wipe the system cache partition.
- Never choose **Clear data** for a cache-only cleanup. User accounts, app settings, saved sessions, and personal files must remain untouched by the cleaner.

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
