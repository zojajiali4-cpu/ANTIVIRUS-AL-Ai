# Publisher signing and release verification

## CI signing model

Pull-request CI deliberately builds a debug-signed APK and an unsigned release
AAB preflight. Neither artifact is a Play Store release.

The manual workflow
`.github/workflows/publisher-release-signing.yml` signs a release AAB
on `main`, through the protected GitHub Actions environment
`publisher-release`. The separate Cafe Bazaar workflow
`.github/workflows/cafebazaar-release.yml` uses that same environment and
certificate pin to build both an update-ready APK and an AAB for Cafe Bazaar.
For direct APK installation and in-place updates, use only the Cafe Bazaar
signed-release artifact. The five environment-scoped secrets are:

- `ANDROID_RELEASE_KEYSTORE_BASE64`: base64-encoded Android upload/release keystore
- `ANDROID_RELEASE_KEYSTORE_PASSWORD`: keystore password
- `ANDROID_RELEASE_KEY_ALIAS`: signing key alias
- `ANDROID_RELEASE_KEY_PASSWORD`: private-key password
- `ANDROID_RELEASE_CERT_SHA256`: expected SHA-256 fingerprint of the publisher
  certificate, with or without colon separators

**Required repository configuration:** create a GitHub Actions environment named
`publisher-release`; restrict its deployment branches to `main`; require
approval from a trusted reviewer; and add the five values above as environment
secrets, not repository-wide secrets. Remove any duplicate repository-level
copies after migrating them. The code repository cannot configure or verify
these environment protections.

## Threat-feed publisher environment

Both `.github/workflows/publish-threat-feed.yml` and
`.github/workflows/publish-content-rules.yml` are restricted to `main` and
use a separate GitHub Actions environment named `threat-feed-publisher`.

Create that environment, restrict its deployment branches to `main`, and move
the following values into its environment-scoped secrets:

- `ALAI_FEED_SIGNING_KEY_PEM`
- `MALWAREBAZAAR_AUTH_KEY`
- `THREATFOX_AUTH_KEY`
- `URLHAUS_AUTH_KEY`
- `ALAI_URLHAUS_COMMERCIAL_USE_APPROVED`
- `ALAI_ABUSECH_COMMERCIAL_USE_APPROVED`
- `ALAI_CONTENT_RULES_REVIEWED`
- `ALAI_CONTENT_RULES_COMMERCIAL_USE_APPROVED`

Remove duplicate repository-level copies after migration. Do not put private
publisher keys into source control, APK assets, issues, pull requests, or chat.
Environment-scoped secrets ensure a pull request or non-main workflow cannot
read signing material merely by modifying a workflow file on a branch.

## Verification gates

The Cafe Bazaar signed-release workflow:

1. refuses to proceed if any required secret is missing;
2. decodes the keystore only into the ephemeral runner's temporary directory
   and sets restrictive file permissions;
3. builds the APK and AAB using the protected Gradle release-signing config;
4. increments `versionCode` using the workflow run number and sets a new
   `versionName`;
5. verifies both APK and AAB signatures and validates both archives;
6. compares both signer fingerprints to the separately pinned
   `ANDROID_RELEASE_CERT_SHA256`;
7. uploads packages only after both certificate checks match; and
8. removes the temporary keystore file even when a later step fails.

The separate `publisher-release-signing.yml` workflow remains an AAB-only
publisher-signing check; it is not the direct-install APK update path.

The CI `debug.apk` and `unsigned-preflight.aab` are never release artifacts.
A debug APK uses the Android Debug certificate and cannot update an app signed
with the publisher certificate. An unsigned AAB is not a distributable update.
For an already-installed Cafe Bazaar Release app, keep the same application
ID, the same Cafe Bazaar release certificate, and a strictly larger
`versionCode` on every update. Google Play-distributed APKs may instead use
the Play-managed app-signing certificate, which is not necessarily the upload
certificate used to sign the AAB.

Passwords and keystore bytes are never written to repository files or build
artifacts. Back up the keystore securely: losing the upload key can complicate
future app updates. If Play App Signing is enabled, distinguish the upload
certificate from the Google-managed app-signing certificate.

## Current provisioning status

The workflows now enforce branch-level guards and reference protected GitHub
Actions environments. This code change does **not** create those environments,
set their branch policies, configure required reviewers, or move existing
secrets. Until the repository owner completes those settings and a real
workflow run passes the certificate fingerprint check, no AAB should be
described as publisher-signed or Play-uploadable.
