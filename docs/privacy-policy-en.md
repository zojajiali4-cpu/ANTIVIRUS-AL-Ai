# ANTIVIRUS AL AI Privacy Policy

**Last updated: December 6, 2026**  
**Covered app version: 0.3.0**  
**Package ID: `com.antivirusalai`**

## 1. Overview

ANTIVIRUS AL AI is designed to scan accessible files, inspect selected Android file formats, and provide cleanup tools. File-content processing, hashing, and scan decisions occur on the device. In version 0.3.0, scanned file contents and their SHA-256 hashes are not sent to the developer's servers.

The app does not create an account or cloud profile for scanning. In-app purchases and subscriptions are not enabled in version 0.3.0.

## 2. Information processed on the device

Depending on the feature and permissions the user chooses to grant, the app may locally process:

- Readable files in shared storage that the user has authorized the app to access;
- File contents during scanning, APK/DEX/ELF structures, and archive entries;
- SHA-256 hashes computed locally for comparison with the threat feed;
- Installed-app names and package identifiers, plus Android-reported cache statistics, only after separate user consent and enabling Usage Access;
- Limited text and controls from Android Settings screens during a user-started selected-app cache-cleanup operation;
- Scan reports and items the user explicitly places in quarantine.

Reports and quarantine data are stored in the app's private storage. Quarantined copies are encrypted with AES-GCM. This information is not synchronized to a user cloud account.

## 3. Sensitive Android permissions

- **All files access (MANAGE_EXTERNAL_STORAGE):** Used to scan shared-storage files that Android makes accessible. It does not grant access to other apps' private data or guarantee access to Android-protected folders.
- **Installed-app visibility (QUERY_ALL_PACKAGES):** Used to inspect accessible APKs and show a local installed-app list in cleanup tools. The list is used for cleanup only after separate user consent.
- **Usage Access (PACKAGE_USAGE_STATS):** Used to read Android-reported app cache sizes. The user must enable this special access in Android Settings.
- **AccessibilityService:** Used only during a selected-app cache cleanup started by the user, and only on system Settings screens for apps explicitly selected by the user. The service locates the Storage section and the exact Clear cache control. It must not tap Clear data, Uninstall, or permission controls. Screen text is processed on-device to find the controls and is not sent to the server. The user can stop the operation, revoke in-app consent, and disable the service in Android Settings.
- **Notifications and foreground service:** Used to show scan status or a protection service the user has enabled.

Special access is enabled by the user in Android Settings. Users can revoke Android permissions and in-app consent at any time.

## 4. Network access and threat intelligence

The app connects over HTTPS to ANTIVIRUS AL AI services to download signed threat-intelligence and content-rule packages. The app downloads signed metadata only.

For these requests:
- Scanned file contents, filenames, and locally computed SHA-256 hashes are not sent to the service;
- Downloaded feeds are checked using a digital signature, key identifier, validity dates, and version controls;
- When the network is unavailable, the app may use a previously accepted feed until it expires;
- Cloudflare infrastructure used to route and secure these requests may process technical connection data such as IP address, request time, and network headers. This data is used to deliver and protect the network service and is not the same as the user's file contents. Provider processing is subject to that provider's own policies.

A match in the feed is a hash-reputation result. A no-match is not proof that a file is safe.

## 5. Sharing and third parties

ANTIVIRUS AL AI does not sell personal information or file contents for advertising. Scan and quarantine data are not uploaded through the scan path. Cloudflare infrastructure is used to deliver threat-feed updates and may process the technical information needed to serve those requests.

When a user voluntarily sends a support email, the information included in that email is sent to the email provider and the recipient.

## 6. Payments

In-app purchases and subscriptions are not enabled in version 0.3.0. If payments are introduced in a later version, this policy will be updated before activation, and purchase-verification data will be processed only through the applicable official store flow.

## 7. Data retention and deletion

Local app information remains on the device until the user deletes it or clears the app's data through Android Settings. Users can manage quarantined items in the app and revoke local consent and special access. Uninstalling the app removes its private app storage, except for information retained by Android or a separate backup facility outside the app's control.

This version does not provide a cloud account or server-side scan-report repository.

## 8. Security

Connections to the threat-feed service use HTTPS. Signed feeds are verified before acceptance. Quarantine copies are encrypted with AES-GCM in the app's private storage. No software method can guarantee absolute security or detect every malware family.

## 9. Version limitations

The app cannot inspect other apps' private data or live process memory. This version does not provide full network-traffic inspection, device-wide VPN/DNS protection, or guaranteed detection of all malware. Threat-feed coverage may be limited to the sources that are actually active and verified at release time.

## 10. Contact

For privacy questions or requests, contact:

**Zojajiali4@gmail.com**

