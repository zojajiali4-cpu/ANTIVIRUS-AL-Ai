# Droidware-68: dataset contract and extractor parity gate

## Why this is a separate schema

The uploaded V2 CSV has exactly 70 ordered columns: `Sha256`, 68 feature columns, and `Label`. Its feature names are captured verbatim by `tools/audit_droidware68_schema.py`. They are not the app's 37-field `ALAI-MV-FOREST/2` schema and must not be renamed, filled with zeros, or mapped by approximate similarity.

The dataset record describes the source modalities at a high level: function-call graphs, permission metadata, and Java source code. It does not provide a per-column extraction formula, API owner/method allowlist, source-to-feature mapping, or a reference extractor in the dataset record. That missing contract prevents us from proving one-to-one extraction parity from the CSV alone.

## Evidence from the supplied V2 file

The 68 columns are not all boolean permission flags. In the uploaded CSV, `Internet` has 556 distinct values and a maximum of 1,447; `AccessCoarseLocation` has 268 distinct values and a maximum of 30,429. Only treating such fields as manifest booleans would change their meaning and invalidate the model input.

The strict audit also finds repeated feature vectors and conflicting labels. Those rows must be handled by an explicit data-quality policy before any training or threshold selection. The schema audit reports counts rather than silently discarding examples.

## Feature inventory

The authoritative column names and order are:

```text
IPCAbuse, NDK, ServiceLifecycle, WorkManager, TotalJavaFile,
JavaLangReflectMethod, RootAccess, ReadSms, ContentResolver,
UseFingerprint, JavaSecurityCertX509Certificate, ReceiveSms,
CustomPermission, BluetoothAdmin, JavaNetSocket, UpdateAppOpsStats,
IntentSniffing, JavaNetUrl, UseBiometric, AccessNetworkState,
AccountManager, WebViewExploits, ReadUserDictionary, ContentProvider,
Vibrate1, ChangeWifiState1, JavaxNetSslSslsocket,
JavaSecurityCertCertificateFactory, JavaNioFileAttributeFileTime,
JavaNetHttpURLConnection, JavaNetUri, JavaSecurityKeyPair,
JavaNioFileStandardCopyOption, JavaSecurityKeyFactory, JavaNetInetAddress,
JavaNioFileAttributeUserPrincipal, CheckSelfPermissionCallCount,
GetConnectionInfoCallCount, GetSubscriberIdCallCount, GetDeviceIdCallCount,
GetDrawableOccurrences, OnResumeOccurrences, ConnectOccurrences,
OnTouchCallCount, NewWakeLockCallCount, SetProgressOccurrences,
GetPackageInfoCallCount, RemoveOccurrences, EnqueueOccurrences,
GetSystemServiceCallCount, CancelOccurrences, SetAccessibleCallCount,
OpenConnectionCallCount, RegisterListenerCallCount,
GetContentResolverCallCount, RegisterListenerOccurrences,
RequestPermissionsCallCount, GetPrimaryClipCallCount,
GetPrimaryClipOccurrences, OnPauseCallCount, GetSimSerialNumberCallCount,
Internet, AccessCoarseLocation, Vibrate, AccessFineLocation,
SendSms, ChangeWifiState, Bluetooth
```

## Current implementation boundary

The app currently has bounded DEX invoke-reference counts and requested Android manifest permissions. These are useful raw signals, but they are not yet proven equivalent to all 68 publisher-defined fields. Features that may depend on source-file accounting, call-graph construction, manifest intent filters, string/constant analysis, or publisher-specific aggregation cannot be inferred from a column name alone.

Do not package or activate `DROIDWARE68-RESEARCH-FOREST/1` in the Android app until all of the following exist:

1. A documented formula and source modality for every feature.
2. A deterministic APK extractor that emits the exact 68-column order and numeric semantics.
3. A parity corpus of APKs with the publisher's reference feature vectors and exact per-field comparison tolerances.
4. Tests for multi-DEX, obfuscation, missing source metadata, native libraries, malformed inputs, and bounded-resource exhaustion.
5. Model evaluation using malware-family-disjoint and external holdouts, in addition to an untouched chronological test where timestamps are available.

## Validation command

Run the strict schema audit with:

```bash
python tools/audit_droidware68_schema.py path/to/Droidware_Android_Malware_Dataset.csv --json-out droidware68-audit.json
python -m unittest discover -s tools -p "test_*.py"
```

This tool verifies the CSV's structure, numeric domain, hash format, labels, duplicate vectors, and conflicting labels. A passing schema audit is deliberately not reported as extractor parity.
