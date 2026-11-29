# Droidware-68 source reproduction audit

**Status:** source contract reconstructed; on-device parity is not yet certified.

This audit records what can be established from the published Droidware implementation and separates it from what the Android scanner currently computes. The purpose is to prevent a 68-column vector with plausible-looking but semantically different values from being treated as model input.

## 1. Primary source artifacts inspected

The public implementation is in [arvindbitm/Droidware](https://github.com/arvindbitm/Droidware). The following source files were inspected on its `main` branch:

| Source | Blob SHA | What it establishes |
|---|---|---|
| [`java_keyword_find6.py`](https://github.com/arvindbitm/Droidware/blob/main/android_decompile/pipeline_runtime/analysis_units/java_keyword_find6.py) | `b4b475de6464166663eb06c5199d031b56e69553` | Decompiled Java file count and per-line, lower-cased substring counts |
| [`function_call_graph.py`](https://github.com/arvindbitm/Droidware/blob/main/android_decompile/pipeline_runtime/analysis_units/function_call_graph.py) | `116a937d27c089745fd3b8566c9eb820e81bff6` | Method declaration occurrences and Androguard XREF-to call counts |
| [`permission3.py`](https://github.com/arvindbitm/Droidware/blob/main/android_decompile/pipeline_runtime/analysis_units/permission3.py) | `85bfff25dc87bf3254af1d4b76285b9dbfa0f9b4` | Binary Android manifest permission membership |
| [`extract_dataset_from_csv.py`](https://github.com/arvindbitm/Droidware/blob/main/android_decompile/pipeline_runtime/support_units/extract_dataset_from_csv.py) | `8629745287e8b8446709c755fe7fb63f90b5b210` | Joins selected Java, FCG, and manifest-derived tables |
| [`custom_feature_selection.ipynb`](https://github.com/arvindbitm/Droidware/blob/main/experimental_runtime_matrix/notebook_capsules/custom_feature_selection.ipynb) | `e10e365a66a46c4465e7debcd7a4c2a15c045375` | The recorded 68-column selection and column order |

The notebook output identifies 68 selected names from 153 candidate features. The public repository also contains [`Droidware2025_Set2.csv`](https://github.com/arvindbitm/Droidware/blob/main/federated_learning/server_final/client/Droidware2025_Set2.csv), whose header has the same 68 feature names plus SHA-256 and Label. That file is a 2025 reference sample; it is not assumed to be byte-for-byte or distribution-identical to the separately supplied Mendeley V2 dataset.

## 2. Reconstructed source semantics

### A. Decompiled Java text: 26 columns

The published script walks the decompiler's `JAVA/<year>/<sha256>` tree, counts files ending in `.java`, then opens every Java file as text. For each line it lowercases the line and adds Python `str.count(keyword)` for each configured keyword. This is **raw substring counting**, not AST parsing, not DEX string counting, and not a count of unique classes. Comments and string literals are included if they occur in the generated source text.

| CSV feature | Exact search token |
|---|---|
| IPCAbuse | `ipc abuse` |
| NDK | `ndk` |
| ServiceLifecycle | `service lifecycle` |
| WorkManager | `workmanager` |
| TotalJavaFile | Count of `.java` files |
| JavaLangReflectMethod | `java.lang.reflect.method` |
| RootAccess | `root access` |
| ContentResolver | `contentresolver` |
| JavaSecurityCertX509Certificate | `java.security.cert.x509certificate` |
| CustomPermission | `custom permission` |
| JavaNetSocket | `java.net.socket` |
| IntentSniffing | `intent sniffing` |
| JavaNetUrl | `java.net.url` |
| AccountManager | `accountmanager` |
| WebViewExploits | `webview exploits` |
| ContentProvider | `contentprovider` |
| JavaxNetSslSslsocket | `javax.net.ssl.sslsocket` |
| JavaSecurityCertCertificateFactory | `java.security.cert.certificatefactory` |
| JavaNioFileAttributeFileTime | `java.nio.file.attribute.filetime` |
| JavaNetHttpURLConnection | `java.net.httpurlconnection` |
| JavaNetUri | `java.net.uri` |
| JavaSecurityKeyPair | `java.security.keypair` |
| JavaNioFileStandardCopyOption | `java.nio.file.standardcopyoption` |
| JavaSecurityKeyFactory | `java.security.keyfactory` |
| JavaNetInetAddress | `java.net.inetaddress` |
| JavaNioFileAttributeUserPrincipal | `java.nio.file.attribute.userprincipal` |

### B. Manifest permissions: 17 columns

The public `permission3.py` implementation parses manifest XML and emits 1 when the exact `android.permission.<NAME>` value exists, otherwise 0.

| CSV feature | Manifest permission |
|---|---|
| ReadSms | READ_SMS |
| UseFingerprint | USE_FINGERPRINT |
| ReceiveSms | RECEIVE_SMS |
| BluetoothAdmin | BLUETOOTH_ADMIN |
| UpdateAppOpsStats | UPDATE_APP_OPS_STATS |
| UseBiometric | USE_BIOMETRIC |
| AccessNetworkState | ACCESS_NETWORK_STATE |
| ReadUserDictionary | READ_USER_DICTIONARY |
| Vibrate1 | VIBRATE |
| ChangeWifiState1 | CHANGE_WIFI_STATE |
| Internet | INTERNET |
| AccessCoarseLocation | ACCESS_COARSE_LOCATION |
| Vibrate | VIBRATE |
| AccessFineLocation | ACCESS_FINE_LOCATION |
| SendSms | SEND_SMS |
| ChangeWifiState | CHANGE_WIFI_STATE |
| Bluetooth | BLUETOOTH |

The `Vibrate1`/`Vibrate` and `ChangeWifiState1`/`ChangeWifiState` duplicate-looking names are preserved exactly as they appear in the 68-column contract. They must not be renamed or deduplicated without retraining and a schema-version change.

### C. Function-call graph metrics: 25 columns

The source iterates Androguard's method analysis records. It records how many method definitions have a tracked simple name (the `Occurrences` columns), and how many XREF-to call references target that simple name (the `CallCount` columns).

| CSV feature | Method name | Metric |
|---|---|---|
| CheckSelfPermissionCallCount | `checkSelfPermission` | Call references |
| GetConnectionInfoCallCount | `getConnectionInfo` | Call references |
| GetSubscriberIdCallCount | `getSubscriberId` | Call references |
| GetDeviceIdCallCount | `getDeviceId` | Call references |
| GetDrawableOccurrences | `getDrawable` | Method declarations |
| OnResumeOccurrences | `onResume` | Method declarations |
| ConnectOccurrences | `connect` | Method declarations |
| OnTouchCallCount | `onTouch` | Call references |
| NewWakeLockCallCount | `newWakeLock` | Call references |
| SetProgressOccurrences | `setProgress` | Method declarations |
| GetPackageInfoCallCount | `getPackageInfo` | Call references |
| RemoveOccurrences | `remove` | Method declarations |
| EnqueueOccurrences | `enqueue` | Method declarations |
| GetSystemServiceCallCount | `getSystemService` | Call references |
| CancelOccurrences | `cancel` | Method declarations |
| SetAccessibleCallCount | `setAccessible` | Call references |
| OpenConnectionCallCount | `openConnection` | Call references |
| RegisterListenerCallCount | `registerListener` | Call references |
| GetContentResolverCallCount | `getContentResolver` | Call references |
| RegisterListenerOccurrences | `registerListener` | Method declarations |
| RequestPermissionsCallCount | `requestPermissions` | Call references |
| GetPrimaryClipCallCount | `getPrimaryClip` | Call references |
| GetPrimaryClipOccurrences | `getPrimaryClip` | Method declarations |
| OnPauseCallCount | `onPause` | Call references |
| GetSimSerialNumberCallCount | `getSimSerialNumber` | Call references |

## 3. Android implementation added in this branch

The branch now contains:

- `Droidware68FeatureExtractor.kt`: a strict 68-column contract adapter. It preserves exact feature order, performs Java-source substring counting, converts manifest membership to binary flags, and separates DEX method declaration counts from invoke counts.
- `DexMethodCallAnalyzer.kt`: extended to collect the tracked method-declaration and simple-name invoke counts while preserving the existing owner-qualified invoke map used by the current 37-feature pipeline.
- `Droidware68FeatureExtractorTest.kt`: tests schema order, 68-value completeness, source counts, permission flags, DEX metrics, invalid counts, and the missing-Java-source gate.

The adapter deliberately omits values for a missing/incomplete modality. In the current Android scan flow, the manifest and bounded DEX data can be collected, but a complete JADX-generated Java source corpus is **not yet produced**. Therefore, the 25 Java keyword fields plus `TotalJavaFile` remain unavailable in a normal app scan. It is not safe to replace them with zero or DEX heuristics.

## 4. Why model activation is still gated

Three separate questions must all pass before this vector can be used in production:

1. **Extraction coverage:** all 68 fields are present from complete sources.
2. **Extractor parity:** the Android output matches the source implementation on the same APK fixtures. In particular, dexlib2 invoke counts must be compared to Androguard XREF counts; method declarations must be compared on multidex, inheritance, and duplicate-name fixtures; Java text must come from the same decompiler version and options.
3. **Model compatibility:** the 68-feature model must have its own versioned schema and scorer. The app's current `ALAI-MV-FOREST/2` is a different 37-feature model contract and rejects a 68-feature vector.

The new adapter exposes `modelInputReady` only when all 68 fields exist **and** all three source parity flags are explicitly certified. Those flags default to false. No model asset has been silently activated.

## 5. Required release gate

Before enabling Droidware-68 in a release:

- Integrate a bounded decompiler pipeline that produces the exact Java source representation required by the keyword extractor, or supply a versioned decompiler-independent replacement and retrain the model.
- Build a reproducible reference APK fixture set and compare all 68 extracted columns against the reference extractor, with a per-feature exact-match report.
- Validate on a temporally or family-disjoint dataset. The uploaded V2 CSV does not provide family or collection-time metadata sufficient to claim such validation.
- Package a separately versioned 68-feature model, sign/verify the asset, add malformed-model and incomplete-source tests, and confirm the scanner never emits a clean result when the model is missing.

**Current disposition:** the feature contract and a fail-closed extractor have been added and tested by source design. Production Droidware-68 inference is not active until the decompiler, parity fixtures, and dedicated model runtime are completed.
