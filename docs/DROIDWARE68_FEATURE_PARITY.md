# Droidware-68: dataset contract and extractor parity gate

## Why this is a separate schema

The supplied V2 CSV has exactly 70 ordered columns: `Sha256`, 68 feature columns, and `Label`. Their names and order are captured verbatim by `tools/audit_droidware68_schema.py`. They are not the app's 37-field `ALAI-MV-FOREST/2` schema and must not be renamed, filled with zeros, or mapped by approximate similarity.

The Mendeley V2 dataset record describes the source modalities at a high level: function-call graphs, permission metadata, and Java source code. A separate inspection of the public Droidware implementation and its feature-selection notebook has now reconstructed a likely 68-column source contract. That reconstruction is recorded with file hashes and per-feature mapping in [`DROIDWARE68_SOURCE_REPRODUCTION_AUDIT.md`](DROIDWARE68_SOURCE_REPRODUCTION_AUDIT.md).

This is stronger than relying on feature names alone, but it is not proof that the later Mendeley V2 file and the public 2025 extraction pipeline are byte-for-byte equivalent. Exact parity still requires the same APKs, decompiler versions/options, Androguard version, and reference feature outputs.

## Evidence and a version discrepancy

The prior audit of the separately supplied Mendeley V2 CSV found that some permission-looking names, including `Internet` and `AccessCoarseLocation`, had many distinct integer values and maxima well above 1. The public repository's `Droidware2025_Set2.csv`, by contrast, has 0/1 values for the last seven permission columns. These are different source files/releases; the public 2025 sample must not be used to overwrite or reinterpret the supplied V2 values.

This discrepancy is now an explicit parity warning. Before activating a model trained on the Mendeley V2 CSV, compare feature distributions and per-feature values against APKs extracted with the exact intended reference version. Do not assume the earlier 2025 permission encoding applies unchanged to V2.

## Reconstructed source modalities

The public implementation and its feature-selection notebook support the following grouping:

- 25 columns count case-insensitive keyword substrings in decompiled Java text, plus `TotalJavaFile`.
- 17 columns are exact Android manifest permission membership flags in the inspected public implementation.
- 25 columns are method declaration-occurrence counts or method call-reference counts from the function-call graph pipeline.

The feature names, tokens, Android permissions, method names, metric types, and source file hashes are tabulated in [`DROIDWARE68_SOURCE_REPRODUCTION_AUDIT.md`](DROIDWARE68_SOURCE_REPRODUCTION_AUDIT.md). That document preserves duplicate-looking fields such as `Vibrate1`/`Vibrate` and `ChangeWifiState1`/`ChangeWifiState`; they must not be merged or renamed without retraining and a new schema version.

## Current implementation boundary

The branch now contains:

- `Droidware68FeatureExtractor.kt`: strict 68-column adapter with Java-source substring counting, manifest permission flags, and separate DEX method declaration/invoke metrics.
- `DexMethodCallAnalyzer.kt`: bounded DEX parsing extended to retain the simple-name counters needed by the adapter while preserving the existing owner-qualified call map.
- `Droidware68FeatureExtractorTest.kt`: tests for exact schema order, complete and partial source handling, permission flags, method metrics, invalid counts, and parity gating.

The adapter intentionally does not fabricate zeros for missing modalities. The ordinary Android scan path still does not create a complete JADX-generated Java source corpus, so the 25 Java keyword features plus `TotalJavaFile` are not available in a normal app scan. In addition, the current dexlib2 invoke counts must be compared with the source Androguard/XREF counts on identical APK fixtures before parity can be certified.

Do not package or activate `DROIDWARE68-RESEARCH-FOREST/1` in the Android app yet. The existing model runtime is a separate 37-feature contract and rejects 68-feature input.

## Production release gate

1. Integrate a bounded, version-pinned decompiler pipeline that produces the exact Java source representation required by the keyword counter, or define a new decompiler-independent schema and retrain the model.
2. Build a reproducible reference APK fixture set and compare all 68 extracted columns against the intended reference extractor, with per-feature exact-match results.
3. Resolve the observed V2-versus-2025 distribution discrepancy using the correct source version.
4. Validate on malware-family-disjoint and external holdouts. The supplied V2 CSV does not provide family or collection-time metadata sufficient to claim those validation modes.
5. Package a separately versioned 68-feature model and scorer, sign/verify the asset, add malformed-model and incomplete-source tests, and confirm the scanner never emits a clean result when the model is absent.

## Validation commands

```bash
python tools/audit_droidware68_schema.py path/to/Droidware_Android_Malware_Dataset.csv --json-out droidware68-audit.json
python -m unittest discover -s tools -p "test_*.py"
```

A passing schema audit verifies CSV structure, numeric domains, hash format, labels, duplicate vectors, and conflicting labels. It is deliberately not reported as extractor parity.
