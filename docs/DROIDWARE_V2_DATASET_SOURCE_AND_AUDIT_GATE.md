# Droidware V2 dataset source and audit gate

Review date: 2026-11-30

## Official source identified

The official Mendeley Data record identifies **Droidware Android Malware Dataset, Version 2**:

- Dataset DOI: [10.17632/x7sb4g2kkv.2](https://doi.org/10.17632/x7sb4g2kkv.2)
- Record: https://data.mendeley.com/datasets/x7sb4g2kkv/2
- File advertised on the record: `Droidware_Android_Malware_Dataset.csv` (57.6 MB)
- Published: 2026-05-05
- Contributors: Arvind Prasad and Sumit Kumar, Cybersecurity Lab, GLA University
- Published record counts: 265,423 app instances; 140,722 benign and 124,701 malicious
- Published feature description: 68 fields derived from function call graphs, Android permission metadata, and Java source code
- Published label convention: 0 = benign, 1 = malicious
- Published licence: Creative Commons Attribution 4.0 International (CC BY 4.0)

The V2 record supersedes the V1 record for this project. V1 was published on 2026-04-21 and reports 253,527 instances (129,950 benign and 123,577 malicious). Do not silently mix the two versions.

## What has and has not been verified

The official Mendeley record and its advertised CSV filename, size, row counts, feature count, label convention, publication date, authorship, and CC BY 4.0 licence were checked on 2026-11-30.

The raw V2 CSV has **not yet been downloaded into this repository or this build environment**. Therefore the following remain unverified:

- Exact CSV header names and order.
- Whether the CSV has exactly `Sha256 + 68 feature columns + Label` and whether every feature matches the reconstructed 68-field contract.
- Missing values, invalid values, constant columns, duplicate hashes, conflicting labels, and duplicate feature vectors.
- Provenance, family identifiers, collection timestamps, and whether family/time-disjoint evaluation is possible.
- Whether the app's Java, manifest, and DEX extraction implementations reproduce the dataset's reference extraction semantics.

The earlier user-uploaded `AndroMD_MNF_Dataset.csv` is a different 300-feature binary permission-like dataset. Its structural audit is recorded in `docs/ANDROMD_MNF_DATASET_AUDIT.md`. It must not be renamed, zero-padded, or approximately mapped into Droidware-68.

## Mandatory gate before training

1. Obtain the exact V2 CSV from the official record above; record its byte size and SHA-256.
2. Run `tools/audit_droidware68_schema.py` against the downloaded file and retain the full audit output.
3. Compare the exact V2 headers, order, value domains, and labels with `Droidware68FeatureExtractor.FEATURE_NAMES`. Stop on any mismatch; do not infer aliases from similar names.
4. Review data provenance and licensing, clean duplicates/conflicting labels, and identify whether family/time metadata exists. Do not claim family- or time-disjoint splits unless those fields are present and trustworthy.
5. Implement and test a dedicated Droidware-68 trainer. Do not reuse the legacy 37-feature `ALAI-MV-FOREST/2` trainer by changing only a feature count.
6. Evaluate on a held-out set not used for model selection. Publish confusion matrix, precision, recall, F1, ROC-AUC, PR-AUC, calibration, coverage/abstention, confidence intervals, and false-positive/false-negative counts.
7. Certify all three Android extractor modalities against the reference pipeline on the same APK fixtures. A trained model is not production-ready unless the runtime receives the same feature semantics.
8. Package a separately versioned, signed model only after the above gates pass; missing or incomplete features must remain an explicit unavailable/review state.

## Attribution

When distributing derived models or reproducing results from the dataset, retain appropriate attribution to Arvind Prasad and Sumit Kumar and comply with the dataset's CC BY 4.0 terms. The dataset's reported performance or class balance is not a performance result for ANTIVIRUS AL AI.

Suggested citation:

Prasad, Arvind; Kumar, Sumit (2026), “Droidware Android Malware Dataset”, Mendeley Data, V2, doi: 10.17632/x7sb4g2kkv.2.
