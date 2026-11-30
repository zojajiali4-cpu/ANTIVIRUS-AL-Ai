# AndroMD_MNF_Dataset.csv — structural audit

Audit date: 2026-11-30  
Audited artifact: user-provided `AndroMD_MNF_Dataset.csv`  
File size: 403,328,807 bytes  
SHA-256 of uploaded CSV: `a41e98cc901b9771de1a5ff4917a476b391ee47e57350c0b9e346b9f13a57b0f`

## Results

The CSV was streamed and inspected in chunks. The complete file contains:

- 600,298 data rows and 302 columns.
- One identifier column named `sha256`, 300 numeric feature columns, and one target column named `Label`.
- Labels: 397,814 `Benign` (66.27%) and 202,484 `Malware` (33.73%).
- Zero null cells.
- All 300 feature columns contain only binary values (0 or 1).
- 15 feature columns are constant zero across the entire dataset.
- No duplicate identifiers were observed.
- 559,836 identifiers are 64-character hexadecimal strings.
- 37,756 identifiers use the `VirusShare_<32 hex>` form and 2,706 are 32-character hexadecimal strings. These 40,462 values are not SHA-256 identifiers despite the column name.

## Compatibility with the Droidware-68 contract

This file is **not** a 68-feature Droidware dataset. Its schema is a 300-feature permission-like binary matrix. None of the 68 Droidware feature names occur as exact column names in this CSV.

There is partial semantic overlap with permission concepts: 12 of the 17 permission names used by the reconstructed Droidware contract have corresponding uppercase permission columns in this file. That overlap does not make the schemas interchangeable. The CSV does not contain the Droidware Java-source keyword counts or DEX/function-call metrics, and its permission columns must not be mapped into the Droidware feature vector by approximate name matching.

## Training decision

- Do not train or package a Droidware-68 model from this CSV as if it contained the 68 required features.
- Do not pad the missing Droidware features with zeros, infer them from permission columns, or rename columns to force a schema match.
- The file may support a separate permission-only research baseline after provenance, dataset leakage, and label quality are assessed. Such a baseline is not the intended 68-feature production model.
- Retain the exact file hash above so a later audit can identify whether the same uploaded artifact is being examined.

## Important limitations

This is a structural and integrity audit, not a malware-classifier evaluation. It does not establish the APK provenance behind each row, label correctness, family-disjoint separation, temporal separation, or generalization to current Android malware. The 15 constant-zero fields should be reviewed against the dataset's intended feature specification before any model training.
