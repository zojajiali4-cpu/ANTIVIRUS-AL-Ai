# Droidware-68 runtime migration plan

**Decision:** Droidware-68 is the sole target feature schema for the next production detection runtime. The legacy 37-feature model is not to receive new training data or new detection features and will be retired only after the 68-feature runtime has passed every release gate below.

**Safety rule:** Until the 68-feature extractor, model, and runtime are complete and validated, retain the existing 37-feature path as the production fallback. Do not ship a partial 68-vector, do not synthesize missing values, and do not label a file clean solely because the 68-feature model is unavailable.

## Current verified baseline

- The bounded DEX analyzer and Droidware-68 adapter are present on the parent branch.
- The adapter defines the ordered 68-feature contract and currently reports missing Java-source features instead of fabricating values.
- The normal Android scan path does not yet produce the complete Java-source corpus required by the 25 keyword features plus `TotalJavaFile`.
- DEX declaration/invoke metrics have not yet been certified against the reference Androguard/XREF pipeline.
- The current `OnDeviceMlScorer` is hard-wired to a different 37-feature schema. Its `ALAI-MV-FOREST/2` format version is a model serialization version, not evidence that it is a 68-feature model.
- The available CSV schema audit validates file shape and numeric integrity; it does not establish source parity, family-disjoint generalization, or production readiness.

## Required migration work

### 1. Freeze and identify the dataset contract
- Preserve the exact 68 feature names, order, label encoding, and source-release identity.
- Record dataset SHA-256, row count, class counts, duplicate/conflicting-vector counts, per-feature distributions, missingness, and provenance.
- Resolve the observed Mendeley V2 versus public 2025 permission-field discrepancy before choosing which release is authoritative.
- Never infer malware family or collection time from SHA-256 or row order.

### 2. Certify feature extraction
- Java modality: implement a bounded, pinned decompiler/extraction process that reproduces the reference Java text semantics, including line-level lower-cased, non-overlapping substring counts and Java-file counting. Profile CPU, memory, wall time, archive expansion, and cancellation on representative APKs before enabling on-device use.
- Manifest modality: compare all 17 fields against reference binary-manifest outputs, preserving duplicate-looking columns as distinct schema positions.
- DEX/FCG modality: compare every declaration and invoke field against the pinned reference Androguard/XREF implementation on identical APK fixtures, including multidex, inherited methods, virtual dispatch, duplicate references, and malformed DEX.
- Produce a machine-readable per-feature parity report. A modality is certified only when every fixture and feature meets the agreed exact-match rule; otherwise keep the model gate closed.

### 3. Train and evaluate a true 68-feature model
- Add a dedicated trainer whose input is exactly the 68-feature contract; do not reuse the legacy 37-feature trainer by merely changing its feature list.
- Validate labels, finite non-negative integer features, hashes, duplicates, conflicting labels, class balance, and leakage.
- Use family/group-disjoint splits when trustworthy family IDs exist. Use chronological splits only when trustworthy timestamps exist. Otherwise use a clearly named stratified/group holdout and do not claim family- or time-disjoint performance.
- Keep a final external holdout untouched during model selection.
- Report confusion matrix, precision, recall, F1, ROC-AUC, PR-AUC, calibration, threshold rationale, class-specific errors, and confidence intervals where sample size permits.
- Select thresholds against an explicit false-negative/false-positive cost policy. Never advertise accuracy alone.

### 4. Add a separately versioned Android model runtime
- Define a new unambiguous model format and schema identifier, e.g. `DROIDWARE68-FOREST/1`, with an exact ordered feature-name list and count of 68.
- Add strict parsing limits, finite-value checks, tree/node bounds, child-index validation, signature verification, model provenance, and rollback protection.
- Implement a 68-feature scorer that accepts only a complete, parity-certified vector. Missing, malformed, over-budget, or uncertified extraction must return an explicit unavailable/needs-review state, never a zero-filled vector.
- Integrate scorer output into scan verdict policy without allowing a missing model to create a clean verdict.

### 5. Switch runtime and retire the 37-feature path
- Run both pipelines in shadow mode on the same APK corpus and compare coverage, latency, memory, scores, and verdict disagreement.
- Require all parity, model-quality, security, performance, API 33/35/36, unit, instrumentation, lint, and artifact checks to pass.
- Switch the production runtime to Droidware-68 only after review of the evidence and a successful release-candidate build.
- Then remove the 37-feature scorer, feature extractor, model asset contract, and training path in a dedicated follow-up change. Keep historical commits/tags for rollback and audit; do not leave two competing production models active.

## Acceptance checklist

- [ ] Authoritative 68-column dataset release and provenance recorded.
- [ ] Dataset audit passes on the actual uploaded CSV.
- [ ] Reference extractor and Android extractor are pinned and reproducible.
- [ ] Java modality exact parity report passes.
- [ ] Manifest modality exact parity report passes.
- [ ] DEX/FCG modality exact parity report passes.
- [ ] Dedicated 68-feature trainer and tests pass.
- [ ] Leakage-aware evaluation and untouched external holdout pass review.
- [ ] Signed 68-feature model is packaged and verified on-device.
- [ ] Missing/incomplete source and missing/invalid model paths fail closed.
- [ ] Shadow-mode performance and verdict comparison accepted.
- [ ] CI passes unit tests, lint, API 33/35/36 emulator tests, APK and AAB checks.
- [ ] Production runtime switched; 37-feature implementation retired in a separate reviewed change.

## Non-goals and constraints

- No fabricated zeros or approximate mapping from the old 37 features.
- No claim of 68-feature AI detection until a real 68-feature model is trained, packaged, and validated.
- No on-device JADX integration before profiling demonstrates that bounded resource use is practical on supported devices. If it is not practical, choose a documented alternative extraction contract and retrain; do not silently change feature semantics.
- No automatic merge or production release from this planning change.
