# Bounded DEX invoke analysis

## What this change does

The Android scanner now parses DEX class/method definitions and walks method instructions with Google's smali/dexlib2 reader. It counts only instruction opcodes in the `INVOKE_*` family whose references are actual DEX method references. It does not execute, install, load, or decompile the scanned application.

Counts are aggregated across every DEX entry already admitted by the archive scanner and are bounded by:
- 20,000 class definitions per DEX
- 100,000 methods per DEX
- 1,500,000 instructions per DEX
- 32 DEX entries and the existing aggregate 64 MiB DEX byte budget

A parser error or budget hit marks structural analysis incomplete. Partial counts can be retained as evidence, but incomplete analysis is never treated as proof that a file is clean.

## How the current 37-feature model uses this

The existing 37-feature model vector continues to keep its fixed feature names and shape. Its DEX capability flags now prefer observed invoke instructions rather than only the presence of a type/name string in the DEX pool. The old reference-only evidence remains visible as a low-severity static indicator and is not described as proof of execution.

This is a safer signal for the current model schema, but it does not make a trained production model available. The APK still reports the ML scorer as not configured unless a compatible, independently validated 37-feature model artifact is installed.

## Droidware-68 status — explicitly not claimed as compatible

The research Random Forest was trained on 68 Droidware dataset fields. The public dataset description says the fields derive from function-call graphs, permission metadata and Java source code, but the public landing page does not define the exact extraction formula, normalization, call-graph algorithm, or source-code counting rule for each custom field.

This DEX invoke parser therefore does **not** claim to reproduce Droidware's 68 fields. In particular, names such as `IPCAbuse`, `NDK`, `ServiceLifecycle`, `WorkManager`, `RootAccess` and `WebViewExploits` require the authors' definitions or a reproducible reference extractor. A field with a similar name is not enough to establish feature parity.

The Droidware research model remains research-only and is not copied into `active-model.json`. A dedicated 68-feature extractor and scorer must be validated against the exact original APKs and feature rows before any activation.

## Validation still required

1. Confirm exact per-feature semantics with the dataset authors or a complete reproducible extraction pipeline.
2. Acquire legally usable APK samples matching the dataset SHA-256 values.
3. Compare extracted fields against ground-truth CSV rows and report per-feature exact-match/error rates.
4. Build a family- and time-disjoint evaluation corpus.
5. Run the complete Android CI suite and resource/latency benchmarks on supported physical devices.
6. Only then consider production activation.
