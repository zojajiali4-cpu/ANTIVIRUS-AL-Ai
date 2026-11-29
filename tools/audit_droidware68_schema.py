#!/usr/bin/env python3
"""Strict schema and integrity audit for the Droidware Android malware dataset.

This tool validates the published CSV contract only. It does not claim that
ANTIVIRUS AL AI can yet reproduce the publisher's feature-extraction semantics.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

HASH_COLUMN = "Sha256"
LABEL_COLUMN = "Label"
FEATURE_NAMES = (
    "IPCAbuse", "NDK", "ServiceLifecycle", "WorkManager", "TotalJavaFile",
    "JavaLangReflectMethod", "RootAccess", "ReadSms", "ContentResolver",
    "UseFingerprint", "JavaSecurityCertX509Certificate", "ReceiveSms",
    "CustomPermission", "BluetoothAdmin", "JavaNetSocket", "UpdateAppOpsStats",
    "IntentSniffing", "JavaNetUrl", "UseBiometric", "AccessNetworkState",
    "AccountManager", "WebViewExploits", "ReadUserDictionary", "ContentProvider",
    "Vibrate1", "ChangeWifiState1", "JavaxNetSslSslsocket",
    "JavaSecurityCertCertificateFactory", "JavaNioFileAttributeFileTime",
    "JavaNetHttpURLConnection", "JavaNetUri", "JavaSecurityKeyPair",
    "JavaNioFileStandardCopyOption", "JavaSecurityKeyFactory", "JavaNetInetAddress",
    "JavaNioFileAttributeUserPrincipal", "CheckSelfPermissionCallCount",
    "GetConnectionInfoCallCount", "GetSubscriberIdCallCount", "GetDeviceIdCallCount",
    "GetDrawableOccurrences", "OnResumeOccurrences", "ConnectOccurrences",
    "OnTouchCallCount", "NewWakeLockCallCount", "SetProgressOccurrences",
    "GetPackageInfoCallCount", "RemoveOccurrences", "EnqueueOccurrences",
    "GetSystemServiceCallCount", "CancelOccurrences", "SetAccessibleCallCount",
    "OpenConnectionCallCount", "RegisterListenerCallCount",
    "GetContentResolverCallCount", "RegisterListenerOccurrences",
    "RequestPermissionsCallCount", "GetPrimaryClipCallCount",
    "GetPrimaryClipOccurrences", "OnPauseCallCount", "GetSimSerialNumberCallCount",
    "Internet", "AccessCoarseLocation", "Vibrate", "AccessFineLocation",
    "SendSms", "ChangeWifiState", "Bluetooth",
)
EXPECTED_COLUMNS = (HASH_COLUMN, *FEATURE_NAMES, LABEL_COLUMN)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class DatasetAuditError(ValueError):
    """Raised when the CSV violates the strict published schema."""


def audit_dataset(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    if not source.is_file():
        raise DatasetAuditError(f"Dataset file does not exist: {source}")

    class_counts: Counter[int] = Counter()
    feature_stats = {
        name: {"min": None, "max": None, "nonzero": 0, "unique_values": set()}
        for name in FEATURE_NAMES
    }
    seen_hashes: set[str] = set()
    duplicate_hash_rows = 0
    invalid_hash_rows = 0
    vector_labels: dict[str, int] = {}
    vector_counts: Counter[str] = Counter()
    conflicting_vectors: set[str] = set()
    total_rows = 0

    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        actual = tuple(reader.fieldnames or ())
        if actual != EXPECTED_COLUMNS:
            missing = [name for name in EXPECTED_COLUMNS if name not in actual]
            unexpected = [name for name in actual if name not in EXPECTED_COLUMNS]
            details = {
                "missing_columns": missing,
                "unexpected_columns": unexpected,
                "column_order_matches": not missing and not unexpected,
                "expected_column_count": len(EXPECTED_COLUMNS),
                "actual_column_count": len(actual),
            }
            raise DatasetAuditError(
                "CSV header does not match the exact Droidware-68 schema: "
                + json.dumps(details)
            )

        for line_number, row in enumerate(reader, start=2):
            total_rows += 1
            sha = (row.get(HASH_COLUMN) or "").strip()
            if not SHA256_RE.fullmatch(sha):
                invalid_hash_rows += 1
            else:
                normalized_hash = sha.lower()
                if normalized_hash in seen_hashes:
                    duplicate_hash_rows += 1
                else:
                    seen_hashes.add(normalized_hash)

            label_raw = (row.get(LABEL_COLUMN) or "").strip()
            if label_raw not in {"0", "1"}:
                raise DatasetAuditError(
                    f"Invalid binary label at CSV line {line_number}: {label_raw!r}"
                )
            label = int(label_raw)
            class_counts[label] += 1

            values: list[int] = []
            for name in FEATURE_NAMES:
                raw = (row.get(name) or "").strip()
                try:
                    number = float(raw)
                except (TypeError, ValueError) as error:
                    raise DatasetAuditError(
                        f"Non-numeric feature {name!r} at CSV line {line_number}: {raw!r}"
                    ) from error
                if not math.isfinite(number) or number < 0 or not number.is_integer():
                    raise DatasetAuditError(
                        f"Feature {name!r} must be a finite non-negative integer "
                        f"at CSV line {line_number}: {raw!r}"
                    )
                value = int(number)
                values.append(value)
                stat = feature_stats[name]
                stat["min"] = value if stat["min"] is None else min(stat["min"], value)
                stat["max"] = value if stat["max"] is None else max(stat["max"], value)
                stat["nonzero"] += int(value != 0)
                stat["unique_values"].add(value)

            vector_digest = hashlib.sha256(
                ",".join(map(str, values)).encode("ascii")
            ).hexdigest()
            vector_counts[vector_digest] += 1
            previous_label = vector_labels.get(vector_digest)
            if previous_label is not None and previous_label != label:
                conflicting_vectors.add(vector_digest)
            else:
                vector_labels[vector_digest] = label

    if total_rows == 0:
        raise DatasetAuditError("Dataset contains no data rows")

    rows_in_conflicts = sum(vector_counts[key] for key in conflicting_vectors)
    compact_stats = {}
    for name, stat in feature_stats.items():
        compact_stats[name] = {
            "min": stat["min"],
            "max": stat["max"],
            "nonzero_rows": stat["nonzero"],
            "unique_values": len(stat["unique_values"]),
            "nonzero_rate": round(stat["nonzero"] / total_rows, 6),
        }

    return {
        "schema": "DROIDWARE-68-CSV/2",
        "source_file": source.name,
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "schema_valid": True,
        "expected_columns": len(EXPECTED_COLUMNS),
        "feature_count": len(FEATURE_NAMES),
        "rows": total_rows,
        "labels": {"benign_0": class_counts[0], "malware_1": class_counts[1]},
        "hashes": {
            "valid_unique_hashes": len(seen_hashes),
            "invalid_hash_rows": invalid_hash_rows,
            "duplicate_hash_rows": duplicate_hash_rows,
        },
        "feature_vector_quality": {
            "unique_feature_vectors": len(vector_counts),
            "duplicate_feature_vector_rows": sum(
                count - 1 for count in vector_counts.values() if count > 1
            ),
            "conflicting_feature_vectors": len(conflicting_vectors),
            "rows_in_conflicting_feature_vectors": rows_in_conflicts,
        },
        "feature_statistics": compact_stats,
        "compatibility_notice": (
            "Schema validation is not feature-extraction parity. Do not activate a model "
            "until all 68 publisher-defined feature semantics are reproduced and "
            "parity-tested on the same APKs."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()
    report = audit_dataset(args.dataset)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
