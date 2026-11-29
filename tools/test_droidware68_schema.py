import csv
import tempfile
import unittest
from pathlib import Path

from audit_droidware68_schema import (
    EXPECTED_COLUMNS,
    FEATURE_NAMES,
    DatasetAuditError,
    audit_dataset,
)


class Droidware68SchemaTests(unittest.TestCase):
    def write_csv(self, root: Path, rows, columns=EXPECTED_COLUMNS):
        path = root / "dataset.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            writer.writerows(rows)
        return path

    def row(self, label=0, overrides=None):
        values = {name: "0" for name in FEATURE_NAMES}
        values.update(overrides or {})
        return {"Sha256": "a" * 64, **values, "Label": str(label)}

    def test_accepts_exact_68_feature_schema_and_audits_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            benign = self.row(0, {"Internet": "4"})
            malware = self.row(1, {"Internet": "5"})
            malware["Sha256"] = "b" * 64
            path = self.write_csv(root, [benign, malware])

            report = audit_dataset(path)

            self.assertTrue(report["schema_valid"])
            self.assertEqual(report["feature_count"], 68)
            self.assertEqual(report["rows"], 2)
            self.assertEqual(report["labels"], {"benign_0": 1, "malware_1": 1})
            self.assertEqual(report["feature_statistics"]["Internet"]["max"], 5)

    def test_rejects_schema_order_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            columns = list(EXPECTED_COLUMNS)
            columns[1], columns[2] = columns[2], columns[1]
            with self.assertRaisesRegex(DatasetAuditError, "exact Droidware-68 schema"):
                audit_dataset(self.write_csv(root, [self.row()], columns))

    def test_rejects_negative_or_fractional_features(self):
        for invalid in ("-1", "1.5", "NaN", "inf"):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as directory:
                row = self.row(overrides={"IPCAbuse": invalid})
                with self.assertRaisesRegex(DatasetAuditError, "finite non-negative integer"):
                    audit_dataset(self.write_csv(Path(directory), [row]))

    def test_rejects_non_binary_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            row = self.row()
            row["Label"] = "2"
            with self.assertRaisesRegex(DatasetAuditError, "Invalid binary label"):
                audit_dataset(self.write_csv(Path(directory), [row]))

    def test_counts_exact_duplicate_vectors_and_conflicting_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            first = self.row(0)
            second = self.row(0)
            second["Sha256"] = "b" * 64
            conflict = self.row(1)
            conflict["Sha256"] = "c" * 64
            report = audit_dataset(self.write_csv(Path(directory), [first, second, conflict]))
            self.assertEqual(report["feature_vector_quality"]["unique_feature_vectors"], 1)
            self.assertEqual(report["feature_vector_quality"]["duplicate_feature_vector_rows"], 2)
            self.assertEqual(report["feature_vector_quality"]["conflicting_feature_vectors"], 1)
            self.assertEqual(report["feature_vector_quality"]["rows_in_conflicting_feature_vectors"], 3)


if __name__ == "__main__":
    unittest.main()
