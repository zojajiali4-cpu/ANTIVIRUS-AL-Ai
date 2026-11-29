import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from train_multiview_model import FEATURES, audit_and_group_feature_rows, train_dataset


class MultiViewTrainerTests(unittest.TestCase):
    def test_audit_deduplicates_exact_vectors_and_removes_conflicting_labels(self):
        x = np.asarray(
            [[1, 0], [1, 0], [0, 1], [2, 0], [2, 0], [3, 0]],
            dtype=np.float32,
        )
        y = np.asarray([0, 0, 0, 0, 1, 1], dtype=np.int8)
        groups = np.asarray(["family-a", "family-b", "family-a", "family-c", "family-d", "family-e"])

        clean_x, clean_y, leakage_groups, retained, report = audit_and_group_feature_rows(
            x, y, groups
        )

        self.assertEqual(retained.tolist(), [0, 2, 5])
        self.assertEqual(clean_x.shape, (3, 2))
        self.assertEqual(clean_y.tolist(), [0, 0, 1])
        self.assertEqual(leakage_groups[0], leakage_groups[1])
        self.assertEqual(report["raw_samples"], 6)
        self.assertEqual(report["exact_duplicate_rows_removed"], 1)
        self.assertEqual(report["conflicting_feature_vectors"], 1)
        self.assertEqual(report["conflicting_rows_removed"], 2)
        self.assertEqual(report["retained_unique_feature_vectors"], 3)

    def test_audit_keeps_identical_vectors_in_one_leakage_component(self):
        x = np.asarray(
            [[1, 0], [1, 0], [0, 1], [0, 1], [2, 0]],
            dtype=np.float32,
        )
        y = np.asarray([0, 0, 0, 0, 1], dtype=np.int8)
        groups = np.asarray(["package-a", "package-b", "package-a", "package-c", "package-d"])

        clean_x, clean_y, leakage_groups, retained, report = audit_and_group_feature_rows(
            x, y, groups
        )

        self.assertEqual(len(clean_x), 3)
        self.assertEqual(len(clean_y), 3)
        self.assertEqual(leakage_groups[0], leakage_groups[1])
        self.assertEqual(report["leakage_components"], 2)
        self.assertEqual(report["exact_duplicate_rows_removed"], 2)

    def test_exports_group_validated_mobile_forest(self):
        rng = np.random.default_rng(41)
        rows = []
        for label, prefix in ((0, "benign"), (1, "malware-family")):
            for group_index in range(40):
                group = f"{prefix}-{group_index:03d}"
                for _ in range(12):
                    row = {name: float(rng.normal(0, 0.15)) for name in FEATURES}
                    row["apk_present"] = 1.0
                    row["risky_permission_count"] = float(
                        max(0, rng.normal(0.5 if label == 0 else 5.0, 0.3))
                    )
                    row["permission_sms"] = float(label if rng.random() > 0.05 else 0)
                    row["dex_dynamic_code_loading"] = float(label if rng.random() > 0.05 else 0)
                    row["static_analysis_supported"] = 1.0
                    row["static_analysis_complete"] = 1.0
                    row["label"] = label
                    row["family_group"] = group
                    rows.append(row)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            csv_path, model_path = root / "features.csv", root / "active-model.json"
            pd.DataFrame(rows).to_csv(csv_path, index=False)
            result = train_dataset(
                csv_path, model_path, label_column="label", group_column="family_group",
                dataset_name="synthetic-test-only", dataset_reference="unit-test",
                dataset_license="synthetic-test-fixture", target_fpr=0.01,
                minimum_recall=0.50, random_state=7, estimators=32,
            )
            self.assertTrue(model_path.is_file())
            self.assertEqual(result["format"], "ALAI-MV-FOREST/2")
            self.assertEqual(result["feature_schema_version"], 2)
            self.assertEqual(result["features"], FEATURES)
            self.assertEqual(result["data_quality"]["raw_samples"], len(rows))
            self.assertEqual(result["data_quality"]["exact_duplicate_rows_removed"], 0)
            self.assertEqual(result["data_quality"]["conflicting_rows_removed"], 0)
            self.assertEqual(len(result["trees"]), 32)
            self.assertLessEqual(result["validation"]["fpr_at_threshold"], 0.01)
            self.assertGreaterEqual(result["validation"]["recall_at_threshold"], 0.50)
            self.assertEqual(
                result["training"]["independent_groups"]
                + result["calibration"]["independent_groups"]
                + result["validation"]["independent_groups"], 80
            )
            self.assertTrue(result["validation"]["threshold_chosen_before_test"])
            self.assertNotEqual(result["calibration"]["independent_groups"], 0)
            self.assertTrue(all(len(tree) <= 2047 for tree in result["trees"]))

    def test_rejects_missing_feature_values_instead_of_zero_filling(self):
        rows = []
        for group_index in range(30):
            for sample_index in range(10):
                row = {name: 0.0 for name in FEATURES}
                row["apk_present"] = 1.0
                row["label"] = sample_index % 2
                row["family_group"] = f"group-{group_index:03d}"
                rows.append(row)
        frame = pd.DataFrame(rows)
        frame.loc[0, FEATURES[0]] = np.nan

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            csv_path = root / "missing-feature.csv"
            frame.to_csv(csv_path, index=False)
            with self.assertRaisesRegex(ValueError, "Missing, non-numeric or non-finite"):
                train_dataset(
                    csv_path, root / "out.json", label_column="label",
                    group_column="family_group", dataset_name="test",
                    dataset_reference="test", dataset_license="test",
                )

    def test_rejects_unknown_labels(self):
        frame = pd.DataFrame([{name: 0 for name in FEATURES}])
        frame["label"] = "uncertain"
        frame["family_group"] = "group-1"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            csv_path = root / "bad.csv"
            frame.to_csv(csv_path, index=False)
            with self.assertRaisesRegex(ValueError, "Unknown labels"):
                train_dataset(
                    csv_path, root / "out.json", label_column="label",
                    group_column="family_group", dataset_name="test",
                    dataset_reference="test", dataset_license="test",
                )


if __name__ == "__main__":
    unittest.main()
