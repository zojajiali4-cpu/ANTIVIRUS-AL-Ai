import unittest
import numpy as np
import pandas as pd
from group_temporal_split import group_temporal_train_calibration_test

class GroupTemporalSplitTests(unittest.TestCase):
    def make_ordered_data(self):
        labels, groups, times = [], [], []
        for day in range(60):
            for label in (0, 1):
                group = f"{'malware' if label else 'benign'}-{day:03d}"
                for _ in range(10):
                    labels.append(label)
                    groups.append(group)
                    times.append(pd.Timestamp("2020-01-01", tz="UTC") + pd.Timedelta(days=day))
        return np.asarray(labels), np.asarray(groups), times

    def test_split_is_group_disjoint_and_strictly_chronological(self):
        labels, groups, times = self.make_ordered_data()
        result = group_temporal_train_calibration_test(labels, groups, times)
        group_sets = [set(groups[idx]) for idx in (result.train, result.calibration, result.test)]
        self.assertFalse(group_sets[0] & group_sets[1])
        self.assertFalse(group_sets[0] & group_sets[2])
        self.assertFalse(group_sets[1] & group_sets[2])
        self.assertLess(max(times[i] for i in result.train), min(times[i] for i in result.calibration))
        self.assertLess(max(times[i] for i in result.calibration), min(times[i] for i in result.test))
        self.assertGreater(len(result.train), len(result.calibration))
        self.assertGreater(len(result.calibration), 0)

    def test_rejects_missing_timestamps(self):
        labels, groups, times = self.make_ordered_data()
        times[0] = None
        with self.assertRaisesRegex(ValueError, "missing or unparseable"):
            group_temporal_train_calibration_test(labels, groups, times)

    def test_rejects_too_few_independent_groups(self):
        labels, groups, times = self.make_ordered_data()
        groups[:] = "single-family"
        with self.assertRaisesRegex(ValueError, "30 independent groups"):
            group_temporal_train_calibration_test(labels, groups, times)

if __name__ == "__main__":
    unittest.main()
