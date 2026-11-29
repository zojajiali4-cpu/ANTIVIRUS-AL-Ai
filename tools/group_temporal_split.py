"""Strict group-disjoint chronological splitting for Android malware datasets."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Sequence
import numpy as np
import pandas as pd

@dataclass(frozen=True)
class TemporalSplit:
    train: np.ndarray
    calibration: np.ndarray
    test: np.ndarray
    dropped: np.ndarray
    boundaries: dict[str, str]

def group_temporal_train_calibration_test(labels: Sequence[int], groups: Sequence[str],
        timestamps: Sequence[object], *, minimum_per_class: int = 10) -> TemporalSplit:
    """Fail-closed chronological split; groups crossing boundaries are excluded."""
    y = np.asarray(labels, dtype=np.int8)
    group_values = np.asarray(groups, dtype=str)
    raw_times = pd.to_datetime(pd.Series(timestamps), errors="coerce", utc=True)
    if len(y) == 0 or len(y) != len(group_values) or len(y) != len(raw_times):
        raise ValueError("Labels, groups and timestamps must have the same non-zero length")
    if np.any(~np.isin(y, [0, 1])):
        raise ValueError("Temporal split labels must be binary 0/1")
    if np.any(group_values == ""):
        raise ValueError("Group identifiers cannot be empty")
    if raw_times.isna().any():
        raise ValueError("Time column contains missing or unparseable timestamps")
    if min(np.bincount(y, minlength=2)) < 3 * minimum_per_class:
        raise ValueError("Not enough examples per class for train/calibration/test")

    frame = pd.DataFrame({"group": group_values, "time": raw_times, "label": y})
    stats = frame.groupby("group", sort=False).agg(
        first_seen=("time", "min"), last_seen=("time", "max")
    )
    if len(stats) < 30:
        raise ValueError("At least 30 independent groups are required for temporal validation")

    unique_times = np.sort(raw_times.astype("int64").unique())
    if len(unique_times) < 3:
        raise ValueError("Time column has fewer than three distinct timestamps")
    first_quantiles = np.linspace(0.45, 0.80, 15)
    second_quantiles = np.linspace(0.68, 0.96, 15)
    first_candidates = sorted({int(unique_times[min(len(unique_times)-2, max(0, round(q*(len(unique_times)-1))))]) for q in first_quantiles})
    second_candidates = sorted({int(unique_times[min(len(unique_times)-1, max(1, round(q*(len(unique_times)-1))))]) for q in second_quantiles})

    best = None
    for first_cut in first_candidates:
        for second_cut in second_candidates:
            if second_cut <= first_cut:
                continue
            train_groups = set(stats.index[stats["last_seen"].astype("int64") <= first_cut])
            calibration_groups = set(stats.index[
                (stats["first_seen"].astype("int64") > first_cut)
                & (stats["last_seen"].astype("int64") <= second_cut)
            ])
            test_groups = set(stats.index[stats["first_seen"].astype("int64") > second_cut])
            if not train_groups or not calibration_groups or not test_groups:
                continue
            train_idx = np.flatnonzero(np.isin(group_values, list(train_groups)))
            calibration_idx = np.flatnonzero(np.isin(group_values, list(calibration_groups)))
            test_idx = np.flatnonzero(np.isin(group_values, list(test_groups)))
            partitions = (train_idx, calibration_idx, test_idx)
            if any(len(np.unique(y[index])) != 2 for index in partitions):
                continue
            if any(min(np.bincount(y[index], minlength=2)) < minimum_per_class for index in partitions):
                continue
            retained_mask = np.zeros(len(y), dtype=bool)
            for index in partitions:
                retained_mask[index] = True
            dropped_idx = np.flatnonzero(~retained_mask)
            retained = sum(len(index) for index in partitions)
            fractions = np.asarray([len(index) for index in partitions], dtype=float) / retained
            ratio_error = float(np.sum(np.abs(fractions - np.asarray([0.60, 0.20, 0.20]))))
            score = ratio_error + 0.5 * (1.0 - retained / len(y))
            if best is None or score < best[0]:
                best = (score, train_idx, calibration_idx, test_idx, dropped_idx, first_cut, second_cut)

    if best is None:
        raise ValueError("Could not form strictly chronological, group-disjoint train/calibration/test sets; inspect timestamp/group columns")
    _, train_idx, calibration_idx, test_idx, dropped_idx, first_cut, second_cut = best
    train_max = raw_times.iloc[train_idx].max()
    calibration_min = raw_times.iloc[calibration_idx].min()
    calibration_max = raw_times.iloc[calibration_idx].max()
    test_min = raw_times.iloc[test_idx].min()
    if not (train_max < calibration_min and calibration_max < test_min):
        raise RuntimeError("Temporal boundary invariant failed")
    return TemporalSplit(
        train_idx, calibration_idx, test_idx, dropped_idx,
        {
            "train_max_utc": train_max.isoformat(),
            "calibration_min_utc": calibration_min.isoformat(),
            "calibration_max_utc": calibration_max.isoformat(),
            "test_min_utc": test_min.isoformat(),
            "train_cut_utc": pd.to_datetime(first_cut, utc=True).isoformat(),
            "calibration_cut_utc": pd.to_datetime(second_cut, utc=True).isoformat(),
        },
    )
