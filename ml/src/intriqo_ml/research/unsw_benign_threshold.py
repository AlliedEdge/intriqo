"""Deterministic empirical FPR thresholds from benign float32 scores."""

from __future__ import annotations

import math
import numpy as np


def select_benign_thresholds(scores: np.ndarray, budgets=(0.001, 0.005, 0.01)) -> dict:
    values = np.asarray(scores)
    if values.dtype != np.float32 or values.ndim != 1 or not len(values):
        raise ValueError("benign scores must be a nonempty float32 vector")
    if not np.isfinite(values).all() or np.any((values < 0) | (values > 1)):
        raise ValueError("invalid benign scores")
    unique, counts = np.unique(values, return_counts=True)
    unique, counts = unique[::-1], counts[::-1]
    cumulative = np.cumsum(counts)
    result = {}
    for budget in budgets:
        if not 0 <= budget < 1:
            raise ValueError("invalid FPR budget")
        cap = math.floor(float(budget) * len(values))
        included = int(np.searchsorted(cumulative, cap, side="right"))
        boundary = unique[included]  # first group that exceeds the cap
        threshold = np.nextafter(boundary, np.float32(np.inf), dtype=np.float32)
        if not np.isfinite(threshold):
            raise ValueError("finite no-positive sentinel unavailable")
        fp = int(np.count_nonzero(values >= threshold))
        if fp > cap or (included and fp != int(cumulative[included - 1])):
            raise AssertionError("threshold count mismatch")
        result[str(budget)] = {
            "budget": float(budget), "maximum_false_positives": cap,
            "threshold": float(threshold), "threshold_dtype": "float32",
            "excluded_boundary_score": float(boundary),
            "false_positives": fp, "empirical_fpr": fp / len(values),
            "selection_benign_rows": len(values),
            "no_positive_sentinel": included == 0,
            "rule": "float32 score >= float32 threshold predicts attack",
        }
    return result
