"""Tie-aware binary score audits and development operating-point selection."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq


@dataclass(frozen=True)
class Counts:
    tp: int
    fp: int
    fn: int
    tn: int


def _check(y: np.ndarray, score: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    truth = np.asarray(y).reshape(-1)
    values = np.asarray(score).reshape(-1)
    if len(truth) != len(values) or not len(truth) or not np.isfinite(values).all():
        raise ValueError("invalid aligned binary scores")
    if not np.isin(truth, (0, 1)).all():
        raise ValueError("truth is not binary")
    return truth.astype(np.int8, copy=False), values.astype(np.float64, copy=False)


def confusion_at(y: np.ndarray, score: np.ndarray, threshold: float) -> Counts:
    truth, values = _check(y, score)
    if not math.isfinite(threshold):
        raise ValueError("threshold must be finite")
    positive = values >= threshold
    tp = int(np.count_nonzero(positive[truth == 1]))
    fp = int(np.count_nonzero(positive[truth == 0]))
    return Counts(tp, fp, int(np.count_nonzero(truth == 1)) - tp,
                  int(np.count_nonzero(truth == 0)) - fp)


def measures(counts: Counts) -> dict[str, float | int | None]:
    tp, fp, fn, tn = counts.tp, counts.fp, counts.fn, counts.tn
    npos, nneg = tp + fn, tn + fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / npos if npos else None
    fpr = fp / nneg if nneg else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
    negative_f1 = 2 * tn / (2 * tn + fp + fn) if 2 * tn + fp + fn else 0.0
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / denominator if denominator else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp + tn) / (npos + nneg), "precision": precision,
        "recall": recall, "fpr": fpr,
        "fnr": fn / npos if npos else None,
        "f1": f1, "macro_f1": (f1 + negative_f1) / 2,
        "balanced_accuracy": (recall + (tn / nneg)) / 2 if npos and nneg else None,
        "mcc": mcc, "false_alarms_per_10000_benign": 10_000 * fpr if fpr is not None else None,
        "attacks_detected_per_10000_attacks": 10_000 * recall if recall is not None else None}


def threshold_curve(y: np.ndarray, score: np.ndarray) -> dict[str, np.ndarray]:
    """One row per distinct score plus a finite no-positive sentinel, descending."""
    truth, values = _check(y, score)
    descending = np.negative(values, out=np.empty(len(values), dtype=np.float64))
    order = np.argsort(descending, kind="stable")
    sorted_score = values[order]
    sorted_truth = truth[order]
    ends = np.r_[np.flatnonzero(np.diff(sorted_score) != 0), len(values) - 1]
    npos = int(np.count_nonzero(truth == 1))
    nneg = len(truth) - npos
    threshold = np.concatenate(([np.nextafter(float(sorted_score[0]), math.inf)], sorted_score[ends]))
    tp = np.r_[0, np.cumsum(sorted_truth == 1, dtype=np.int64)[ends]]
    fp = np.r_[0, (ends + 1) - tp[1:]]
    return {"threshold": threshold, "tp": tp, "fp": fp,
        "fn": npos - tp, "tn": nneg - fp}


def independent_ranking(y: np.ndarray, score: np.ndarray) -> dict[str, float | None]:
    """ROC via tie-aware Mann–Whitney count; AP via grouped precision steps."""
    truth, values = _check(y, score)
    npos = int(np.count_nonzero(truth == 1))
    nneg = len(truth) - npos
    if not npos or not nneg:
        return {"roc_auc": None, "average_precision": None}
    order = np.argsort(values, kind="stable")
    ascending = values[order]
    ascending_y = truth[order]
    ends = np.r_[np.flatnonzero(np.diff(ascending) != 0), len(values) - 1]
    positives = np.diff(np.r_[0, np.cumsum(ascending_y == 1, dtype=np.int64)[ends]])
    sizes = np.diff(np.r_[0, ends + 1])
    negatives = sizes - positives
    neg_below = np.cumsum(negatives) - negatives
    auc = float(np.sum(positives * (neg_below + negatives / 2)) / (npos * nneg))
    curve = threshold_curve(truth, values)
    incremental_tp = np.diff(curve["tp"])
    selected = curve["tp"] + curve["fp"]
    precision = np.divide(curve["tp"], selected,
        out=np.zeros(len(selected), dtype=np.float64), where=selected != 0)
    ap = float(np.sum(precision[1:] * incremental_tp) / npos)
    return {"roc_auc": auc, "average_precision": ap}


def operating_points(y: np.ndarray, score: np.ndarray,
                     budgets: tuple[float, ...] = (0.001, 0.005, 0.01, 0.02)) -> tuple[dict[str, Any], dict[str, np.ndarray]]:
    truth, values = _check(y, score)
    curve = threshold_curve(truth, values)
    npos = int(np.count_nonzero(truth == 1))
    nneg = len(truth) - npos
    if not npos or not nneg:
        raise ValueError("operating points require both classes")
    tp, fp, fn, tn = (curve[x] for x in ("tp", "fp", "fn", "tn"))
    f1 = np.divide(2 * tp, 2 * tp + fp + fn,
        out=np.zeros(len(tp), dtype=float), where=(2 * tp + fp + fn) != 0)
    balanced = (tp / npos + tn / nneg) / 2
    denom = np.sqrt((tp + fp).astype(float) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = np.divide((tp.astype(float) * tn - fp * fn), denom,
        out=np.zeros(len(tp), dtype=float), where=denom != 0)
    def result(index: int) -> dict[str, Any]:
        counts = Counts(int(tp[index]), int(fp[index]), int(fn[index]), int(tn[index]))
        return {"threshold": float(curve["threshold"][index]), **measures(counts),
                "status": "DEVELOPMENT_SELECTED", "equality_predicts_attack": True}
    # Deterministic tie order: objective descending, FP ascending, threshold descending.
    def best(objective: np.ndarray, mask: np.ndarray | None = None) -> int:
        available = np.flatnonzero(mask) if mask is not None else np.arange(len(tp))
        optimum = np.max(objective[available])
        tied = available[objective[available] == optimum]
        fewest_fp = np.min(fp[tied])
        return int(tied[fp[tied] == fewest_fp][0])
    selected: dict[str, Any] = {"at_0_5": {"threshold": 0.5,
        **measures(confusion_at(truth, values, 0.5)), "status": "FROZEN_BASELINE",
        "equality_predicts_attack": True},
        "max_f1": result(best(f1)), "max_mcc": result(best(mcc)),
        "max_balanced_accuracy": result(best(balanced))}
    for budget in budgets:
        if not 0 <= budget <= 1:
            raise ValueError("FPR budget outside [0,1]")
        allowed = fp <= math.floor(budget * nneg + 1e-12)
        index = best(tp / npos, allowed)
        selected[f"fpr_at_most_{budget:g}"] = {"budget": budget, **result(index)}
    return selected, curve


def save_curve(path: str, curve: dict[str, np.ndarray]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".partial")
    tp, fp, fn, tn = (curve[name].astype(np.float64) for name in ("tp", "fp", "fn", "tn"))
    npos, nneg = tp[0] + fn[0], fp[0] + tn[0]
    rows = dict(curve)
    rows["precision"] = np.divide(tp, tp + fp,
        out=np.zeros(len(tp)), where=tp + fp != 0)
    rows["recall"] = tp / npos if npos else np.full(len(tp), np.nan)
    rows["fpr"] = fp / nneg if nneg else np.full(len(tp), np.nan)
    rows["f1"] = np.divide(2 * tp, 2 * tp + fp + fn,
        out=np.zeros(len(tp)), where=2 * tp + fp + fn != 0)
    rows["balanced_accuracy"] = ((tp / npos + tn / nneg) / 2
        if npos and nneg else np.full(len(tp), np.nan))
    denominator = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    rows["mcc"] = np.divide(tp * tn - fp * fn, denominator,
        out=np.zeros(len(tp)), where=denominator != 0)
    pq.write_table(pa.table(rows), temporary, compression="zstd")
    temporary.replace(output)
