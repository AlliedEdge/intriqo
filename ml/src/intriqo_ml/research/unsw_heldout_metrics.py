"""Evaluate saved Phase 6B scores without loading models or selecting thresholds."""

import argparse
from math import fsum
import csv
from pathlib import Path
import time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_operating import (
    confusion_at,
    independent_ranking,
    measures,
    threshold_curve,
)
from .dataset_qualification import write_json
from .native_ensemble import BUDGETS, checked, sha, verify
from .unsw_heldout_score import (
    BASE,
    ENSEMBLE_HASH,
    FAMILIES,
    HELDOUT_HASH,
    MODELS,
    ROOT,
    ROWS,
    read,
)

PAIRS = (
    ("A", "rf_cpu"),
    ("A", "xgb_cuda"),
    ("A", "lstm_l16"),
    ("lstm_l16", "lstm_l1"),
    ("A", "C"),
    ("A", "D"),
    ("A", "B"),
    ("B", "E"),
)
QUANTILES = (0, 0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99, 0.999, 1)


def stats(values):
    unique, counts = np.unique(values, return_counts=True)
    return {
        "n": len(values),
        "mean": float(np.mean(values, dtype=np.float64)),
        "q_min": float(unique[0]),
        "q_max": float(unique[-1]),
        **{
            f"q_{q:g}": float(v)
            for q, v in zip(QUANTILES, np.quantile(values, QUANTILES))
        },
        "zero": int((values == 0).sum()),
        "one": int((values == 1).sum()),
        "distinct": len(unique),
        "tie_groups": int((counts > 1).sum()),
        "tied_rows": int(counts[counts > 1].sum()),
        "max_tie": int(counts.max()),
    }


def independent_check(y, scores):
    """Independent bin-count sweep for ranking cross-check."""
    # Search the benign order statistics directly for each distinct positive
    # score. AP takes the precision of the entire tied group at once.
    positives, mass = np.unique(scores[y == 1], return_counts=True)
    benign = np.sort(scores[y == 0])
    lower = np.searchsorted(benign, positives, side="left")
    upper = np.searchsorted(benign, positives, side="right")
    attack_at_or_above = np.cumsum(mass[::-1], dtype=np.int64)[::-1]
    selected = attack_at_or_above + (len(benign) - lower)
    ap = np.average(attack_at_or_above / selected, weights=mass)
    auc = np.average((lower + upper) / (2.0 * len(benign)), weights=mass)
    return float(auc), float(ap)


def pair_counts(y, a, b):
    # Code each paired outcome by its class and both inclusive decisions.
    cells = np.bincount(
        y.astype(np.int64) * 4 + a.astype(np.int64) * 2 + b.astype(np.int64),
        minlength=8,
    ).tolist()
    _, right_fp, left_fp, both_fp, _, right_tp, left_tp, both_tp = cells
    values = {
        "additional_detections": left_tp,
        "additional_misses": right_tp,
        "additional_false_positives": left_fp,
        "avoided_false_positives": right_fp,
        "disagreements": left_tp + right_tp + left_fp + right_fp,
        "both_detected": both_tp,
        "both_false_positive": both_fp,
    }
    if values["disagreements"] != int(np.count_nonzero(a != b)):
        raise ValueError("Paired decision mismatch")
    values["net_tp"] = values["additional_detections"] - values["additional_misses"]
    values["net_fp"] = (
        values["additional_false_positives"] - values["avoided_false_positives"]
    )
    return values


def write_csv(path, rows):
    with path.open("x", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def read_aligned(root, out):
    corpus = root / "phase_06a"
    manifest = read(verify(corpus / "evaluation_manifest.json", HELDOUT_HASH))
    frozen = read(out / "started.json")
    prediction = read(out / "predictions_manifest.json")
    verify(out / "started.json", prediction["started_sha256"])
    if (
        frozen["phase6a_manifest_sha256"] != HELDOUT_HASH
        or frozen["phase5c_manifest_sha256"] != ENSEMBLE_HASH
        or prediction["models"] != list(MODELS)
    ):
        raise ValueError("Prediction binding differs")
    source = verify(
        corpus / "evaluation/labels.parquet",
        manifest["evaluation_hashes"]["labels.parquet"],
    )
    labels = pq.read_table(source)
    ids = labels["observation_id"].combine_chunks()
    y = labels["binary_target"].to_numpy()
    family = np.array(labels["attack_family"].to_pylist(), dtype=object)
    values = {name: np.empty(ROWS, np.float32) for name in MODELS}
    cursor = 0
    for receipt in prediction["shards"]:
        check = pq.read_table(verify(out / receipt["file"], receipt["sha256"]))
        end = receipt["end"]
        if (
            cursor != receipt["start"]
            or check.num_rows != end - cursor
            or not check["observation_id"]
            .combine_chunks()
            .equals(ids.slice(cursor, end - cursor))
            or check.column_names != ["observation_id", *MODELS]
        ):
            raise ValueError("Saved prediction IDs or schema differ")
        for name in MODELS:
            values[name][cursor:end] = checked(check[name].to_numpy())
        cursor = end
    if (
        cursor != ROWS
        or prediction["rows"] != ROWS
        or np.bincount(y).tolist() != [913965, 51927]
    ):
        raise ValueError("Saved support differs")
    return frozen, prediction, ids, y, family, values


def evaluate(root, *, recompute_to=None):
    out = root / "phase_06b"
    final = recompute_to if recompute_to is not None else out / "analysis"
    partial = final.with_suffix(".partial")
    consumed = out / "consumption.json"
    if (
        final.exists()
        or partial.exists()
        or (recompute_to is None and consumed.exists())
    ):
        raise ValueError("Analysis result already exists or needs a technical resume")
    if recompute_to is not None:
        canonical = read(consumed)
        verify(
            out / "predictions_manifest.json", canonical["predictions_manifest_sha256"]
        )
        verify(out / "analysis/summary.json", canonical["analysis_sha256"])
    started = time.perf_counter()
    frozen, prediction, ids, y, family, scores = read_aligned(root, out)
    npos = int(y.sum())
    nneg = len(y) - npos
    groups = {k: family == k for k in FAMILIES}
    decisions = {}
    operating = []
    rankings = []
    family_rows = []
    distributions = []
    pairs = []
    reliability = []
    partial.mkdir()
    curve_folder = partial / "curves"
    curve_folder.mkdir()
    checks = 0
    for name, v in scores.items():
        rank = independent_ranking(y, v)
        a, b = independent_check(y, v)
        if (
            abs(rank["roc_auc"] - a) > 1e-12
            or abs(rank["average_precision"] - b) > 1e-12
        ):
            raise ValueError("Independent grouped ranking audit failed")
        checks += 2
        curve = threshold_curve(y, v)
        recall = curve["tp"] / npos
        fpr = curve["fp"] / nneg
        denom = curve["tp"] + curve["fp"]
        precision = np.divide(
            curve["tp"], denom, out=np.ones(len(denom)), where=denom != 0
        )
        if abs(float(np.trapezoid(recall, fpr)) - a) > 1e-12:
            raise ValueError("ROC curve integration audit failed")
        ap_step = float(np.sum(np.diff(recall) * precision[1:]))
        if abs(ap_step - b) > 1e-12:
            raise ValueError("PR curve integration audit failed")
        pq.write_table(
            pa.table({**curve, "recall": recall, "fpr": fpr, "precision": precision}),
            curve_folder / f"{name}.parquet",
            compression="zstd",
        )
        row = {
            "model": name,
            **rank,
            **stats(v),
            "brier": None,
            "equal_width_ece": None,
        }
        if name in BASE:
            v64 = v.astype(np.float64)
            row["brier"] = float(np.mean((v64 - y) ** 2))
            # Accumulate scalar saved values to avoid boolean mask reductions.
            grouped = [[] for _ in range(10)]
            hits_by_bin = [0] * 10
            for value, truth in zip(v.tolist(), y.tolist(), strict=True):
                k = min(int(10 * value), 9)
                grouped[k].append(value)
                hits_by_bin[k] += truth
            if sum(hits_by_bin) != npos or sum(map(len, grouped)) != len(v):
                raise ValueError("Score support disagrees with class totals")
            gap = 0.0
            for k, bucket in enumerate(grouped):
                count = len(bucket)
                pred = fsum(bucket) / count if count else None
                obs = hits_by_bin[k] / count if count else None
                if count:
                    if not k / 10 <= pred <= (k + 1) / 10 + 1e-12 or not 0 <= obs <= 1:
                        raise ValueError(
                            f"Reliability bin outside interval {name} {k} {pred} {obs}"
                        )
                    gap += count * abs(pred - obs)
                reliability.append(
                    {
                        "model": name,
                        "low": k / 10,
                        "high": (k + 1) / 10,
                        "n": count,
                        "mean_score": pred,
                        "observed_attack_fraction": obs,
                    }
                )
            row["equal_width_ece"] = gap / len(v)
        rankings.append(row)
        for group, selector in (
            ("benign", y == 0),
            ("all_attacks", y == 1),
            *groups.items(),
        ):
            distributions.append({"model": name, "group": group, **stats(v[selector])})
        for budget in BUDGETS:
            point = frozen["thresholds"][name][budget]
            threshold = np.float32(point["threshold"])
            pos = v >= threshold
            decisions[name, budget] = pos
            c = confusion_at(y, v, float(threshold))
            # Distinct integer aggregation directly from saved scores and labels.
            tn, fp, fn, tp = np.bincount(2 * y + pos, minlength=4)
            if (c.tp, c.fp, c.tn, c.fn) != (tp, fp, tn, fn):
                raise ValueError("Independent confusion count audit failed")
            checks += 1
            operating.append(
                {
                    "model": name,
                    "budget": float(budget),
                    "threshold": float(threshold),
                    "selection_n": point["selection_benign_rows"],
                    "selection_fp": point["false_positives"],
                    "selection_fpr": point["empirical_fpr"],
                    **measures(c),
                    "specificity": c.tn / nneg,
                    "budget_transferred": c.fp / nneg <= float(budget),
                }
            )
            for group, selector in groups.items():
                count = int(selector.sum())
                hits = int(np.count_nonzero(pos & selector))
                family_rows.append(
                    {
                        "model": name,
                        "budget": float(budget),
                        "family": group,
                        "support": count,
                        "detected": hits,
                        "missed": count - hits,
                        "recall": hits / count,
                    }
                )
    results = {(r["model"], r["budget"]): r for r in operating}
    for (model, budget), point in results.items():
        rows = [r for r in family_rows if r["model"] == model and r["budget"] == budget]
        if (
            sum(r["detected"] for r in rows) != point["tp"]
            or sum(r["missed"] for r in rows) != point["fn"]
        ):
            raise ValueError("Family totals differ from binary decisions")
    for a, b in PAIRS:
        for budget in BUDGETS:
            pairs.append(
                {
                    "left": a,
                    "right": b,
                    "budget": float(budget),
                    **pair_counts(y, decisions[a, budget], decisions[b, budget]),
                }
            )
            left, right = results[a, float(budget)], results[b, float(budget)]
            pair = pairs[-1]
            for key in ("tp", "fp"):
                if left[key] - right[key] != pair["net_" + key]:
                    raise ValueError(f"Paired {key} does not reconcile")
    for name, rows in (
        ("operating_points", operating),
        ("rankings", rankings),
        ("family_recall", family_rows),
        ("paired_comparisons", pairs),
        ("score_distributions", distributions),
        ("reliability", reliability),
    ):
        write_csv(partial / f"{name}.csv", rows)
    resources = []
    for n in range(1, prediction["attempts"] + 1):
        evidence = out / f"resources_{n}.json"
        if evidence.exists():
            resources.append(read(evidence))
    write_json(
        partial / "summary.json",
        {
            "scope": "February within-laboratory held-out prefix",
            "primary": ["A", 0.001],
            "reference": "rf_cpu",
            "rows": len(y),
            "benign": nneg,
            "attack": npos,
            "family_support": {k: int(mask.sum()) for k, mask in groups.items()},
            "operating_points": operating,
            "rankings": rankings,
            "family_recall": family_rows,
            "paired_comparisons": pairs,
            "score_distributions": distributions,
            "reliability": reliability,
            "independent_checks": checks,
            "resources": resources,
            "prediction_runtime": {
                k: v for k, v in prediction.items() if k != "shards"
            },
            "analysis_seconds": time.perf_counter() - started,
        },
    )
    partial.rename(final)
    if recompute_to is not None:
        print(
            f"Recomputed metrics from {len(ids):,} already consumed observations",
            flush=True,
        )
        return
    write_json(
        out / "consumption.json",
        {
            "status": "CONSUMED_ONE_TIME_FROZEN_EVALUATION",
            "acquisition": "unsw-20150217",
            "admission": "LIMITED_EVALUATION_ONLY",
            "phase6a_manifest_sha256": HELDOUT_HASH,
            "phase5c_manifest_sha256": ENSEMBLE_HASH,
            "predictions_manifest_sha256": sha(out / "predictions_manifest.json"),
            "analysis_sha256": sha(final / "summary.json"),
            "independent_metric_checks": checks,
            "prediction_join_rows": len(ids),
            "class_support": {"benign": nneg, "attack": npos},
            "independent_network_admission": "BLOCKED",
            "forbid_reselection": True,
            "scope": "February chunks 1–26 only. Previously inspected packet/annotation prefixes and truncated chunk 27 exclusion apply.",
        },
    )
    print(
        f"Consumed February evaluation: {len(ids):,} rows, {checks} independent metric checks",
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--recompute-to",
        type=Path,
        help="Recompute from sealed scores into a fresh folder",
    )
    args = parser.parse_args()
    evaluate(args.root, recompute_to=args.recompute_to)
