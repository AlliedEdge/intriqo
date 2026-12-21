"""Evaluate one frozen native model on the development diagnostic block."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import pickle
import resource
import time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_operating import confusion_at, independent_ranking, measures
from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F1_NO_IAT
from .unsw_native_fit import KINDS, _load, _scores


def evaluate(kind: str, frozen_path: Path, matrix_root: Path, output: Path) -> dict:
    if kind not in KINDS or output.exists():
        raise ValueError("unknown model or immutable output exists")
    frozen = read_json(frozen_path)
    if frozen["status"] != "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS" or set(frozen["models"]) != set(KINDS):
        raise ValueError("models and thresholds not fully frozen")
    matrix_path = matrix_root / "matrix_manifest.json"
    matrix = read_json(matrix_path)
    diagnostic = matrix_root / "development_diagnostic.parquet"
    if (stream_digest(matrix_path, "sha256") != frozen["matrix_manifest_sha256"] or
        stream_digest(diagnostic, "sha256") != frozen["diagnostic_matrix_sha256"]):
        raise ValueError("diagnostic matrix fingerprint mismatch")
    spec = frozen["models"][kind]
    report_path = Path(spec["fit_report_path"])
    artifact = Path(spec["model_path"])
    if (stream_digest(report_path, "sha256") != spec["fit_report_sha256"] or
        stream_digest(artifact, "sha256") != spec["model_sha256"]):
        raise ValueError("frozen model fingerprint mismatch")
    x, y, ids, families = _load(diagnostic, F1_NO_IAT)
    if len(set(y)) != 2:
        raise ValueError("diagnostic partition lacks both classes")
    output.mkdir(parents=True)
    with artifact.open("rb") as source:
        model = pickle.load(source)
    _scores(model, x[:min(128, len(x))])
    started = time.perf_counter()
    scores = _scores(model, x)
    inference_seconds = time.perf_counter() - started
    rankings = independent_ranking(y, scores)
    points = {}
    for cap, threshold in spec["thresholds_by_selection_fpr_cap"].items():
        points[cap] = {"threshold": threshold, **measures(confusion_at(y, scores, threshold)),
                       "selection_fpr_cap": float(cap), "diagnostic_threshold_reselected": False}
    primary = points["0.01"]
    family = {}
    family_values = np.asarray(families, dtype=object)
    for name in sorted({str(value) for value in families if value is not None}):
        mask = (y == 1) & (family_values == name)
        support = int(mask.sum())
        detected = int(np.count_nonzero(scores[mask] >= primary["threshold"]))
        family[name] = {"support": support, "detected": detected,
                        "recall": detected / support,
                        "low_support_under_30": support < 30}
    pq.write_table(pa.table({"observation_id": ids,
        "binary_target": y.astype(np.int8), "attack_family": families,
        "probability_attack": scores,
        "prediction_at_frozen_1pct_threshold": scores >= primary["threshold"]}),
        output / "diagnostic_predictions.parquet", compression="zstd")
    result = {"status": "WITHIN_ACQUISITION_DEVELOPMENT_DIAGNOSTIC_ONLY",
        "model_id": kind, "frozen_manifest_sha256": stream_digest(frozen_path, "sha256"),
        "rows": len(y), "class_counts": dict(Counter(map(int, y))),
        "ranking": {"roc_auc": rankings["roc_auc"],
                    "independent_tie_aware_average_precision": rankings["average_precision"]},
        "diagnostic_points_at_frozen_selection_thresholds": points,
        "primary_selection_fpr_cap": 0.01,
        "per_attack_family_recall": family,
        "inference_seconds": inference_seconds,
        "inference_rows_per_second": len(y) / inference_seconds,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "model_bytes": artifact.stat().st_size,
        "prediction_sha256": stream_digest(output / "diagnostic_predictions.parquet", "sha256"),
        "independent_network_evaluation": False,
        "research_only": True}
    write_json(output / "evaluation_report.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=KINDS, required=True)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--matrix-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.kind, args.frozen, args.matrix_root, args.output)
    print(json.dumps({"model_id": result["model_id"],
        "rows": result["rows"], "primary": result["diagnostic_points_at_frozen_selection_thresholds"]["0.01"]}, sort_keys=True))


if __name__ == "__main__":
    main()
