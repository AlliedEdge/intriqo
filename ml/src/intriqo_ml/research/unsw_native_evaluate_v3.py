"""One-time Phase 4D diagnostic evaluation after complete model freeze."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import resource
import time
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_operating import confusion_at, independent_ranking, measures
from .dataset_qualification import read_json, stream_digest, write_json
from .unsw_native_fit import KINDS, _load
from .unsw_native_fit_v3 import load_model, scores


def diagnostic_measures(y, scores_float32, threshold):
    values = scores_float32
    if values.dtype != np.float32 or float(np.float32(threshold)) != threshold:
        raise ValueError("serving dtype changed")
    counts = confusion_at(y, values, threshold)
    result = measures(counts)
    npos, nneg = counts.tp + counts.fn, counts.tn + counts.fp
    result["confusion_matrix_tn_fp_fn_tp"] = [counts.tn, counts.fp, counts.fn, counts.tp]
    if not npos:
        for key in ("recall", "fnr", "f1", "macro_f1", "balanced_accuracy", "mcc",
                    "attacks_detected_per_10000_attacks", "precision"):
            result[key] = None
        result["attack_metrics_undefined_reason"] = "zero positive diagnostic observations"
    if not nneg:
        result["fpr"] = None
        result["false_alarms_per_10000_benign"] = None
    result["brier_score"] = float(np.mean((values.astype(np.float64) - y.astype(np.float64))**2))
    return result


def evaluate(kind: str, frozen_path: Path, output: Path) -> dict:
    if kind not in KINDS or output.exists(): raise ValueError("invalid model or immutable output exists")
    frozen = read_json(frozen_path)
    if frozen["status"] != "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS" or set(frozen["models"]) != set(KINDS):
        raise ValueError("incomplete freeze")
    protocol_path = Path(frozen["protocol_path"])
    if stream_digest(protocol_path, "sha256") != frozen["protocol_sha256"]: raise ValueError("protocol changed")
    protocol = read_json(protocol_path)
    root = Path(protocol["matrix_root"])
    diagnostic = root / "development_diagnostic.parquet"
    if (stream_digest(root / "matrix_manifest.json", "sha256") != frozen["matrix_manifest_sha256"]
        or stream_digest(diagnostic, "sha256") != frozen["diagnostic_matrix_sha256"]):
        raise ValueError("diagnostic matrix changed")
    spec = frozen["models"][kind]
    artifact = Path(spec["model_path"])
    if (stream_digest(artifact, "sha256") != spec["model_sha256"]
        or stream_digest(Path(spec["fit_report_path"]), "sha256") != spec["fit_report_sha256"]
        or stream_digest(Path(spec["threshold_receipt_path"]), "sha256") != spec["threshold_receipt_sha256"]):
        raise ValueError("frozen model changed")
    x, y, ids, families = _load(diagnostic, tuple(frozen["ordered_features"]))
    if len(y) != protocol["diagnostic_rows_sealed"]: raise ValueError("diagnostic row count changed")
    output.mkdir(parents=True)
    model = load_model(kind, artifact)
    # Saved fixture is validated during fit and freeze; score only the diagnostic here.
    started = time.perf_counter()
    values = scores(model, x)
    inference_seconds = time.perf_counter() - started
    ranking = independent_ranking(y, values)
    family_values = np.asarray(families, dtype=object)
    family_support = {str(f): int(np.count_nonzero((y == 1) & (family_values == f)))
        for f in sorted({f for f in families if f is not None})}
    points = {}
    for cap, receipt in spec["thresholds"].items():
        threshold = receipt["threshold"]
        point = diagnostic_measures(y, values, threshold)
        point.update({"threshold": threshold, "selection_fpr_cap": float(cap),
            "selection_false_positives": receipt["false_positives"],
            "selection_empirical_fpr": receipt["empirical_fpr"],
            "fpr_budget_transferred": point["fpr"] is not None and point["fpr"] <= float(cap),
            "diagnostic_threshold_reselected": False})
        point["per_family_attack_recall"] = {}
        for family, support in family_support.items():
            mask = (y == 1) & (family_values == family)
            detected = int(np.count_nonzero(values[mask] >= np.float32(threshold)))
            point["per_family_attack_recall"][family] = {"support": support,
                "detected": detected, "recall": detected/support if support else None,
                "low_support_under_30": support < 30}
        points[cap] = point
    pq.write_table(pa.table({"observation_id": ids, "binary_target": y.astype(np.int8),
        "attack_family": families, "probability_attack": values,
        **{f"prediction_at_{cap.replace('.', '_')}_fpr_cap": values >= np.float32(spec["thresholds"][cap]["threshold"])
            for cap in spec["thresholds"]}}), output / "diagnostic_predictions.parquet", compression="zstd")
    report = {"status": "WITHIN_ACQUISITION_DEVELOPMENT_DIAGNOSTIC_ONLY", "model_id": kind,
        "frozen_manifest_sha256": stream_digest(frozen_path, "sha256"), "rows": len(y),
        "class_counts": dict(Counter(map(str, y))), "family_attack_support": family_support,
        "ranking": {"roc_auc": ranking["roc_auc"],
            "independent_tie_aware_average_precision": ranking["average_precision"]},
        "diagnostic_points_at_frozen_selection_thresholds": points,
        "inference_seconds": inference_seconds, "inference_rows_per_second": len(y)/inference_seconds,
        "inference_milliseconds_per_observation": 1000*inference_seconds/len(y),
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "prediction_sha256": stream_digest(output / "diagnostic_predictions.parquet", "sha256"),
        "diagnostic_consumed_for_future_model_selection": True,
        "independent_network_evaluation": False, "research_only": True}
    write_json(output / "evaluation_report.json", report)
    return report


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--kind", choices=KINDS, required=True)
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    report = evaluate(a.kind, a.frozen, a.output)
    print(json.dumps({"model_id": a.kind, "class_counts": report["class_counts"],
        "ranking": report["ranking"]}))


if __name__ == "__main__": main()
