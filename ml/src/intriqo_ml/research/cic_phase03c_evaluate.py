"""Evaluate frozen CIC models once on prepared Friday; never choose thresholds."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_operating import confusion_at, independent_ranking, measures
from .cic_phase03b_analysis import score_profile
from .cic_train import _load_day
from .dataset_qualification import read_json, stream_digest, write_json


def evaluate_scores(y: np.ndarray, scores: np.ndarray, threshold: float,
                    budget: float | None) -> dict[str, Any]:
    """Independent ranking/probability metrics at one predeclared threshold."""
    if not 0 <= threshold <= 1 or not np.isfinite(scores).all():
        raise ValueError("invalid frozen threshold or probabilities")
    if np.min(scores) < 0 or np.max(scores) > 1:
        raise ValueError("scores outside probability range")
    counts = measures(confusion_at(y, scores, threshold))
    ranking = independent_ranking(y, scores)
    profile = score_profile(y, scores)
    return {"threshold": threshold, "equality_predicts_attack": True,
        "tn": counts["tn"], "fp": counts["fp"], "fn": counts["fn"],
        "tp": counts["tp"], "accuracy": counts["accuracy"],
        "balanced_accuracy": counts["balanced_accuracy"],
        "precision": counts["precision"], "recall": counts["recall"],
        "binary_f1": counts["f1"], "macro_f1": counts["macro_f1"],
        "mcc": counts["mcc"], "roc_auc": ranking["roc_auc"],
        "independent_tie_aware_average_precision": ranking["average_precision"],
        "fpr": counts["fpr"], "fnr": counts["fnr"],
        "brier": profile["brier"],
        "ece_15_equal_width": profile["ece_15_equal_width"],
        "false_alerts_per_10000_benign": counts["false_alarms_per_10000_benign"],
        "attacks_detected_per_10000_attacks": counts["attacks_detected_per_10000_attacks"],
        "development_fpr_budget": budget,
        "friday_budget_met": counts["fpr"] <= budget if budget is not None else None,
        "reliability_bins": profile["reliability_bins"],
        "brier_binned_decomposition": profile["brier_binned_decomposition"]}


def run(frozen_path: Path, prepared: Path, duplicate_audit: Path,
        source_receipt: Path, output: Path) -> dict[str, Any]:
    if output.exists():
        raise FileExistsError(output)
    frozen = read_json(frozen_path)
    audit = read_json(duplicate_audit)
    source = read_json(source_receipt)
    prep = read_json(prepared / "preparation_manifest.json")
    if (audit["status"] != "PASS" or source["status"] != "LOCAL_ARCHIVE_BYTE_PARITY"
            or prep["days"]["friday"]["source_sha256"] != source["source_sha256"]
            or audit["friday_preparation_manifest_sha256"] != stream_digest(prepared / "preparation_manifest.json", "sha256")):
        raise ValueError("Friday source/preparation/duplicate gate failed")
    if (frozen["models"][0]["model_id"] != "rf200_b0"
            or frozen["models"][0]["threshold"] != 0.008225029334425926):
        raise ValueError("primary frozen model or threshold changed")
    label_table = pq.read_table(prepared / "friday/labels.parquet",
        columns=["observation_id", "binary_target", "source_label"])
    ids = label_table["observation_id"].to_pylist()
    y = label_table["binary_target"].to_numpy(zero_copy_only=False).astype(np.int8)
    subtypes = np.asarray(label_table["source_label"].to_pylist())
    if len(np.unique(y)) != 2 or len(y) != prep["days"]["friday"]["eligible_rows"]:
        raise ValueError("Friday binary support or row count failed")
    output.mkdir(parents=True)
    summary: dict[str, Any] = {"status": "RESEARCH_BENCHMARK_ONLY",
        "friday_state_after_run": "CONSUMED_HELD_OUT_DAY_TEST",
        "frozen_evaluation_manifest_sha256": stream_digest(frozen_path, "sha256"),
        "friday_preparation_manifest_sha256": stream_digest(prepared / "preparation_manifest.json", "sha256"),
        "friday_source_sha256": source["source_sha256"],
        "eligible_rows": len(y),
        "class_counts": {str(label): int(np.count_nonzero(y == label)) for label in (0, 1)},
        "models": {}, "strict_comparison": None}
    for spec in frozen["models"]:
        model_id = spec["model_id"]
        artifact = Path(spec["artifact_path"])
        if stream_digest(artifact, "sha256") != spec["artifact_sha256"]:
            raise ValueError(f"model artifact changed: {model_id}")
        if stream_digest(Path(spec["artifact_manifest_path"]), "sha256") != spec["artifact_manifest_sha256"]:
            raise ValueError(f"model manifest changed: {model_id}")
        x, truth, aligned_ids = _load_day(prepared / "friday", tuple(spec["ordered_feature_names"]), None)
        if aligned_ids != ids or not np.array_equal(truth, y):
            raise ValueError(f"Friday feature/label alignment failed: {model_id}")
        model = joblib.load(artifact)
        model.predict_proba(x[:min(1024, len(x))])
        started = time.perf_counter()
        scores = model.predict_proba(x)[:, 1].astype(np.float32)
        seconds = time.perf_counter() - started
        result = evaluate_scores(y, scores, float(spec["threshold"]), spec["development_budget"])
        result.update({"model_id": model_id, "role": spec["role"],
            "feature_contract": spec["feature_contract"],
            "model_artifact_sha256_verified": spec["artifact_sha256"],
            "threshold_provenance": spec["threshold_provenance"],
            "inference_wall_seconds": seconds,
            "inference_rows_per_second": len(y) / seconds})
        result["per_attack_subtype"] = {}
        for subtype in sorted(set(subtypes)):
            mask = subtypes == subtype
            if not np.any(y[mask] == 1):
                continue
            hits = int(np.count_nonzero(scores[mask] >= spec["threshold"]))
            result["per_attack_subtype"][subtype] = {"attack_rows": int(np.sum(mask)),
                "detected": hits, "recall": hits / int(np.sum(mask))}
        directory = output / model_id
        directory.mkdir()
        table = pa.table({"observation_id": ids, "truth": y,
            "source_label": subtypes.tolist(), "raw_attack_probability": scores,
            "prediction_at_frozen_threshold": (scores >= spec["threshold"]).astype(np.int8)})
        temp = directory / "friday_predictions.parquet.partial"
        pq.write_table(table, temp, compression="zstd")
        temp.replace(directory / "friday_predictions.parquet")
        result["predictions_sha256"] = stream_digest(directory / "friday_predictions.parquet", "sha256")
        if model_id == frozen["additional_strict_comparison"]["model_id"]:
            strict = frozen["additional_strict_comparison"]
            strict_result = evaluate_scores(y, scores, strict["threshold"], strict["development_budget"])
            strict_result.update({"model_id": model_id,
                "threshold_provenance": strict["threshold_provenance"],
                "same_predictions_sha256": result["predictions_sha256"]})
            write_json(directory / "strict_budget_metrics.json", strict_result)
            summary["strict_comparison"] = strict_result
        write_json(directory / "friday_metrics.json", result)
        summary["models"][model_id] = result
        write_json(output / "evaluation_summary.json", summary)
        del x, model, scores
    write_json(output / "friday_consumed.json", {"status": "CONSUMED_HELD_OUT_DAY_TEST",
        "frozen_evaluation_manifest_sha256": summary["frozen_evaluation_manifest_sha256"],
        "evaluation_summary_sha256": stream_digest(output / "evaluation_summary.json", "sha256"),
        "no_friday_threshold_selection": True,
        "no_friday_model_fitting": True})
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", required=True, type=Path)
    parser.add_argument("--prepared", required=True, type=Path)
    parser.add_argument("--duplicate-audit", required=True, type=Path)
    parser.add_argument("--source-receipt", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    run(args.frozen, args.prepared, args.duplicate_audit, args.source_receipt, args.output)


if __name__ == "__main__":
    main()
