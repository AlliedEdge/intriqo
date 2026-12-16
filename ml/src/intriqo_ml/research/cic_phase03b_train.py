"""Run one frozen Phase 3B RF/XGBoost candidate per isolated process."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import resource
import subprocess
import threading
import time
from typing import Any

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier

from .benchmark_operating import independent_ranking, operating_points, save_curve
from .cic_benchmark import feature_columns
from .cic_train import _gpu_memory_sampler, _load_day, metrics
from .dataset_qualification import read_json, stream_digest, write_json

LOG = logging.getLogger(__name__)


def _gpu_util_sampler(stop: threading.Event, samples: list[dict[str, int]]) -> None:
    while not stop.is_set():
        try:
            result = subprocess.run(["nvidia-smi",
                "--query-gpu=utilization.gpu,memory.used",
                "--format=csv,noheader,nounits"], capture_output=True, text=True,
                timeout=3, check=False)
            if result.returncode == 0:
                first = result.stdout.splitlines()[0]
                utilization, memory = (int(piece.strip()) for piece in first.split(",")[:2])
                samples.append({"utilization_percent": utilization,
                    "gpu_memory_used_mib": memory})
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            pass
        stop.wait(0.5)


def _candidate(config: dict[str, Any], candidate_id: str) -> dict[str, Any]:
    candidates = config["candidates"]
    if len(candidates) != config["full_fit_count"] or len(candidates) > config["max_additional_full_fits"]:
        raise ValueError("frozen fit budget differs")
    if len({c["id"] for c in candidates}) != len(candidates):
        raise ValueError("duplicate candidate id")
    return next(c for c in candidates if c["id"] == candidate_id)


def run_candidate(*, candidates_path: Path, prepared: Path, output: Path,
                  candidate_id: str, smoke: bool = False) -> dict[str, Any]:
    if output.exists():
        raise FileExistsError(output)
    plan = read_json(candidates_path)
    candidate = _candidate(plan, candidate_id)
    base = read_json(Path(plan["source_contract"]))
    manifest = read_json(prepared / "preparation_manifest.json")
    if (plan["train_days"] != base["partitions"]["train"]
            or [plan["development_validation_day"]] != base["partitions"]["validation"]
            or plan["sealed_test_day"] not in base["partitions"]["sealed_test"]):
        raise ValueError("candidate group boundaries differ from frozen benchmark")
    features = feature_columns(base, candidate["features"])
    limit = base["training"]["smoke_rows_per_day"] if smoke else None
    train_parts = [_load_day(prepared / day, features, limit) for day in plan["train_days"]]
    validation = _load_day(prepared / plan["development_validation_day"], features, limit)
    X_train = np.concatenate([part[0] for part in train_parts])
    y_train = np.concatenate([part[1] for part in train_parts])
    X_val, y_val, ids = validation
    if len(np.unique(y_train)) != 2 or len(np.unique(y_val)) != 2:
        raise ValueError("candidate lacks binary support")
    parameters = dict(candidate["parameters"])
    if parameters.get("scale_pos_weight") == "train_neg_to_pos":
        parameters["scale_pos_weight"] = float(np.count_nonzero(y_train == 0) / np.count_nonzero(y_train == 1))
    parameters["random_state"] = plan["seed"]
    if candidate["family"] == "random_forest":
        model = RandomForestClassifier(**parameters)
    elif candidate["family"] == "xgboost":
        parameters.update({"objective": "binary:logistic", "eval_metric": "logloss"})
        model = XGBClassifier(**parameters)
    else:
        raise ValueError("unknown candidate family")
    output.mkdir(parents=True)
    stop = threading.Event()
    gpu_samples: list[int] = []
    gpu_device_samples: list[dict[str, int]] = []
    monitor = threading.Thread(target=_gpu_memory_sampler, args=(stop, gpu_samples), daemon=True)
    device_monitor = threading.Thread(target=_gpu_util_sampler,
        args=(stop, gpu_device_samples), daemon=True)
    if candidate["family"] == "xgboost":
        monitor.start()
        device_monitor.start()
    started = time.perf_counter()
    try:
        if candidate["family"] == "xgboost":
            model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
        else:
            model.fit(X_train, y_train)
    finally:
        if candidate["family"] == "xgboost":
            stop.set()
            monitor.join(timeout=5)
            device_monitor.join(timeout=5)
    fit_seconds = time.perf_counter() - started
    prediction_started = time.perf_counter()
    score = model.predict_proba(X_val)[:, 1].astype(np.float32)
    inference_seconds = time.perf_counter() - prediction_started
    if not np.isfinite(score).all():
        raise ValueError("nonfinite candidate scores")
    points, curve = operating_points(y_val, score, tuple(plan["fpr_budgets"]))
    ranking = independent_ranking(y_val, score)
    if abs(ranking["roc_auc"] - metrics(y_val, score)["roc_auc"]) > 1e-10:
        raise ValueError("ROC audit differs")
    save_curve(str(output / "threshold_curve.parquet"), curve)
    predictions = pa.table({"observation_id": ids, "truth": y_val,
        "raw_attack_probability": score, "prediction_at_0_5": (score >= 0.5).astype(np.int8)})
    temporary = output / "validation_predictions.parquet.partial"
    pq.write_table(predictions, temporary, compression="zstd")
    temporary.replace(output / "validation_predictions.parquet")
    artifact = output / "model.joblib"
    temporary = output / "model.joblib.partial"
    joblib.dump(model, temporary, compress=3)
    temporary.replace(artifact)
    reloaded = joblib.load(artifact)
    if not np.allclose(reloaded.predict_proba(X_val[:64])[:, 1], score[:64], atol=1e-7):
        raise ValueError("candidate reload prediction mismatch")
    rf_stats = ({"tree_count": len(model.estimators_),
        "node_count_total": int(sum(tree.tree_.node_count for tree in model.estimators_)),
        "max_fitted_depth": int(max(tree.tree_.max_depth for tree in model.estimators_))}
        if candidate["family"] == "random_forest" else None)
    result = {"status": "RESEARCH_BENCHMARK_ONLY", "candidate_id": candidate_id,
        "family": candidate["family"], "feature_family": candidate["features"],
        "feature_names": list(features), "feature_contract": f"cic_benchmark.v1:{candidate['features']}",
        "label_mapping": base["label_mapping_version"],
        "training_configuration": parameters, "frozen_candidate_sha256": stream_digest(candidates_path, "sha256"),
        "prepared_manifest_sha256": stream_digest(prepared / "preparation_manifest.json", "sha256"),
        "training_days": plan["train_days"], "validation_day": plan["development_validation_day"],
        "sealed_test_day": plan["sealed_test_day"], "smoke": smoke,
        "train_rows": len(y_train), "validation_rows": len(y_val),
        "train_class_counts": {str(k): int(np.count_nonzero(y_train == k)) for k in (0, 1)},
        "validation_class_counts": {str(k): int(np.count_nonzero(y_val == k)) for k in (0, 1)},
        "fit_wall_seconds": fit_seconds,
        "inference_rows_per_second": len(y_val) / inference_seconds,
        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "sampled_peak_gpu_memory_mib": max(gpu_samples) if gpu_samples else None,
        "sampled_peak_device_vram_used_mib": max((s["gpu_memory_used_mib"] for s in gpu_device_samples), default=None),
        "sampled_peak_gpu_utilization_percent": max((s["utilization_percent"] for s in gpu_device_samples), default=None),
        "sampled_mean_gpu_utilization_percent": (float(np.mean([s["utilization_percent"] for s in gpu_device_samples]))
            if gpu_device_samples else None),
        "backend": "CUDA" if candidate["family"] == "xgboost" else "CPU",
        "best_iteration": int(model.best_iteration) if candidate["family"] == "xgboost" else None,
        "rf_structure": rf_stats,
        "artifact_sha256": stream_digest(artifact, "sha256"), "artifact_bytes": artifact.stat().st_size,
        "prediction_sha256": stream_digest(output / "validation_predictions.parquet", "sha256"),
        "threshold_curve_sha256": stream_digest(output / "threshold_curve.parquet", "sha256"),
        "reload_prediction_parity": "PASS",
        "raw_probabilities_uncalibrated": True,
        "validation_metrics_at_0_5": metrics(y_val, score),
        "independent_ranking": ranking, "development_operating_points": points}
    write_json(output / "candidate_manifest.json", result)
    LOG.info(json.dumps({"event": "candidate_complete", "id": candidate_id,
        "fit_seconds": fit_seconds, "recall_fpr_0_01": points["fpr_at_most_0.01"]["recall"]}, sort_keys=True))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidates", type=Path, default=Path("configs/research/cic_phase03b_candidates.json"))
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--candidate-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run_candidate(candidates_path=args.candidates, prepared=args.prepared,
        output=args.output, candidate_id=args.candidate_id, smoke=args.smoke)


if __name__ == "__main__":
    main()
