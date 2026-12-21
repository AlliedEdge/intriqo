"""Fit one native binary model using training and model-selection blocks only."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import pickle
import platform
import resource
import time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .benchmark_operating import independent_ranking, operating_points
from .dataset_qualification import read_json, stream_digest, write_json
from .gpu_monitor import GpuMonitor
from .native_v1_audit import F1_NO_IAT

KINDS = ("lr_cpu", "rf_cpu", "xgb_cuda", "cuml_cuda")


def _load(path: Path, names: tuple[str, ...]):
    table = pq.read_table(path)
    if tuple(table.column_names[1:-2]) != names:
        raise ValueError("feature order changed")
    x = np.ascontiguousarray(np.column_stack(
        [table[name].to_numpy(zero_copy_only=False) for name in names]), dtype=np.float32)
    y = table["binary_target"].to_numpy(zero_copy_only=False).astype(np.int32)
    ids = table["observation_id"].to_pylist()
    family = table["attack_family"].to_pylist()
    if not np.isfinite(x).all() or not np.isin(y, (0, 1)).all():
        raise ValueError("invalid research matrix or targets")
    return x, y, ids, family


def _model(kind: str):
    if kind == "lr_cpu":
        import sklearn
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
        return (make_pipeline(StandardScaler(), LogisticRegression(
            C=1.0, class_weight="balanced", max_iter=500, random_state=41)),
            f"scikit-learn {sklearn.__version__}", {"C": 1.0, "max_iter": 500,
                "class_weight": "balanced"})
    if kind == "rf_cpu":
        import sklearn
        from sklearn.ensemble import RandomForestClassifier
        return (RandomForestClassifier(n_estimators=200, max_depth=14,
            min_samples_leaf=2, max_features="sqrt", class_weight="balanced_subsample",
            n_jobs=4, random_state=41), f"scikit-learn {sklearn.__version__}",
            {"n_estimators": 200, "max_depth": 14, "min_samples_leaf": 2,
             "max_features": "sqrt", "class_weight": "balanced_subsample"})
    if kind == "xgb_cuda":
        import xgboost
        return (xgboost.XGBClassifier(n_estimators=400, max_depth=8,
            learning_rate=.08, subsample=.8, colsample_bytree=.9,
            min_child_weight=5, reg_lambda=5, tree_method="hist", device="cuda",
            eval_metric="aucpr", early_stopping_rounds=30, random_state=41,
            n_jobs=4), f"XGBoost {xgboost.__version__}",
            {"n_estimators_max": 400, "max_depth": 8, "learning_rate": .08,
             "min_child_weight": 5, "reg_lambda": 5, "early_stopping_rounds": 30,
             "device": "cuda", "tree_method": "hist"})
    if kind == "cuml_cuda":
        import cuml
        from cuml.ensemble import RandomForestClassifier
        return (RandomForestClassifier(n_estimators=200, max_depth=14,
            max_features=1.0, n_bins=64, random_state=41, output_type="numpy"),
            f"cuML {cuml.__version__}", {"n_estimators": 200, "max_depth": 14,
                "max_features": 1.0, "n_bins": 64,
                "algorithm_difference": "cuML histogram forest, not scikit-learn RF"})
    raise ValueError(kind)


def _scores(model, x: np.ndarray) -> np.ndarray:
    values = np.asarray(model.predict_proba(x))
    if values.shape != (len(x), 2):
        raise ValueError("invalid probability shape")
    scores = values[:, 1].astype(np.float64)
    if not np.isfinite(scores).all() or np.any((scores < 0) | (scores > 1)):
        raise ValueError("invalid probabilities")
    return scores


def fit(kind: str, matrix_root: Path, output: Path) -> dict:
    if kind not in KINDS or output.exists():
        raise ValueError("unknown model or immutable output exists")
    matrix = read_json(matrix_root / "matrix_manifest.json")
    if (matrix["status"] != "FROZEN_F1_NO_IAT_PARTITION_MATRICES" or
            tuple(matrix["ordered_features"]) != F1_NO_IAT):
        raise ValueError("unqualified matrix manifest")
    for part in ("training", "model_selection"):
        if stream_digest(matrix_root / f"{part}.parquet", "sha256") != matrix["files"][part]["sha256"]:
            raise ValueError(f"{part} matrix changed")
    x_train, y_train, _, _ = _load(matrix_root / "training.parquet", F1_NO_IAT)
    x_select, y_select, ids, families = _load(matrix_root / "model_selection.parquet", F1_NO_IAT)
    if len(set(y_train)) != 2 or len(set(y_select)) != 2:
        raise ValueError("training and model-selection both require two classes")
    output.mkdir(parents=True)
    model, implementation, config = _model(kind)
    monitor = GpuMonitor(output / "gpu_telemetry.jsonl", interval_seconds=.2) if kind.endswith("cuda") else None
    cpu_before = resource.getrusage(resource.RUSAGE_SELF)
    if monitor: monitor.start()
    try:
        started = time.perf_counter()
        if kind == "xgb_cuda":
            model.fit(x_train, y_train, eval_set=[(x_select, y_select)], verbose=False)
        else:
            model.fit(x_train, y_train)
        fit_seconds = time.perf_counter() - started
    finally:
        telemetry = monitor.stop() if monitor else None
    cpu_after = resource.getrusage(resource.RUSAGE_SELF)
    if kind == "xgb_cuda" and '"device":"cuda' not in model.get_booster().save_config():
        raise ValueError("XGBoost did not retain CUDA device configuration")
    artifact = output / "model.pkl"
    with artifact.open("wb") as sink:
        pickle.dump(model, sink, protocol=pickle.HIGHEST_PROTOCOL)
    fixture = x_select[:min(128, len(x_select))]
    before = _scores(model, fixture)
    with artifact.open("rb") as source:
        reloaded = pickle.load(source)
    after = _scores(reloaded, fixture)
    if not np.array_equal(before, after):
        raise ValueError("saved/reloaded model fixture predictions differ")
    pq.write_table(pa.table({"observation_id": ids[:len(fixture)],
        "probability_attack": after}), output / "reload_fixture_predictions.parquet",
        compression="zstd")
    started = time.perf_counter()
    scores = _scores(reloaded, x_select)
    inference_seconds = time.perf_counter() - started
    points, _ = operating_points(y_select, scores, (0.001, 0.005, 0.01))
    ranking = independent_ranking(y_select, scores)
    pred = pa.table({"observation_id": ids, "binary_target": y_select.astype(np.int8),
        "attack_family": families, "probability_attack": scores})
    pq.write_table(pred, output / "model_selection_predictions.parquet", compression="zstd")
    result = {"status": "NATIVE_MODEL_FITTED_SELECTION_ONLY",
        "model_id": kind, "implementation": implementation,
        "python": platform.python_version(), "process_id": os.getpid(),
        "config": config, "feature_contract": "flow_features.v1/F1-no-IAT",
        "ordered_features": F1_NO_IAT, "matrix_manifest_sha256":
            stream_digest(matrix_root / "matrix_manifest.json", "sha256"),
        "training_rows": len(y_train), "selection_rows": len(y_select),
        "training_class_counts": dict(Counter(map(int, y_train))),
        "selection_class_counts": dict(Counter(map(int, y_select))),
        "fit_wall_seconds": fit_seconds,
        "fit_process_user_cpu_seconds": cpu_after.ru_utime - cpu_before.ru_utime,
        "fit_process_system_cpu_seconds": cpu_after.ru_stime - cpu_before.ru_stime,
        "inference_selection_seconds": inference_seconds,
        "inference_selection_rows_per_second": len(y_select) / inference_seconds,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "gpu_telemetry": telemetry,
        "model_path": str(artifact), "model_sha256": stream_digest(artifact, "sha256"),
        "model_bytes": artifact.stat().st_size,
        "reload_fixture_rows": len(fixture),
        "reload_fixture_exact_probability_parity": True,
        "reload_fixture_probability_sha256": hashlib.sha256(after.tobytes()).hexdigest(),
        "reload_fixture_predictions_sha256": stream_digest(
            output / "reload_fixture_predictions.parquet", "sha256"),
        "selection_ranking": ranking, "selection_operating_points": points,
        "primary_threshold": points["fpr_at_most_0.01"]["threshold"],
        "selection_predictions_sha256": stream_digest(
            output / "model_selection_predictions.parquet", "sha256"),
        "diagnostic_matrix_or_labels_accessed": False,
        "research_only": True}
    if kind == "xgb_cuda":
        result["best_iteration"] = int(model.best_iteration)
    write_json(output / "fit_report.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=KINDS, required=True)
    parser.add_argument("--matrix-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = fit(args.kind, args.matrix_root, args.output)
    except Exception as exc:
        if args.output.is_dir():
            write_json(args.output / "failure.json", {"status": "FIT_FAILED_PRESERVED",
                "model_id": args.kind, "error_type": type(exc).__name__, "error": str(exc)})
            failed = args.output.with_name(args.output.name + ".failed")
            if not failed.exists():
                args.output.replace(failed)
        raise
    print(json.dumps({"model_id": result["model_id"],
        "fit_wall_seconds": result["fit_wall_seconds"],
        "primary_threshold": result["primary_threshold"]}, sort_keys=True))


if __name__ == "__main__":
    main()
