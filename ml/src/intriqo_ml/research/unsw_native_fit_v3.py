"""Phase 4D training and benign-only threshold selection; no diagnostic path exists here."""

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

from .dataset_qualification import read_json, stream_digest, write_json
from .gpu_monitor import GpuMonitor
from .unsw_benign_threshold import select_benign_thresholds
from .unsw_native_fit import _load, KINDS


def model_for(kind: str, spec: dict):
    if kind == "lr_cpu":
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
        return make_pipeline(StandardScaler(), LogisticRegression(C=spec["C"],
            class_weight=spec["class_weight"], solver=spec["solver"],
            max_iter=spec["max_iter"], random_state=spec["random_state"]))
    if kind == "rf_cpu":
        from sklearn.ensemble import RandomForestClassifier
        return RandomForestClassifier(**{k: spec[k] for k in ("n_estimators", "max_depth",
            "min_samples_leaf", "max_features", "class_weight", "n_jobs", "random_state")})
    if kind == "xgb_cuda":
        from xgboost import XGBClassifier
        return XGBClassifier(**{k: spec[k] for k in ("n_estimators", "max_depth",
            "learning_rate", "subsample", "colsample_bytree", "min_child_weight",
            "reg_lambda", "reg_alpha", "scale_pos_weight", "tree_method", "device",
            "eval_metric", "n_jobs", "random_state")})
    if kind == "cuml_cuda":
        from cuml.ensemble import RandomForestClassifier
        return RandomForestClassifier(**{k: spec[k] for k in ("n_estimators", "max_depth",
            "max_features", "n_bins", "output_type", "random_state")})
    raise ValueError(kind)


def scores(model, x):
    values = np.asarray(model.predict_proba(x))
    if values.shape != (len(x), 2):
        raise ValueError("invalid probability shape")
    result = np.ascontiguousarray(values[:, 1], dtype=np.float32)
    if not np.isfinite(result).all() or np.any((result < 0) | (result > 1)):
        raise ValueError("invalid probabilities")
    return result


def load_model(kind, path):
    if kind == "xgb_cuda":
        from xgboost import XGBClassifier
        model = XGBClassifier()
        # xgboost 3.1.2 + sklearn 1.9 omits the legacy classifier tag used by save/load.
        model._estimator_type = "classifier"
        model.load_model(path)
        model.set_params(device="cuda")
        return model
    if kind == "cuml_cuda":
        with path.open("rb") as source:
            return pickle.load(source)
    import joblib
    return joblib.load(path)


def fit(kind: str, protocol_path: Path, output: Path) -> dict:
    if kind not in KINDS or output.exists():
        raise ValueError("invalid model or immutable output exists")
    protocol = read_json(protocol_path)
    if protocol["status"] != "FROZEN_BEFORE_PHASE04D_MODEL_FITS_AND_DIAGNOSTIC_ACCESS":
        raise ValueError("protocol not frozen")
    root = Path(protocol["matrix_root"])
    if stream_digest(root / "matrix_manifest.json", "sha256") != protocol["matrix_manifest_sha256"]:
        raise ValueError("matrix manifest changed")
    names = tuple(protocol["ordered_features"])
    for part in ("training", "model_selection"):
        if stream_digest(root / f"{part}.parquet", "sha256") != protocol["partition_sha256"][part]:
            raise ValueError(f"{part} changed")
    x_train, y_train, train_ids, _ = _load(root / "training.parquet", names)
    x_select, y_select, ids, _ = _load(root / "model_selection.parquet", names)
    if len(y_train) != protocol["training_rows"] or dict(Counter(map(str, y_train))) != protocol["training_class_counts"]:
        raise ValueError("training support changed")
    if len(y_select) != protocol["benign_selection_rows"] or np.any(y_select != 0):
        raise ValueError("selection is not the frozen benign population")
    output.mkdir(parents=True)
    model = model_for(kind, protocol["models"][kind])
    monitor = GpuMonitor(output / "gpu_telemetry.jsonl", interval_seconds=.2) if kind.endswith("cuda") else None
    cpu_before = resource.getrusage(resource.RUSAGE_SELF)
    if monitor: monitor.start()
    try:
        started = time.perf_counter()
        model.fit(x_train, y_train)
        fit_seconds = time.perf_counter() - started
    finally:
        telemetry = monitor.stop() if monitor else None
    cpu_after = resource.getrusage(resource.RUSAGE_SELF)
    if kind == "xgb_cuda" and '"device":"cuda' not in model.get_booster().save_config():
        raise ValueError("XGBoost did not retain CUDA backend")
    suffix = ".ubj" if kind == "xgb_cuda" else ".pkl" if kind == "cuml_cuda" else ".joblib"
    artifact = output / ("model" + suffix)
    if kind == "xgb_cuda":
        model._estimator_type = "classifier"
        model.save_model(artifact)
    elif kind == "cuml_cuda":
        with artifact.open("wb") as sink: pickle.dump(model, sink, protocol=pickle.HIGHEST_PROTOCOL)
    else:
        import joblib
        joblib.dump(model, artifact)
    fixture = x_train[:128]
    before = scores(model, fixture)
    reloaded = load_model(kind, artifact)
    after = scores(reloaded, fixture)
    if not np.array_equal(before, after):
        raise ValueError("saved/reloaded fixture predictions differ")
    pq.write_table(pa.table({"observation_id": train_ids[:128], "probability_attack": after}),
        output / "reload_fixture_predictions.parquet", compression="zstd")
    started = time.perf_counter()
    selected_scores = scores(reloaded, x_select)
    select_seconds = time.perf_counter() - started
    thresholds = select_benign_thresholds(selected_scores)
    if {k: v["maximum_false_positives"] for k,v in thresholds.items()} != {
            str(x["fpr"]): x["maximum_false_positives"] for x in protocol["score_contract"]["budgets"]}:
        raise ValueError("threshold budgets changed")
    pq.write_table(pa.table({"observation_id": ids, "probability_attack": selected_scores}),
        output / "model_selection_predictions.parquet", compression="zstd")
    receipt = {"model_id": kind, "score_dtype": "float32", "thresholds": thresholds,
        "score_quantiles": {str(q): float(np.quantile(selected_scores, q)) for q in (0, .5, .9, .95, .99, .995, .999, 1)},
        "selection_predictions_sha256": stream_digest(output / "model_selection_predictions.parquet", "sha256")}
    write_json(output / "threshold_receipt.json", receipt)
    report = {"status": "PHASE04D_MODEL_FITTED_BENIGN_SELECTION_ONLY", "model_id": kind,
        "protocol_sha256": stream_digest(protocol_path, "sha256"),
        "config": protocol["models"][kind], "python": platform.python_version(), "process_id": os.getpid(),
        "training_rows": len(y_train), "training_class_counts": dict(Counter(map(str, y_train))),
        "selection_rows": len(y_select), "selection_class_counts": {"0": len(y_select)},
        "fit_wall_seconds": fit_seconds,
        "fit_process_user_cpu_seconds": cpu_after.ru_utime - cpu_before.ru_utime,
        "fit_process_system_cpu_seconds": cpu_after.ru_stime - cpu_before.ru_stime,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "gpu_telemetry": telemetry, "actual_backend": "CUDA" if kind.endswith("cuda") else "CPU",
        "model_path": str(artifact), "model_sha256": stream_digest(artifact, "sha256"),
        "model_bytes": artifact.stat().st_size,
        "reload_fixture_rows": 128, "reload_fixture_exact_float32_score_parity": True,
        "reload_fixture_score_sha256": hashlib.sha256(after.tobytes()).hexdigest(),
        "reload_fixture_predictions_sha256": stream_digest(output / "reload_fixture_predictions.parquet", "sha256"),
        "threshold_receipt_sha256": stream_digest(output / "threshold_receipt.json", "sha256"),
        "selection_predictions_sha256": receipt["selection_predictions_sha256"],
        "selection_inference_seconds": select_seconds, "selection_inference_rows_per_second": len(y_select)/select_seconds,
        "diagnostic_matrix_or_labels_accessed": False, "research_only": True}
    write_json(output / "fit_report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", choices=KINDS, required=True)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = fit(args.kind, args.protocol, args.output)
    except Exception as exc:
        if args.output.is_dir():
            write_json(args.output / "failure.json", {"model_id": args.kind, "error_type": type(exc).__name__, "error": str(exc)})
            failed = args.output.with_name(args.output.name + ".failed")
            if not failed.exists(): args.output.replace(failed)
        raise
    print(json.dumps({"model_id": args.kind, "fit_wall_seconds": report["fit_wall_seconds"], "model_sha256": report["model_sha256"]}))


if __name__ == "__main__": main()
