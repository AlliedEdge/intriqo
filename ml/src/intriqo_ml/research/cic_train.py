"""Train isolated corrected-CIC binary benchmark baselines on frozen day groups."""

from __future__ import annotations

import argparse
import hashlib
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
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score,
    balanced_accuracy_score, brier_score_loss, confusion_matrix, f1_score,
    matthews_corrcoef, precision_score, recall_score, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from .cic_benchmark import feature_columns
from .dataset_qualification import read_json, stream_digest, write_json

LOG = logging.getLogger(__name__)


def _average_precision(y: np.ndarray, score: np.ndarray) -> float | None:
    """Noninterpolated AP with all equal scores evaluated at one threshold."""
    positives = int(np.count_nonzero(y == 1))
    if positives == 0 or positives == len(y):
        return None
    # Materialise the descending sort key; this also keeps the caller's score
    # buffer untouched across NumPy versions and array ownership modes.
    descending = np.negative(score, out=np.empty(len(score), dtype=np.float64))
    order = np.argsort(descending, kind="stable")
    sorted_score = score[order]
    sorted_y = y[order]
    ends = np.r_[np.flatnonzero(np.diff(sorted_score) != 0), len(y) - 1]
    tp = np.cumsum(sorted_y == 1)[ends]
    precision = tp / (ends + 1)
    new_positives = np.diff(np.r_[0, tp])
    return float(np.sum(precision * new_positives) / positives)


def metrics(y: np.ndarray, probability: np.ndarray) -> dict[str, Any]:
    if len(y) != len(probability) or not np.isfinite(probability).all():
        raise ValueError("invalid validation probabilities")
    predicted = (probability >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    both = len(np.unique(y)) == 2
    return {"accuracy": accuracy_score(y, predicted),
        "balanced_accuracy": balanced_accuracy_score(y, predicted) if both else None,
        "precision": precision_score(y, predicted, zero_division=0),
        "recall": recall_score(y, predicted, zero_division=0),
        "binary_f1": f1_score(y, predicted, zero_division=0),
        "macro_f1": f1_score(y, predicted, average="macro", zero_division=0),
        "mcc": matthews_corrcoef(y, predicted),
        "roc_auc": roc_auc_score(y, probability) if both else None,
        "average_precision": _average_precision(y, probability) if both else None,
        "average_precision_definition": "tie-aware noninterpolated average precision: sum of precision at each distinct score weighted by new positive recall; null if one class",
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "false_negative_rate": fn / (fn + tp) if fn + tp else None,
        "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
        "brier_score": brier_score_loss(y, probability),
        "validation_rows": len(y), "validation_attack_prevalence": float(np.mean(y))}


def _load_day(day_dir: Path, features: tuple[str, ...], limit: int | None) -> tuple[np.ndarray, np.ndarray, list[str]]:
    table = pq.read_table(day_dir / "features.parquet", columns=["observation_id", *features])
    labels = pq.read_table(day_dir / "labels.parquet", columns=["observation_id", "binary_target"])
    if table.num_rows != labels.num_rows or table["observation_id"].to_pylist() != labels["observation_id"].to_pylist():
        raise ValueError("feature/label identity mismatch")
    if limit is not None:
        all_y = labels["binary_target"].to_numpy(zero_copy_only=False)
        classes = np.unique(all_y)
        if len(classes) == 2:
            half = limit // 2
            selected = np.sort(np.concatenate((np.flatnonzero(all_y == 0)[:half],
                np.flatnonzero(all_y == 1)[:limit - half])))
        else:
            selected = np.arange(min(limit, len(all_y)))
        take = pa.array(selected)
        table = table.take(take)
        labels = labels.take(take)
    ids = table["observation_id"].to_pylist()
    matrix = np.column_stack([table[name].to_numpy(zero_copy_only=False) for name in features]).astype(np.float32)
    y = labels["binary_target"].to_numpy(zero_copy_only=False).astype(np.int8)
    if not np.isfinite(matrix).all() or not set(np.unique(y)).issubset({0, 1}):
        raise ValueError("prepared matrix violates contract")
    return matrix, y, ids


def _model(name: str, config: dict[str, Any], class_ratio: float, *, gpu: bool) -> Any:
    setting = config["training"]
    seed = config["seed"]
    threads = setting["threads"]
    if name == "dummy":
        return DummyClassifier(strategy="prior")
    if name == "logistic":
        return make_pipeline(StandardScaler(), LogisticRegression(
            max_iter=500, class_weight="balanced", random_state=seed))
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=setting["random_forest_trees"],
            max_depth=setting["random_forest_max_depth"], min_samples_leaf=5,
            class_weight="balanced_subsample", n_jobs=threads, random_state=seed)
    if name == "xgboost":
        return XGBClassifier(n_estimators=setting["xgboost_rounds"],
            max_depth=setting["xgboost_max_depth"], learning_rate=0.08,
            min_child_weight=5, subsample=0.85, colsample_bytree=0.85,
            reg_lambda=5, reg_alpha=0.1, tree_method="hist",
            device="cuda" if gpu else "cpu", n_jobs=threads,
            scale_pos_weight=class_ratio, objective="binary:logistic",
            eval_metric="logloss", early_stopping_rounds=setting["xgboost_early_stopping_rounds"],
            random_state=seed)
    raise ValueError("unknown model")


def _gpu_memory_sampler(stop: threading.Event, samples: list[int]) -> None:
    pid = str(os.getpid())
    while not stop.is_set():
        try:
            result = subprocess.run(["nvidia-smi", "--query-compute-apps=pid,used_gpu_memory",
                "--format=csv,noheader,nounits"], capture_output=True, text=True,
                timeout=3, check=False)
            for line in result.stdout.splitlines():
                fields = [part.strip() for part in line.split(",")]
                if len(fields) >= 2 and fields[0] == pid:
                    samples.append(int(fields[1]))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
        stop.wait(0.5)


def train(config_path: Path, prepared: Path, output: Path, *, smoke: bool = False,
          gpu: bool = True) -> dict[str, Any]:
    if output.exists():
        raise FileExistsError(output)
    config = read_json(config_path)
    manifest = read_json(prepared / "preparation_manifest.json")
    train_days = config["partitions"]["train"]
    validation_days = config["partitions"]["validation"]
    if validation_days != ["thursday"] or set(train_days) & set(validation_days):
        raise ValueError("unexpected frozen split")
    columns = feature_columns(config)
    limit = config["training"]["smoke_rows_per_day"] if smoke else None
    matrices = [_load_day(prepared / day, columns, limit) for day in train_days]
    val = [_load_day(prepared / day, columns, limit) for day in validation_days]
    X_train = np.concatenate([row[0] for row in matrices])
    y_train = np.concatenate([row[1] for row in matrices])
    X_val = np.concatenate([row[0] for row in val])
    y_val = np.concatenate([row[1] for row in val])
    ids = [ident for row in val for ident in row[2]]
    if len(np.unique(y_train)) != 2 or len(np.unique(y_val)) != 2:
        raise ValueError("frozen development groups lack binary support")
    ratio = float(np.count_nonzero(y_train == 0) / np.count_nonzero(y_train == 1))
    output.mkdir(parents=True)
    config_sha = stream_digest(config_path, "sha256")
    split = {"protocol": "research/BENCHMARK_SPLIT_PROTOCOL.md",
        "training_code_sha256": stream_digest(Path(__file__), "sha256"),
        "train_days": train_days, "validation_days": validation_days,
        "sealed_test_days": config["partitions"]["sealed_test"],
        "train_rows": len(y_train), "validation_rows": len(y_val),
        "train_class_counts": {str(k): int(np.sum(y_train == k)) for k in (0, 1)},
        "validation_class_counts": {str(k): int(np.sum(y_val == k)) for k in (0, 1)},
        "source_sha256_by_day": {day: manifest["days"][day]["source_sha256"] for day in [*train_days, *validation_days]},
        "prepared_sha256_by_day": {day: {
            name: stream_digest(prepared / day / (name + ".parquet"), "sha256")
            for name in ("features", "labels", "provenance")}
            for day in [*train_days, *validation_days]},
        "config_sha256": config_sha, "smoke": smoke}
    write_json(output / "split_manifest.json", split)
    write_json(output / "training_config.json", config)
    result: dict[str, Any] = {"status": "RESEARCH_BENCHMARK_ONLY", "split": split, "models": {}}
    for name in ("dummy", "logistic", "random_forest", "xgboost"):
        d = output / name
        d.mkdir()
        model = _model(name, config, ratio, gpu=gpu)
        stop = threading.Event()
        gpu_samples: list[int] = []
        monitor = threading.Thread(target=_gpu_memory_sampler,
            args=(stop, gpu_samples), daemon=True) if name == "xgboost" and gpu else None
        if monitor is not None:
            monitor.start()
        start = time.perf_counter()
        try:
            if name == "xgboost":
                model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
            else:
                model.fit(X_train, y_train)
        finally:
            if monitor is not None:
                stop.set()
                monitor.join(timeout=5)
        train_seconds = time.perf_counter() - start
        if name == "logistic" and not np.all(model[-1].n_iter_ < model[-1].max_iter):
            raise ValueError("logistic regression did not converge")
        predict_start = time.perf_counter()
        probability = model.predict_proba(X_val)[:, 1]
        inference_seconds = time.perf_counter() - predict_start
        evaluation = metrics(y_val, probability)
        prediction = pa.table({"observation_id": ids, "truth": y_val,
            "raw_attack_probability": probability.astype(np.float32),
            "prediction_at_0_5": (probability >= 0.5).astype(np.int8)})
        pred_tmp = d / "validation_predictions.parquet.partial"
        pq.write_table(prediction, pred_tmp, compression="zstd")
        pred_tmp.replace(d / "validation_predictions.parquet")
        artifact = d / "model.joblib"
        temporary = d / "model.joblib.partial"
        joblib.dump(model, temporary, compress=3)
        temporary.replace(artifact)
        reloaded = joblib.load(artifact)
        fixture = X_val[:32]
        if not np.allclose(reloaded.predict_proba(fixture), model.predict_proba(fixture), atol=1e-7):
            raise ValueError("reloaded model prediction mismatch")
        metadata = {"model_id": name, "status": "RESEARCH_BENCHMARK_ONLY",
            "feature_contract": "cic_benchmark.v1:B0", "feature_names": list(columns),
            "label_mapping": config["label_mapping_version"],
            "preprocessing_state": "fitted train-only StandardScaler inside estimator" if name == "logistic" else "none",
            "training_configuration": model.get_params(deep=False) if name != "logistic" else
                {"pipeline": "StandardScaler + LogisticRegression", "logistic": model[-1].get_params(deep=False)},
            "train_seconds": train_seconds,
            "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "sampled_peak_gpu_memory_mib": max(gpu_samples) if gpu_samples else None,
            "inference_rows_per_second": len(y_val) / inference_seconds,
            "inference_seconds": inference_seconds,
            "model_bytes": artifact.stat().st_size,
            "artifact_sha256": stream_digest(artifact, "sha256"),
            "split_sha256": stream_digest(output / "split_manifest.json", "sha256"),
            "config_sha256": config_sha,
            "environment": {"python": os.sys.version.split()[0],
                "numpy": np.__version__, "pyarrow": pa.__version__,
                "sklearn": __import__("sklearn").__version__,
                "xgboost": __import__("xgboost").__version__},
            "backend": "CUDA" if name == "xgboost" and gpu else "CPU",
            "best_iteration": int(model.best_iteration) if name == "xgboost" else None,
            "reload_fixture_rows": len(fixture), "reload_prediction_parity": "PASS",
            "validation_metrics": evaluation,
            "raw_probability_uncalibrated": True}
        write_json(d / "artifact_manifest.json", metadata)
        result["models"][name] = metadata
        write_json(output / "training_summary.json", result)
        LOG.info(json.dumps({"event": "trained_model", "model": name,
            "train_seconds": train_seconds, "validation_f1": evaluation["binary_f1"],
            "artifact_sha256": metadata["artifact_sha256"]}, sort_keys=True))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("configs/research/cic_benchmark_v1.json"))
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--cpu-xgboost", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    train(args.config, args.prepared, args.output, smoke=args.smoke, gpu=not args.cpu_xgboost)


if __name__ == "__main__":
    main()
