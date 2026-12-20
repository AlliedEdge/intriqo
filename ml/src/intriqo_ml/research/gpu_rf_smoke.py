"""Bounded synthetic Random Forest CPU/GPU engineering comparison."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import resource
import time

import numpy as np
from sklearn.datasets import make_classification
from sklearn.metrics import accuracy_score

from .gpu_monitor import GpuMonitor


def run(backend: str, output: Path) -> None:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    features, labels = make_classification(
        n_samples=50_000, n_features=18, n_informative=12,
        n_redundant=3, n_classes=2, weights=[.65, .35],
        random_state=71,
    )
    features = np.ascontiguousarray(features, dtype=np.float32)
    labels = np.asarray(labels, dtype=np.int32)
    x_train, x_test = features[:40_000], features[40_000:]
    y_train, y_test = labels[:40_000], labels[40_000:]
    if backend == "cpu":
        from sklearn.ensemble import RandomForestClassifier
        import sklearn
        model = RandomForestClassifier(
            n_estimators=80, max_depth=10, max_features=1.0,
            n_jobs=4, random_state=71,
        )
        implementation = f"scikit-learn {sklearn.__version__}"
    elif backend == "gpu":
        import cuml
        from cuml.ensemble import RandomForestClassifier
        model = RandomForestClassifier(
            n_estimators=80, max_depth=10, max_features=1.0,
            n_bins=64, random_state=71, output_type="numpy",
        )
        implementation = f"cuML {cuml.__version__}"
    else:
        raise ValueError(backend)
    monitor = GpuMonitor(output / "gpu_samples.jsonl", interval_seconds=.2)
    monitor.start()
    try:
        fit_start = time.perf_counter()
        model.fit(x_train, y_train)
        fit_seconds = time.perf_counter() - fit_start
        predict_start = time.perf_counter()
        predictions = np.asarray(model.predict(x_test)).reshape(-1)
        predict_seconds = time.perf_counter() - predict_start
    finally:
        telemetry = monitor.stop()
    if not np.isin(predictions, [0, 1]).all():
        raise ValueError("unexpected synthetic prediction class")
    receipt = {
        "status": "SYNTHETIC_ENGINEERING_SMOKE_ONLY",
        "scientific_intrusion_detection_result": False,
        "backend": backend.upper(), "implementation": implementation,
        "python": platform.python_version(), "process_id": os.getpid(),
        "dataset_seed": 71, "train_rows": 40_000, "test_rows": 10_000,
        "features": 18, "trees": 80, "max_depth": 10,
        "max_features": 1.0, "gpu_n_bins": 64 if backend == "gpu" else None,
        "fit_wall_seconds": fit_seconds,
        "predict_wall_seconds": predict_seconds,
        "predict_rows_per_second": len(y_test) / predict_seconds,
        "synthetic_holdout_accuracy": float(accuracy_score(y_test, predictions)),
        "peak_process_rss_mib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024,
        "telemetry": telemetry,
    }
    (output / "result.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["cpu", "gpu"], required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.backend, args.output)


if __name__ == "__main__":
    main()
