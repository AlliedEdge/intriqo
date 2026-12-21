"""Freeze the complete Phase 4D model set before diagnostic access."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json
from .unsw_native_fit import KINDS


def freeze(protocol_path: Path, fits_root: Path, output: Path) -> dict:
    if output.exists(): raise FileExistsError(output)
    protocol = read_json(protocol_path)
    if protocol["status"] != "FROZEN_BEFORE_PHASE04D_MODEL_FITS_AND_DIAGNOSTIC_ACCESS":
        raise ValueError("protocol changed")
    root = Path(protocol["matrix_root"])
    if stream_digest(root / "matrix_manifest.json", "sha256") != protocol["matrix_manifest_sha256"]:
        raise ValueError("matrix manifest changed")
    models = {}
    for kind in KINDS:
        directory = fits_root / kind
        report_path = directory / "fit_report.json"
        receipt_path = directory / "threshold_receipt.json"
        report, receipt = read_json(report_path), read_json(receipt_path)
        artifact = Path(report["model_path"])
        prediction = directory / "model_selection_predictions.parquet"
        fixture = directory / "reload_fixture_predictions.parquet"
        if (report["status"] != "PHASE04D_MODEL_FITTED_BENIGN_SELECTION_ONLY"
            or report["model_id"] != kind or receipt["model_id"] != kind
            or report["protocol_sha256"] != stream_digest(protocol_path, "sha256")
            or report["config"] != protocol["models"][kind]
            or report["model_sha256"] != stream_digest(artifact, "sha256")
            or report["threshold_receipt_sha256"] != stream_digest(receipt_path, "sha256")
            or report["selection_predictions_sha256"] != stream_digest(prediction, "sha256")
            or report["reload_fixture_predictions_sha256"] != stream_digest(fixture, "sha256")
            or not report["reload_fixture_exact_float32_score_parity"]
            or report["diagnostic_matrix_or_labels_accessed"]):
            raise ValueError(f"unqualified fit: {kind}")
        values = pq.read_table(prediction, columns=["probability_attack"])["probability_attack"].to_numpy()
        if values.dtype != np.float32 or len(values) != protocol["benign_selection_rows"]:
            raise ValueError("selection score contract changed")
        thresholds = receipt["thresholds"]
        if set(thresholds) != {"0.001", "0.005", "0.01"}: raise ValueError("missing threshold")
        for key, point in thresholds.items():
            threshold = np.float32(point["threshold"])
            if (float(threshold) != point["threshold"]
                or int(np.count_nonzero(values >= threshold)) != point["false_positives"]
                or point["false_positives"] > point["maximum_false_positives"]):
                raise ValueError(f"threshold reload failed: {kind} {key}")
        models[kind] = {"fit_report_path": str(report_path),
            "fit_report_sha256": stream_digest(report_path, "sha256"),
            "threshold_receipt_path": str(receipt_path),
            "threshold_receipt_sha256": stream_digest(receipt_path, "sha256"),
            "model_path": str(artifact), "model_sha256": report["model_sha256"],
            "model_bytes": report["model_bytes"],
            "selection_predictions_sha256": report["selection_predictions_sha256"],
            "reload_fixture_predictions_sha256": report["reload_fixture_predictions_sha256"],
            "thresholds": thresholds, "config": report["config"]}
    frozen = {"status": "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS",
        "protocol_path": str(protocol_path), "protocol_sha256": stream_digest(protocol_path, "sha256"),
        "matrix_manifest_sha256": protocol["matrix_manifest_sha256"],
        "diagnostic_matrix_sha256": protocol["partition_sha256"]["development_diagnostic"],
        "ordered_features": protocol["ordered_features"], "feature_dtype": "float32",
        "score_dtype": "float32", "binary_label_contract": protocol["binary_label_contract"],
        "score_contract": protocol["score_contract"], "diagnostic_metrics": protocol["diagnostic_metrics"],
        "diagnostic_comparison": protocol["diagnostic_comparison"],
        "primary_reference_model": protocol["primary_reference_model"],
        "predeclared_comparators": protocol["predeclared_comparators"],
        "models": models, "formal_corpus_admission": "BLOCKED", "model_role": "RESEARCH_ONLY"}
    write_json(output, frozen)
    return frozen


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--protocol", type=Path, required=True)
    p.add_argument("--fits-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps({"status": freeze(a.protocol, a.fits_root, a.output)["status"]}))


if __name__ == "__main__": main()
