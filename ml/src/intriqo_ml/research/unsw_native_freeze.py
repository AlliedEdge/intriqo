"""Freeze all fitted model hashes and selection thresholds before diagnostic use."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .dataset_qualification import read_json, stream_digest, write_json
from .unsw_native_fit import KINDS


def freeze(fits_root: Path, matrix_root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    matrix_path = matrix_root / "matrix_manifest.json"
    matrix = read_json(matrix_path)
    if matrix["status"] != "FROZEN_F1_NO_IAT_PARTITION_MATRICES":
        raise ValueError("unqualified research matrix")
    models = {}
    for kind in KINDS:
        report_path = fits_root / kind / "fit_report.json"
        report = read_json(report_path)
        artifact = fits_root / kind / "model.pkl"
        selection_predictions = fits_root / kind / "model_selection_predictions.parquet"
        fixture_predictions = fits_root / kind / "reload_fixture_predictions.parquet"
        if (report["status"] != "NATIVE_MODEL_FITTED_SELECTION_ONLY" or
            report["model_id"] != kind or
            report["matrix_manifest_sha256"] != stream_digest(matrix_path, "sha256") or
            report["model_sha256"] != stream_digest(artifact, "sha256") or
            report["selection_predictions_sha256"] != stream_digest(selection_predictions, "sha256") or
            report["reload_fixture_predictions_sha256"] != stream_digest(fixture_predictions, "sha256") or
            not report["reload_fixture_exact_probability_parity"] or
            report["diagnostic_matrix_or_labels_accessed"]):
            raise ValueError(f"unqualified fitted artifact {kind}")
        models[kind] = {"fit_report_path": str(report_path),
            "fit_report_sha256": stream_digest(report_path, "sha256"),
            "model_path": str(artifact), "model_sha256": report["model_sha256"],
            "selection_predictions_sha256": report["selection_predictions_sha256"],
            "reload_fixture_predictions_sha256": report["reload_fixture_predictions_sha256"],
            "thresholds_by_selection_fpr_cap": {
                cap: report["selection_operating_points"][f"fpr_at_most_{cap}"]["threshold"]
                for cap in ("0.001", "0.005", "0.01")},
            "primary_threshold": report["primary_threshold"],
            "feature_contract": report["feature_contract"]}
    result = {"status": "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS",
        "matrix_manifest_path": str(matrix_path),
        "matrix_manifest_sha256": stream_digest(matrix_path, "sha256"),
        "diagnostic_matrix_sha256": matrix["files"]["development_diagnostic"]["sha256"],
        "threshold_selection_partition": "model_selection_only",
        "primary_fpr_cap": 0.01, "models": models,
        "research_only": True}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fits-root", type=Path, required=True)
    parser.add_argument("--matrix-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = freeze(args.fits_root, args.matrix_root, args.output)
    print(json.dumps({"status": result["status"], "models": list(result["models"])}, sort_keys=True))


if __name__ == "__main__":
    main()
