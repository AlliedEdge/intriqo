"""Audit four frozen within-acquisition diagnostic evaluations together."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json
from .unsw_native_fit import KINDS


def summarize(frozen_path: Path, evaluations_root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    frozen = read_json(frozen_path)
    if frozen["status"] != "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS" or set(frozen["models"]) != set(KINDS):
        raise ValueError("incomplete frozen model set")
    rows = None
    identities = None
    truth = None
    models = {}
    for kind in KINDS:
        path = evaluations_root / kind / "evaluation_report.json"
        result = read_json(path)
        predictions = evaluations_root / kind / "diagnostic_predictions.parquet"
        if (result["status"] != "WITHIN_ACQUISITION_DEVELOPMENT_DIAGNOSTIC_ONLY" or
            result["model_id"] != kind or
            result["frozen_manifest_sha256"] != stream_digest(frozen_path, "sha256") or
            result["prediction_sha256"] != stream_digest(predictions, "sha256")):
            raise ValueError(f"diagnostic evaluation integrity failed: {kind}")
        table = pq.read_table(predictions, columns=["observation_id", "binary_target"])
        current_ids = table["observation_id"].to_pylist()
        current_y = table["binary_target"].to_pylist()
        if identities is None:
            identities, truth, rows = current_ids, current_y, len(current_ids)
        elif current_ids != identities or current_y != truth:
            raise ValueError("models used different diagnostic observations or targets")
        models[kind] = {"evaluation_report_sha256": stream_digest(path, "sha256"),
            "rows": result["rows"], "primary_threshold":
                result["diagnostic_points_at_frozen_selection_thresholds"]["0.01"]["threshold"],
            "primary": result["diagnostic_points_at_frozen_selection_thresholds"]["0.01"],
            "ranking": result["ranking"]}
    summary = {"status": "FOUR_FROZEN_MODELS_EVALUATED_WITHIN_ONE_ACQUISITION",
        "frozen_manifest_sha256": stream_digest(frozen_path, "sha256"),
        "diagnostic_rows": rows,
        "diagnostic_class_counts": {"0": truth.count(0), "1": truth.count(1)},
        "all_models_same_observation_id_and_truth_order": True,
        "models": models, "independent_network_evaluation": False,
        "research_only": True}
    write_json(output, summary)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--evaluations-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = summarize(args.frozen, args.evaluations_root, args.output)
    print(json.dumps({"status": result["status"],
        "diagnostic_rows": result["diagnostic_rows"],
        "diagnostic_class_counts": result["diagnostic_class_counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
