"""Cross-check all four Phase 4D diagnostic evaluations and mark consumption."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json
from .unsw_native_fit import KINDS


def summarize(frozen_path: Path, evaluations_root: Path, output: Path) -> dict:
    if output.exists(): raise FileExistsError(output)
    frozen = read_json(frozen_path)
    if frozen["status"] != "FROZEN_BEFORE_DIAGNOSTIC_OUTCOME_ACCESS" or set(frozen["models"]) != set(KINDS):
        raise ValueError("incomplete freeze")
    ids = truth = None
    models = {}
    for kind in KINDS:
        report_path = evaluations_root / kind / "evaluation_report.json"
        prediction = evaluations_root / kind / "diagnostic_predictions.parquet"
        report = read_json(report_path)
        if (report["status"] != "WITHIN_ACQUISITION_DEVELOPMENT_DIAGNOSTIC_ONLY"
            or report["model_id"] != kind
            or report["frozen_manifest_sha256"] != stream_digest(frozen_path, "sha256")
            or report["prediction_sha256"] != stream_digest(prediction, "sha256")):
            raise ValueError(f"inconsistent evaluation: {kind}")
        table = pq.read_table(prediction, columns=["observation_id", "binary_target"])
        current_ids = table["observation_id"].to_pylist()
        current_truth = table["binary_target"].to_pylist()
        if ids is None:
            ids, truth = current_ids, current_truth
        elif ids != current_ids or truth != current_truth:
            raise ValueError("diagnostic observation or truth order differs")
        models[kind] = {"evaluation_report_sha256": stream_digest(report_path, "sha256"),
            "prediction_sha256": report["prediction_sha256"],
            "ranking": report["ranking"],
            "points": report["diagnostic_points_at_frozen_selection_thresholds"]}
    result = {"status": "PHASE04D_FOUR_FROZEN_MODELS_EVALUATED",
        "frozen_manifest_sha256": stream_digest(frozen_path, "sha256"),
        "diagnostic_rows": len(truth), "diagnostic_class_counts": {"0": truth.count(0), "1": truth.count(1)},
        "same_observation_ids_and_truth_order": True,
        "diagnostic_consumed_for_future_model_selection": True,
        "within_acquisition_diagnostic_only": True, "models": models,
        "formal_corpus_admission": "BLOCKED", "model_role": "RESEARCH_ONLY"}
    write_json(output, result)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--frozen", type=Path, required=True)
    p.add_argument("--evaluations-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    result = summarize(a.frozen, a.evaluations_root, a.output)
    print(json.dumps({"status": result["status"], "diagnostic_class_counts": result["diagnostic_class_counts"]}))


if __name__ == "__main__": main()
