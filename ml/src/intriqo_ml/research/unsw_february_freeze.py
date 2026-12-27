"""Bind an unscored Phase 6A population to the previously frozen model artifacts."""

from argparse import ArgumentParser
import json
from pathlib import Path

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F1_NO_IAT
from .unsw_february_replay import source_gate
from .unsw_february_scan import ROOT


def require(path, expected):
    actual = stream_digest(path, "sha256")
    if actual != expected:
        raise ValueError(f"Artifact hash changed: {path}")
    return actual


def freeze(out):
    manifest_path = out / "evaluation_manifest.json"
    if manifest_path.exists():
        raise FileExistsError(manifest_path)
    protocol, segments = source_gate(out)
    source = read_json(out / "source_scan.json")
    replay = read_json(out / "replay/stage_report.json")
    if replay["source_scan_sha256"] != stream_digest(
        out / "source_scan.json", "sha256"
    ):
        raise ValueError("Replay used a different source scan")
    prepared = replay["preparation"]["chunks"]
    for chunk, receipt in zip(segments, prepared, strict=True):
        if (
            Path(chunk["path"]).stat().st_size != chunk["bytes"]
            or receipt["source_sha256"] != chunk["sha256"]
            or receipt["path"] != chunk["path"]
        ):
            raise ValueError("Verified source differs from replay receipt")
    ensemble_root = ROOT / "phase_05c/verified"
    expected = protocol["prior_artifacts"]["phase_05c/verified/manifest.json"]
    require(ensemble_root / "manifest.json", expected)
    ensemble_manifest = read_json(ensemble_root / "manifest.json")
    files = [
        "ensemble.json",
        "reference_rf.npy",
        "reference_xgb.npy",
        "reference_l16.npy",
    ]
    ensemble_files = {
        str(ensemble_root / f): require(
            ensemble_root / f, ensemble_manifest["files"][f]
        )
        for f in files
    }
    ensemble = read_json(ensemble_root / "ensemble.json")
    if (
        ensemble["features"] != list(F1_NO_IAT)
        or ensemble["primary"] != "A"
        or ensemble["primary_budget"] != "0.001"
    ):
        raise ValueError("Unexpected frozen ensemble configuration")
    tree_root = ROOT / "phase_04d"
    tree = read_json(tree_root / "frozen_models.json")
    if tree["ordered_features"] != list(F1_NO_IAT):
        raise ValueError("Tree feature contract changed")
    lstm_root = ROOT / "phase_05b"
    lstm = read_json(lstm_root / "frozen_artifacts.json")
    require(lstm_root / "protocol.json", lstm["protocol_sha256"])
    require(lstm_root / "sequence_manifest.json", lstm["sequence_manifest_sha256"])
    models = {}
    for k in ("rf_cpu", "xgb_cuda"):
        info = tree["models"][k]
        require(Path(info["model_path"]), info["model_sha256"])
        require(Path(info["threshold_receipt_path"]), info["threshold_receipt_sha256"])
        models[k] = {
            key: info[key]
            for key in (
                "model_path",
                "model_sha256",
                "config",
                "thresholds",
                "threshold_receipt_path",
                "threshold_receipt_sha256",
            )
        }
    for k in ("lstm_l1", "lstm_l16"):
        folder = lstm_root / k
        info = lstm["models"][k]
        require(folder / "final.pt", info["model_sha256"])
        require(folder / "threshold_receipt.json", info["threshold_receipt_sha256"])
        require(folder / "training_report.json", info["report_sha256"])
        report = read_json(folder / "training_report.json")
        normalisation = require(
            folder / "normalisation.npz", report["normalisation_sha256"]
        )
        models[k] = {
            **info,
            "model_path": str(folder / "final.pt"),
            "normalisation_path": str(folder / "normalisation.npz"),
            "normalisation_sha256": normalisation,
            "architecture_protocol": str(lstm_root / "protocol.json"),
            "architecture_protocol_sha256": lstm["protocol_sha256"],
            "thresholds": read_json(folder / "threshold_receipt.json")["points"],
        }
    if {k: v["model_sha256"] for k, v in models.items()} != ensemble["models"]:
        raise ValueError("Frozen ensemble and constituent models differ")
    audit = read_json(out / "evaluation/evaluation_audit.json")
    report = read_json(out / "native/dataset_report.json")
    evaluation_files = {
        name: require(out / "evaluation" / name, item["sha256"])
        for name, item in audit["files"].items()
    }
    if audit["native_observations"] != report["native_observations"]:
        raise ValueError("Evaluation audit is inconsistent")
    if not audit["sequence_online_batch_exact_rows"]:
        decision = "BLOCKED"
    elif (
        len(segments) != len(source["chunks"])
        or source["unexpected_paths"]
        or set(audit["eligible_support"]) != {"0", "1"}
    ):
        decision = "LIMITED_EVALUATION_ONLY"
    else:
        decision = "QUALIFIED_WITHIN_LAB_HELD_OUT_EVALUATION"
    paths = sorted(
        p
        for p in out.rglob("*")
        if p.is_file() and p.name not in ("evaluation_manifest.json", "seal.log")
    )
    artifact_hashes = {
        str(p.relative_to(out)): stream_digest(p, "sha256") for p in paths
    }
    audit["bytes_on_disk_before_manifest"] = sum(p.stat().st_size for p in paths)
    manifest = {
        "schema_version": "intriqo.research.unsw.february_evaluation.v1",
        "status": decision,
        "evaluation_scope": "HELD_OUT_ACQUISITION_WITHIN_UNSW_NB15_LAB",
        "formal_native_corpus_admission": "BLOCKED",
        "grouped_january_attack_validation": "BLOCKED",
        "model_role": "RESEARCH_ONLY",
        "predictions_generated": False,
        "consumed": False,
        "acquisition": protocol["acquisition"],
        "segments": segments,
        "excluded_inventory": source["chunks"][len(segments) :],
        "protocol_sha256": stream_digest(out / "protocol.json", "sha256"),
        "prior_manifests": protocol["prior_artifacts"],
        "audited_population": audit,
        "ordered_features": list(F1_NO_IAT),
        "feature_dtype": "float32",
        "evaluation_paths": {
            "features": "evaluation/features.parquet",
            "labels": "evaluation/labels.parquet",
            "windows": "evaluation/windows.parquet",
        },
        "window_layout": {
            "feature_index_origin": 0,
            "features_labels_windows_join": "identical observation IDs in receipt order",
            "l1": "target feature row index",
            "l16": "left padded feature row indices with last valid step the target",
            "padding_index": -1,
            "valid": "number of valid steps",
            "mask": "true on the valid suffix",
            "inference_input": "Gather valid indices only and pack into right padded model batches",
            "phase6b_history_source": "Use the sealed windows directly across the entire acquisition",
        },
        "evaluation_hashes": evaluation_files,
        "constituents": models,
        "ensemble": {
            "manifest": str(ensemble_root / "manifest.json"),
            "sha256": expected,
            "files": ensemble_files,
            "primary": ensemble["primary"],
            "primary_budget": ensemble["primary_budget"],
            "candidates": ensemble["candidates"],
            "thresholds": ensemble["points"],
        },
        "execution": {
            "rf": "cpu",
            "xgboost": "cuda with host input",
            "lstm": "cuda",
            "batch": 512,
            "order": "strict receipt ordinal with short final batch",
            "torch_deterministic_algorithms": True,
            "score_dtype": "float32",
            "threshold_rule": "score >= frozen float32 threshold",
            "sequence_contract": ensemble["sequence"],
            "xfail_policy": "no adapted thresholds",
        },
        "planned_metrics": [
            "confusion",
            "fpr",
            "recall",
            "precision",
            "binary_f1",
            "mcc",
            "balanced_accuracy",
            "tie_aware_AP",
            "ROC_AUC",
            "per_attack_family_recall",
            "selection_vs_holdout_fpr",
        ],
        "undefined_metrics": "record null with class/family support where required classes are absent",
        "deviations": [
            "Phase 2A inspected 10,000 packets of first February chunk",
            "Phase 4A displayed/read initial February annotation rows",
            "Phase 4C/4D January development diagnostic remains consumed",
        ],
        "limits": [
            "single laboratory environment",
            "partial prefix if a source gate fails",
            "order only, no age or early-detection claims",
            "shared CSV and GT ancestry",
        ],
        "artifact_sha256": artifact_hashes,
        "implementation_sha256": {
            str(p): stream_digest(p, "sha256")
            for p in [
                *sorted(Path("src/intriqo_ml/research").glob("unsw_february_*.py")),
                *[
                    Path("src/intriqo_ml/research") / name
                    for name in (
                        "unsw_parent_stream.py",
                        "unsw_packet_diagnostic.py",
                        "unsw_january_index.py",
                        "unsw_stage_dataset.py",
                        "unsw_alignment.py",
                        "temporal_sequences.py",
                    )
                ],
            ]
        },
    }
    write_json(manifest_path, manifest)
    print(
        json.dumps(
            {
                "status": decision,
                "manifest_sha256": stream_digest(manifest_path, "sha256"),
                "support": audit["eligible_support"],
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    freeze(parser.parse_args().output)
