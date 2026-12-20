"""One fixed, January-only native F1-no-IAT Random Forest compatibility smoke."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.ensemble import RandomForestClassifier

from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .benchmark_operating import confusion_at, independent_ranking, measures
from .native_v1_audit import F1_NO_IAT

CUT_NS = 1421927976 * 1_000_000_000
PURGE_NS = 60 * 1_000_000_000


def run(dataset: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    feature_path = dataset / "features_f1_no_iat.parquet"
    table = pq.read_table(feature_path)
    if tuple(table.column_names) != ("observation_id", *F1_NO_IAT):
        raise ValueError("F1-no-IAT feature order changed")
    if table.schema.metadata[b"feature_contract"] != b"F1-no-IAT":
        raise ValueError("wrong feature contract")
    features = table.select(F1_NO_IAT).to_pandas().to_numpy(dtype=np.float32)
    if not np.isfinite(features).all():
        raise ValueError("nonfinite native model feature")
    ids = table["observation_id"].to_pylist()
    labels = {row["observation_id"]: row for row in pq.read_table(dataset / "labels.parquet").to_pylist()}
    provenance = {row["observation_id"]: row for row in pq.read_table(dataset / "provenance.parquet",
        columns=["observation_id", "first_seen", "last_seen", "tuple_group"]).to_pylist()}
    evidence = {row["observation_id"]: row["source_rows"] for row in pq.read_table(
        dataset / "alignment_evidence.parquet", columns=["observation_id", "source_rows"]).to_pylist()}
    if set(ids) != set(labels) or set(ids) != set(provenance):
        raise ValueError("native table observation identities differ")
    sides = {}
    groups = {"train": set(), "validation": set()}
    sources = {"train": set(), "validation": set()}
    raw_counts: Counter[str] = Counter()
    for obs_id in ids:
        lab = labels[obs_id]
        if not lab["eligible"]:
            continue
        meta = provenance[obs_id]
        first, last = _timestamp_ns(meta["first_seen"]), _timestamp_ns(meta["last_seen"])
        side = ("train" if last < CUT_NS - PURGE_NS else
                "validation" if first > CUT_NS + PURGE_NS else "purged")
        raw_counts[f"{side}:{lab['binary_target']}"] += 1
        if side == "purged":
            continue
        sides[obs_id] = side
        groups[side].add(meta["tuple_group"])
        sources[side].update(evidence[obs_id])
    shared_groups = groups["train"] & groups["validation"]
    shared_sources = sources["train"] & sources["validation"]
    train_rows, val_rows = [], []
    dropped_for_group = 0
    for index, obs_id in enumerate(ids):
        side = sides.get(obs_id)
        if side is None:
            continue
        if (provenance[obs_id]["tuple_group"] in shared_groups
                or set(evidence[obs_id]) & shared_sources):
            dropped_for_group += 1
            continue
        (train_rows if side == "train" else val_rows).append(index)
    train_y = np.asarray([labels[ids[i]]["binary_target"] for i in train_rows], dtype=np.int8)
    val_y = np.asarray([labels[ids[i]]["binary_target"] for i in val_rows], dtype=np.int8)
    if set(train_y) != {0, 1} or set(val_y) != {0, 1}:
        raise ValueError("both labels required in both chronological blocks")
    split = {"status": "JANUARY_WITHIN_ACQUISITION_EXPLORATORY_ONLY",
        "cut_epoch_seconds": CUT_NS // 1_000_000_000,
        "purge_seconds_each_side": PURGE_NS // 1_000_000_000,
        "cut_selection": "600 seconds after the preselected pilot start; specified after first alignment coverage inspection but before any model fit or score",
        "raw_counts": dict(raw_counts), "shared_tuple_groups": len(shared_groups),
        "shared_source_annotations": len(shared_sources),
        "dropped_for_cross_block_group": dropped_for_group,
        "train_counts": dict(Counter(map(str, train_y))),
        "validation_counts": dict(Counter(map(str, val_y))),
        "independent_network_validation": False}
    (output / "split_receipt.json").write_text(json.dumps(split, indent=2, sort_keys=True) + "\n")
    model = RandomForestClassifier(n_estimators=40, max_depth=10, min_samples_leaf=5,
        class_weight="balanced", random_state=71, n_jobs=4)
    started = time.perf_counter()
    model.fit(features[train_rows], train_y)
    fit_seconds = time.perf_counter() - started
    started = time.perf_counter()
    score = model.predict_proba(features[val_rows])[:, 1]
    predict_seconds = time.perf_counter() - started
    metrics = measures(confusion_at(val_y, score, .5))
    ranking = independent_ranking(val_y, score)
    model_path = output / "rf40_f1_no_iat.joblib"
    joblib.dump(model, model_path)
    predictions = pa.table({"observation_id": [ids[i] for i in val_rows],
        "truth": val_y, "attack_probability": score.astype(np.float32),
        "prediction_at_fixed_0_5": (score >= .5).astype(np.int8)})
    pq.write_table(predictions, output / "validation_predictions.parquet", compression="zstd")
    result = {"status": "RESEARCH_ONLY_NATIVE_COMPATIBILITY_SMOKE",
        "feature_contract": "F1-no-IAT", "ordered_features": F1_NO_IAT,
        "estimator": "sklearn.RandomForestClassifier(n_estimators=40,max_depth=10,min_samples_leaf=5,class_weight=balanced,random_state=71,n_jobs=4)",
        "threshold": .5, "threshold_selected_on_validation": False,
        "fit_wall_seconds": fit_seconds, "prediction_wall_seconds": predict_seconds,
        "metrics": metrics, "independent_ranking": ranking,
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "split": split, "no_independent_network_claim": True,
        "no_february_access": True}
    (output / "smoke_result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = run(args.dataset, args.output)
    print(json.dumps({"split": result["split"], "metrics": result["metrics"]}, sort_keys=True))


if __name__ == "__main__":
    main()
