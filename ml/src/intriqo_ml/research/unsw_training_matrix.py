"""Freeze one ordered F1-no-IAT matrix per isolated development partition."""

from __future__ import annotations

import argparse
from collections import Counter
from itertools import zip_longest
import json
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F1_NO_IAT
from .pilot_dataset import _ParquetSink
from .unsw_prefix_partitions import PARTITIONS, _rows


def build(root: Path, output: Path) -> dict:
    if output.exists() or output.with_name(output.name + ".partial").exists():
        raise FileExistsError(output)
    partition = read_json(root / "partition_report.json")
    if partition["status"] != "PREFIX31_PARTITIONS_FROZEN_AND_ISOLATED":
        raise ValueError("unqualified partition report")
    features = root / "features_f1_no_iat.parquet"
    names = tuple(pq.read_schema(features).names[1:])
    if names != F1_NO_IAT:
        raise ValueError("primary 19-column feature contract changed")
    partial = output.with_name(output.name + ".partial")
    partial.mkdir(parents=True)
    schema = pa.schema([("observation_id", pa.string()),
        *((name, pa.float32()) for name in names),
        ("binary_target", pa.int8()), ("attack_family", pa.string())]).with_metadata({
            b"feature_contract": b"flow_features.v1/F1-no-IAT",
            b"ordered_features": json.dumps(names).encode(),
            b"model_input_columns": b"feature columns only"})
    sinks = {part: _ParquetSink(partial / f"{part}.parquet", schema) for part in PARTITIONS}
    rows = Counter()
    class_counts = Counter()
    for feature, label in zip_longest(_rows(features), _rows(root / "labels.parquet")):
        if feature is None or label is None or feature["observation_id"] != label["observation_id"]:
            raise ValueError("feature/label ordered identity mismatch")
        if not label["eligible"]:
            continue
        part = label["partition"]
        if part not in sinks or label["binary_target"] not in (0, 1):
            raise ValueError("eligible observation lacks valid partition/target")
        values = np.asarray([feature[name] for name in names], dtype=np.float32)
        if not np.isfinite(values).all() or np.any(values < 0):
            raise ValueError("invalid F1-no-IAT feature")
        sinks[part].add({"observation_id": feature["observation_id"],
            **dict(zip(names, values.tolist(), strict=True)),
            "binary_target": label["binary_target"],
            "attack_family": label["attack_family"]})
        rows[part] += 1
        if part != "development_diagnostic":
            class_counts[f"{part}:{label['binary_target']}"] += 1
    for sink in sinks.values(): sink.close()
    if (dict(rows) != partition["eligible_partition_counts"] or
            dict(class_counts) != partition["train_and_selection_class_counts"]):
        raise ValueError("matrix/partition count mismatch")
    result = {"status": "FROZEN_F1_NO_IAT_PARTITION_MATRICES",
        "feature_contract": "flow_features.v1/F1-no-IAT",
        "ordered_features": names, "predictor_dtype": "float32",
        "rows": dict(rows), "train_and_selection_class_counts": dict(class_counts),
        "diagnostic_class_outcomes_uninspected": True,
        "source_partition_report_sha256": stream_digest(root / "partition_report.json", "sha256"),
        "files": {part: {"path": str(output / f"{part}.parquet"),
            "sha256": stream_digest(partial / f"{part}.parquet", "sha256")}
            for part in PARTITIONS}}
    write_json(partial / "matrix_manifest.json", result)
    partial.replace(output)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build(args.root, args.output)
    print(json.dumps({"rows": result["rows"],
        "train_and_selection_class_counts": result["train_and_selection_class_counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
