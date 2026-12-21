"""Independent integrity and leakage audit of isolated January prefix tables."""

from __future__ import annotations

import argparse
from collections import Counter
from itertools import zip_longest
import json
import math
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F1_NO_IAT
from .unsw_prefix_partitions import PARTITIONS, _cut_ns, _rows, _time_partition


def verify(root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    report = read_json(root / "partition_report.json")
    if report["status"] != "PREFIX31_PARTITIONS_FROZEN_AND_ISOLATED":
        raise ValueError("partition report status invalid")
    for name, expected in report["tables"].items():
        if stream_digest(root / name, "sha256") != expected["sha256"]:
            raise ValueError(f"table fingerprint mismatch: {name}")
    feature_path = root / "features_f1_no_iat.parquet"
    schema = pq.read_schema(feature_path)
    if tuple(schema.names[1:]) != F1_NO_IAT or any(
        schema.field(i).type != pa.float64() for i in range(1, len(schema))):
        raise ValueError("F1-no-IAT feature ordering/type mismatch")
    group_partition = {}
    counts = Counter()
    train_select_classes = Counter()
    first_cut = _cut_ns(report["cut1_epoch"])
    second_cut = _cut_ns(report["cut2_epoch"])
    for feature, label, provenance, evidence in zip_longest(
        _rows(feature_path), _rows(root / "labels.parquet"),
        _rows(root / "provenance.parquet"), _rows(root / "alignment_evidence.parquet")):
        if any(row is None for row in (feature, label, provenance, evidence)):
            raise ValueError("table count mismatch")
        oid = feature["observation_id"]
        if any(row["observation_id"] != oid for row in (label, provenance, evidence)):
            raise ValueError("observation join mismatch")
        counts["native_observations"] += 1
        if any(not math.isfinite(feature[name]) or feature[name] < 0 for name in F1_NO_IAT):
            raise ValueError("nonfinite/negative predictor")
        if not label["eligible"]:
            if label["binary_target"] is not None or label["partition"] is not None:
                raise ValueError("excluded row retained model target/partition")
            continue
        part = label["partition"]
        if part not in PARTITIONS or label["binary_target"] not in (0, 1):
            raise ValueError("eligible row missing valid target/partition")
        first = _timestamp_ns(provenance["first_seen"])
        last = _timestamp_ns(provenance["last_seen"])
        if _time_partition(first, last, first_cut, second_cut) != part:
            raise ValueError("eligible native interval crosses embargo or partition")
        for group in ("T:" + provenance["tuple_group"],
                      *("S:" + row for row in evidence["source_rows"])):
            old = group_partition.setdefault(group, part)
            if old != part:
                raise ValueError("eligible group crosses partitions")
        counts[part] += 1
        if part != "development_diagnostic":
            train_select_classes[f"{part}:{label['binary_target']}"] += 1
    if (counts["native_observations"] != report["native_observations"] or
        any(counts[part] != report["eligible_partition_counts"].get(part, 0)
            for part in PARTITIONS) or
        dict(train_select_classes) != report["train_and_selection_class_counts"]):
        raise ValueError("partition/class accounting mismatch")
    result = {"status": "VALID_ISOLATED_PREFIX31_TABLES",
        "native_observations": counts["native_observations"],
        "eligible_partition_counts": {part: counts[part] for part in PARTITIONS},
        "train_and_selection_class_counts": dict(train_select_classes),
        "diagnostic_class_outcomes_uninspected": True,
        "unique_eligible_group_count": len(group_partition),
        "predictor_order": F1_NO_IAT,
        "partition_report_sha256": stream_digest(root / "partition_report.json", "sha256")}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root, args.output)
    print(json.dumps({"status": result["status"],
        "eligible_partition_counts": result["eligible_partition_counts"],
        "train_and_selection_class_counts": result["train_and_selection_class_counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
