"""Frozen temporal embargo and cross-partition group isolation for prefix20."""

from __future__ import annotations

import argparse
from collections import Counter
from decimal import Decimal
from itertools import zip_longest
import json
from pathlib import Path
import sqlite3

import pyarrow.parquet as pq

from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .dataset_qualification import read_json, stream_digest, write_json
from .pilot_dataset import _ParquetSink

NS = 1_000_000_000
EMBARGO = 120 * NS
PARTITIONS = ("training", "model_selection", "development_diagnostic")
PLAN = Path(__file__).resolve().parents[3] / "research/manifests/phase_04c_prefix31_plan.json"


def _rows(path: Path):
    for batch in pq.ParquetFile(path).iter_batches(batch_size=2048):
        yield from batch.to_pylist()


def _cut_ns(value: float) -> int:
    return int(Decimal(str(value)) * NS)


def _time_partition(first: int, last: int, cut1: int, cut2: int) -> str | None:
    if first > last:
        return None
    if last < cut1 - EMBARGO:
        return "training"
    if first > cut1 + EMBARGO and last < cut2 - EMBARGO:
        return "model_selection"
    if first > cut2 + EMBARGO:
        return "development_diagnostic"
    return None


def build(input_root: Path, scan_path: Path, output: Path) -> dict:
    if output.exists() or output.with_name(output.name + ".partial").exists():
        raise FileExistsError(output)
    source = read_json(input_root / "dataset_report.json")
    scan = read_json(scan_path)
    plan = read_json(PLAN)
    if (source["status"] != "PREFIX_NATIVE_TABLES_PENDING_PARTITION_ISOLATION" or
        scan["status"] != "COMPLETE_STRUCTURAL_SCAN" or scan["numbers"] != list(range(1, 32)) or
        plan["decision_path"] != "B_LONGEST_VERIFIABLE_CONTINUOUS_PREFIX_BEFORE_CHUNK32_DISCONTINUITY"):
        raise ValueError("unqualified prefix data or source scan")
    cut1 = _cut_ns(scan["chunks"][19]["last_timestamp_epoch"])
    cut2 = _cut_ns(scan["chunks"][24]["last_timestamp_epoch"])
    if not cut1 < cut2:
        raise ValueError("chronological partition cuts reverse")
    partial = output.with_name(output.name + ".partial")
    partial.mkdir(parents=True)
    db = partial / "group_isolation.sqlite"
    connection = sqlite3.connect(db)
    connection.execute("PRAGMA cache_size=-65536")
    connection.execute("CREATE TABLE group_part (group_key TEXT, partition TEXT, "
                       "PRIMARY KEY(group_key,partition)) WITHOUT ROWID")
    connection.execute("CREATE TABLE row_assignment (observation_id TEXT PRIMARY KEY, partition TEXT)")
    labels_path = input_root / "labels.parquet"
    provenance_path = input_root / "provenance.parquet"
    evidence_path = input_root / "alignment_evidence.parquet"
    count = 0
    prepartition_counts = Counter()
    for provenance, evidence in zip_longest(_rows(provenance_path), _rows(evidence_path)):
        if provenance is None or evidence is None or provenance["observation_id"] != evidence["observation_id"]:
            raise ValueError("provenance/evidence join mismatch")
        count += 1
        first = _timestamp_ns(provenance["first_seen"])
        last = _timestamp_ns(provenance["last_seen"])
        part = _time_partition(first, last, cut1, cut2)
        prepartition_counts[part or "embargo_or_spanning"] += 1
        oid = provenance["observation_id"]
        connection.execute("INSERT INTO row_assignment VALUES (?,?)", (oid, part))
        if part is not None:
            connection.execute("INSERT OR IGNORE INTO group_part VALUES (?,?)",
                ("T:" + provenance["tuple_group"], part))
            for source_id in evidence["source_rows"]:
                connection.execute("INSERT OR IGNORE INTO group_part VALUES (?,?)",
                    ("S:" + source_id, part))
        if count % 10_000 == 0:
            connection.commit()
    connection.commit()
    if count != source["native_observations"]:
        raise ValueError("group pass observation count mismatch")
    connection.execute("CREATE TABLE conflicting_group AS SELECT group_key FROM group_part "
                       "GROUP BY group_key HAVING COUNT(*)>1")
    connection.execute("CREATE UNIQUE INDEX conflicting_key ON conflicting_group(group_key)")
    connection.commit()
    conflict_count = connection.execute("SELECT COUNT(*) FROM conflicting_group").fetchone()[0]
    assignment = connection.cursor()
    conflict = connection.cursor()
    label_schema = pq.read_schema(labels_path)
    exclusion_schema = pq.read_schema(input_root / "exclusions.parquet")
    label_sink = _ParquetSink(partial / "labels.parquet", label_schema)
    exclusion_sink = _ParquetSink(partial / "exclusions.parquet", exclusion_schema)
    old_exclusions = {r["observation_id"]: r["reasons"]
                      for r in _rows(input_root / "exclusions.parquet")}
    partition_counts = Counter()
    class_counts = Counter()
    exclusion_counts = Counter()
    for label, provenance, evidence in zip_longest(
        _rows(labels_path), _rows(provenance_path), _rows(evidence_path)):
        if any(x is None for x in (label, provenance, evidence)):
            raise ValueError("input table count mismatch")
        oid = label["observation_id"]
        if oid != provenance["observation_id"] or oid != evidence["observation_id"]:
            raise ValueError("input table identity mismatch")
        row = assignment.execute("SELECT partition FROM row_assignment WHERE observation_id=?", (oid,)).fetchone()
        if row is None:
            raise ValueError("missing prepartition assignment")
        part = row[0]
        reasons = list(old_exclusions.get(oid, ()))
        if part is None:
            reasons.append("BOUNDARY_EMBARGO_OR_SPANNING")
        else:
            if conflict.execute("SELECT 1 FROM conflicting_group WHERE group_key=?",
                                ("T:" + provenance["tuple_group"],)).fetchone():
                reasons.append("CROSS_PARTITION_CONNECTION_GROUP")
            if any(conflict.execute("SELECT 1 FROM conflicting_group WHERE group_key=?",
                                    ("S:" + source_id,)).fetchone()
                   for source_id in evidence["source_rows"]):
                reasons.append("CROSS_PARTITION_SOURCE_GROUP")
        eligible = bool(label["eligible"] and not reasons)
        label["eligible"] = eligible
        label["partition"] = part if eligible else None
        if not eligible:
            label["binary_target"] = None
            label["attack_family"] = None
            exclusion_sink.add({"observation_id": oid, "reasons": reasons})
            exclusion_counts.update(reasons)
        else:
            partition_counts[part] += 1
            if part != "development_diagnostic":
                class_counts[f"{part}:{label['binary_target']}"] += 1
        label_sink.add(label)
    label_sink.close(); exclusion_sink.close(); connection.close()
    for name in ("features_f0_no_iat.parquet", "features_f1_no_iat.parquet",
                 "features_f0_v2.parquet", "features_f1_v2.parquet",
                 "provenance.parquet", "alignment_evidence.parquet"):
        (partial / name).hardlink_to(input_root / name)
    tables = {name: {"sha256": stream_digest(partial / name, "sha256"),
                     "bytes": (partial / name).stat().st_size}
              for name in ("labels.parquet", "exclusions.parquet",
                           "features_f0_no_iat.parquet", "features_f1_no_iat.parquet",
                           "features_f0_v2.parquet", "features_f1_v2.parquet",
                           "provenance.parquet", "alignment_evidence.parquet")}
    result = {"status": "PREFIX31_PARTITIONS_FROZEN_AND_ISOLATED",
        "native_observations": count, "cut1_epoch": float(Decimal(cut1) / NS),
        "cut2_epoch": float(Decimal(cut2) / NS),
        "embargo_seconds_each_side": 120,
        "prepartition_counts": dict(prepartition_counts),
        "eligible_partition_counts": dict(partition_counts),
        "train_and_selection_class_counts": dict(class_counts),
        "diagnostic_class_outcomes_uninspected": True,
        "conflicting_group_count": conflict_count,
        "exclusion_counts": dict(exclusion_counts),
        "source_scan_sha256": stream_digest(scan_path, "sha256"),
        "frozen_plan_sha256": stream_digest(PLAN, "sha256"),
        "source_dataset_report_sha256": stream_digest(input_root / "dataset_report.json", "sha256"),
        "tables": tables}
    write_json(partial / "partition_report.json", result)
    partial.replace(output)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--scan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build(args.input_root, args.scan, args.output)
    print(json.dumps({k: result[k] for k in ("eligible_partition_counts",
        "train_and_selection_class_counts", "conflicting_group_count")}, sort_keys=True))


if __name__ == "__main__":
    main()
