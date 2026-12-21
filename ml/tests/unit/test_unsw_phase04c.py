"""Chronological embargo and partition-boundary contracts."""

from datetime import datetime, timezone
import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.research.unsw_prefix_partitions import NS, _time_partition
from intriqo_ml.research.unsw_prefix_partitions import build as build_partitions


def test_120_second_embargo_and_whole_interval_partition():
    first_cut, second_cut = 1000 * NS, 2000 * NS
    assert _time_partition(100 * NS, 879 * NS, first_cut, second_cut) == "training"
    assert _time_partition(100 * NS, 880 * NS, first_cut, second_cut) is None
    assert _time_partition(1121 * NS, 1879 * NS, first_cut, second_cut) == "model_selection"
    assert _time_partition(1120 * NS, 1879 * NS, first_cut, second_cut) is None
    assert _time_partition(1121 * NS, 1880 * NS, first_cut, second_cut) is None
    assert _time_partition(2121 * NS, 2300 * NS, first_cut, second_cut) == "development_diagnostic"
    assert _time_partition(2120 * NS, 2300 * NS, first_cut, second_cut) is None
    assert _time_partition(800 * NS, 2200 * NS, first_cut, second_cut) is None
    assert _time_partition(300 * NS, 200 * NS, first_cut, second_cut) is None


def test_connection_group_crossing_partition_excludes_both_sides(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "dataset_report.json").write_text(json.dumps({
        "status": "PREFIX_NATIVE_TABLES_PENDING_PARTITION_ISOLATION",
        "native_observations": 3}))
    def timestamp(seconds: int) -> str:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ".000000000Z"
    pq.write_table(pa.table({"observation_id": ["a", "b", "c"],
        "binary_target": pa.array([0, 1, 0], type=pa.int8()),
        "attack_family": [None, "DoS", None],
        "alignment_status": ["EXACT"] * 3, "eligible": [True] * 3,
        "partition": ["training_candidate"] * 3}), source / "labels.parquet")
    pq.write_table(pa.table({"observation_id": ["a", "b", "c"],
        "first_seen": [timestamp(n) for n in (100, 1121, 2121)],
        "last_seen": [timestamp(n) for n in (200, 1200, 2200)],
        "tuple_group": ["shared", "shared", "isolated"]}), source / "provenance.parquet")
    pq.write_table(pa.table({"observation_id": ["a", "b", "c"],
        "source_rows": [["s1"], ["s2"], ["s3"]]}), source / "alignment_evidence.parquet")
    pq.write_table(pa.table({"observation_id": pa.array([], type=pa.string()),
        "reasons": pa.array([], type=pa.list_(pa.string()))}), source / "exclusions.parquet")
    for name in ("features_f0_no_iat.parquet", "features_f1_no_iat.parquet",
                 "features_f0_v2.parquet", "features_f1_v2.parquet"):
        pq.write_table(pa.table({"observation_id": ["a", "b", "c"]}), source / name)
    chunks = [{"last_timestamp_epoch": 1000.0 if n == 20 else 2000.0 if n == 25 else 0.0}
              for n in range(1, 32)]
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"status": "COMPLETE_STRUCTURAL_SCAN",
        "numbers": list(range(1, 32)), "chunks": chunks}))
    result = build_partitions(source, scan, tmp_path / "partitions")
    assert result["eligible_partition_counts"] == {"development_diagnostic": 1}
    assert result["exclusion_counts"]["CROSS_PARTITION_CONNECTION_GROUP"] == 2
