"""Build typed, provenance-separated UNSW native pilot tables from verified replays."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import time

import pyarrow as pa

from intriqo_ml.flow_features import parse_flow_feature_record
from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F0_NO_IAT, F1_NO_IAT, project_no_iat
from .pilot_dataset import F0, F1, _ParquetSink, project_f0_f1
from .unsw_alignment import align, load_attack_gt_prefix, load_original_january_prefix, tuple_key


def _features_schema(names: tuple[str, ...], name: str) -> pa.Schema:
    return pa.schema([("observation_id", pa.string()),
        *((feature, pa.float64()) for feature in names)]).with_metadata({
        b"feature_contract": name.encode(), b"ordered_features": json.dumps(names).encode(),
        b"model_inputs_exclude_observation_id": b"true"})


def build(*, source_csv: Path, gt_csv: Path, v1_path: Path, v2_path: Path,
          receipts_path: Path, replay_report_path: Path, inspection_path: Path,
          boundary_path: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    replay = read_json(replay_report_path)
    inspection = read_json(inspection_path)
    boundary = read_json(boundary_path)
    if (replay["status"] != "COMPLETE" or inspection["scope"] != "COMPLETE_FILE"
            or replay["pcap_sha256"] != inspection["sha256"]
            or replay["receipt_parity"]["status"] != "EXACT"):
        raise ValueError("native replay/source gate failed")
    if boundary["chunk1_packets"] != inspection["counts"]["packets"]:
        raise ValueError("boundary source count mismatch")
    started = time.perf_counter()
    source_index, source_counts = load_original_january_prefix(source_csv)
    gt_index, gt_counts = load_attack_gt_prefix(gt_csv)
    annotation_seconds = time.perf_counter() - started
    v1 = {}
    with v1_path.open("rb") as stream:
        for raw in stream:
            record = parse_flow_feature_record(raw)
            if record.metadata.flow_id in v1:
                raise ValueError("duplicate v1 flow ID")
            v1[record.metadata.flow_id] = record
    output.mkdir(parents=True)
    specs = {
        "features_f0_no_iat.parquet": _features_schema(F0_NO_IAT, "F0-no-IAT"),
        "features_f1_no_iat.parquet": _features_schema(F1_NO_IAT, "F1-no-IAT"),
        "features_f0.parquet": _features_schema(F0, "F0"),
        "features_f1.parquet": _features_schema(F1, "F1"),
        "labels.parquet": pa.schema([("observation_id", pa.string()),
            ("binary_target", pa.int8()), ("attack_family", pa.string()),
            ("alignment_status", pa.string()), ("eligible", pa.bool_())]),
        "provenance.parquet": pa.schema([("observation_id", pa.string()),
            ("capture_parent", pa.string()), ("capture_chunk", pa.string()),
            ("engine_instance_id", pa.string()), ("flow_id", pa.string()),
            ("record_sha256", pa.string()), ("ingest_ordinal", pa.int64()),
            ("received_monotonic_ns", pa.int64()), ("first_seen", pa.string()),
            ("last_seen", pa.string()), ("export_reason", pa.string()),
            ("src_ip", pa.string()), ("src_port", pa.int32()),
            ("dst_ip", pa.string()), ("dst_port", pa.int32()),
            ("protocol", pa.string()), ("tuple_group", pa.string())]),
        "alignment_evidence.parquet": pa.schema([("observation_id", pa.string()),
            ("source_rows", pa.list_(pa.string())), ("gt_rows", pa.list_(pa.string())),
            ("orientation", pa.string()), ("alignment_reason", pa.string()),
            ("source_csv_sha256", pa.string()), ("gt_csv_sha256", pa.string())]),
        "exclusions.parquet": pa.schema([("observation_id", pa.string()),
            ("reasons", pa.list_(pa.string()))]),
    }
    sinks = {name: _ParquetSink(output / name, schema) for name, schema in specs.items()}
    source_hash = stream_digest(source_csv, "sha256")
    gt_hash = stream_digest(gt_csv, "sha256")
    statuses: Counter[str] = Counter()
    eligible: Counter[str] = Counter()
    families: Counter[str] = Counter()
    exclusions: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    samples: dict[str, list[dict]] = defaultdict(list)
    parity_failures = []
    seen_v2 = set()
    fragment_pairs = [(f["pair"][0], tuple(f["pair"][1]), f["t"])
                      for f in boundary["fragments"]]
    boundary_start = float(inspection["first_timestamp_epoch"])
    boundary_end = float(inspection["last_timestamp_epoch"])
    n = 0
    started = time.perf_counter()
    try:
        with v2_path.open("rb") as records, receipts_path.open(encoding="utf-8") as receipts:
            sentinel = object()
            for raw, receipt_line in zip_longest(records, receipts, fillvalue=sentinel):
                if raw is sentinel or receipt_line is sentinel:
                    raise ValueError("v2/receipt count mismatch")
                n += 1
                receipt = json.loads(receipt_line)
                record = parse_flow_feature_record_v2(raw)
                m = record.metadata
                if receipt["record_sha256"] != hashlib.sha256(raw.rstrip(b"\n")).hexdigest():
                    raise ValueError("v2/receipt hash mismatch")
                if (receipt["flow_id"] != m.flow_id or receipt["engine_instance_id"] != m.engine_instance_id
                        or receipt["ingest_ordinal"] != n or receipt["validation_outcome"] != "VALID"):
                    raise ValueError("v2/receipt identity mismatch")
                old = v1.get(m.flow_id)
                if old is None:
                    parity_failures.append(m.flow_id)
                    raise ValueError("v2 flow missing from v1")
                left, right = old.metadata.model_dump(), m.model_dump()
                left.pop("engine_instance_id"); right.pop("engine_instance_id")
                if left != right or old.features.model_dump() != record.measurements.model_dump():
                    parity_failures.append(m.flow_id)
                    raise ValueError("v1/v2 metadata or measurement parity failed")
                seen_v2.add(m.flow_id)
                observation_id = "/".join((receipt["collection_run_id"],
                    receipt["stream_epoch"], m.engine_instance_id, m.flow_id))
                f0_no, f1_no = project_no_iat(old)
                f0, f1 = project_f0_f1(record)
                for filename, names, values in (
                    ("features_f0_no_iat.parquet", F0_NO_IAT, f0_no),
                    ("features_f1_no_iat.parquet", F1_NO_IAT, f1_no),
                    ("features_f0.parquet", F0, f0),
                    ("features_f1.parquet", F1, f1),
                ):
                    sinks[filename].add({"observation_id": observation_id,
                        **dict(zip(names, values, strict=True))})
                a = align(m, source_index, gt_index)
                statuses[a["status"]] += 1
                why = []
                if a["binary_target"] is None:
                    why.append(a["status"])
                first_s, last_s = a["first_ns"] / 1e9, a["last_ns"] / 1e9
                if first_s < boundary_start + 60 or last_s > boundary_end - 60:
                    why.append("CHUNK_BOUNDARY_CENSORING")
                if m.export_reason == "shutdown_flush":
                    why.append("SHUTDOWN_FLUSH_CENSORING")
                pair = (6 if m.network.protocol == "TCP" else
                        17 if m.network.protocol == "UDP" else 1,
                        tuple(sorted((m.network.src_ip, m.network.dst_ip))))
                if any(pair[0] == proto and pair[1] == ips
                       and first_s <= t + 60 and last_s >= t - 60
                       for proto, ips, t in fragment_pairs):
                    why.append("FRAGMENT_PAIR_TIME_QUARANTINE")
                allowed = not why
                if allowed:
                    eligible[str(a["binary_target"])] += 1
                    if a["attack_family"]:
                        families[a["attack_family"]] += 1
                else:
                    for x in why: exclusions[x] += 1
                reasons[a["reason"]] += 1
                sinks["labels.parquet"].add({"observation_id": observation_id,
                    "binary_target": a["binary_target"] if allowed else None,
                    "attack_family": a["attack_family"] if allowed else None,
                    "alignment_status": a["status"], "eligible": allowed})
                tuple_group = json.dumps(tuple_key(m.network.src_ip, m.network.src_port,
                    m.network.dst_ip, m.network.dst_port, m.network.protocol))
                sinks["provenance.parquet"].add({"observation_id": observation_id,
                    "capture_parent": "unsw-20150122", "capture_chunk": "1.pcap",
                    "engine_instance_id": m.engine_instance_id, "flow_id": m.flow_id,
                    "record_sha256": receipt["record_sha256"],
                    "ingest_ordinal": n, "received_monotonic_ns": receipt["received_monotonic_ns"],
                    "first_seen": m.first_seen, "last_seen": m.timestamp,
                    "export_reason": m.export_reason, "src_ip": m.network.src_ip,
                    "src_port": m.network.src_port, "dst_ip": m.network.dst_ip,
                    "dst_port": m.network.dst_port, "protocol": m.network.protocol,
                    "tuple_group": tuple_group})
                sinks["alignment_evidence.parquet"].add({"observation_id": observation_id,
                    "source_rows": a["source_rows"], "gt_rows": a["gt_rows"],
                    "orientation": a["orientation"], "alignment_reason": a["reason"],
                    "source_csv_sha256": source_hash, "gt_csv_sha256": gt_hash})
                if why:
                    sinks["exclusions.parquet"].add({"observation_id": observation_id,
                        "reasons": why})
                if len(samples[a["status"]]) < 3:
                    samples[a["status"]].append({"observation_id": observation_id,
                        "source_rows": a["source_rows"], "gt_rows": a["gt_rows"],
                        "reason": a["reason"], "excluded": why})
        if set(v1) != seen_v2:
            raise ValueError("v1-only native flow IDs require separate no-IAT audit")
    except Exception:
        for sink in sinks.values(): sink.abort()
        raise
    for sink in sinks.values(): sink.close()
    elapsed = time.perf_counter() - started
    report = {"status": "DIAGNOSTIC_PILOT_NATIVE_ADMISSION_BLOCKED",
        "native_observations": n, "v1_v2_common_parity": "EXACT",
        "v1_only": 0, "v2_only": 0, "full_iat_valid_records": n,
        "status_counts": dict(statuses), "eligible_binary_counts": dict(eligible),
        "eligible_family_counts": dict(families), "exclusion_counts": dict(exclusions),
        "alignment_reason_counts": dict(reasons), "sample_audit": samples,
        "source_counts": source_counts, "gt_counts": gt_counts,
        "annotation_load_wall_seconds": annotation_seconds,
        "dataset_build_wall_seconds": elapsed,
        "source_csv_sha256": source_hash, "gt_csv_sha256": gt_hash,
        "v1_sha256": stream_digest(v1_path, "sha256"),
        "v2_sha256": stream_digest(v2_path, "sha256"),
        "tables": {name: {"path": str(output / name),
            "sha256": stream_digest(output / name, "sha256")}
            for name in specs}}
    write_json(output / "pilot_dataset_report.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-csv", "gt-csv", "v1-path", "v2-path", "receipts-path",
                 "replay-report-path", "inspection-path", "boundary-path", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = build(**vars(args))
    print(json.dumps({key: result[key] for key in ("native_observations",
        "status_counts", "eligible_binary_counts", "exclusion_counts")}, sort_keys=True))


if __name__ == "__main__":
    main()
