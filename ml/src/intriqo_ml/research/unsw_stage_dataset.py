"""Streaming, provenance-separated January native development tables."""

from __future__ import annotations

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import resource
import time

import pyarrow as pa

from intriqo_ml.flow_features import parse_flow_feature_record
from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F0_NO_IAT, F1_NO_IAT, project_no_iat
from .pilot_dataset import F0, F1, _ParquetSink, project_f0_f1
from .unsw_alignment import tuple_key
from .unsw_january_index import JanuaryIndex


def _features_schema(names: tuple[str, ...], contract: str) -> pa.Schema:
    return pa.schema([("observation_id", pa.string()),
        *((name, pa.float64()) for name in names)]).with_metadata({
            b"feature_contract": contract.encode(),
            b"ordered_features": json.dumps(names).encode(),
            b"predictor_columns": b"feature columns only"})


def _quarantine(path: Path) -> tuple[dict[tuple[int, tuple[str, str]], list[float]], list[float]]:
    affected = defaultdict(list)
    unidentifiable = []
    with path.open() as source:
        for raw in source:
            row = json.loads(raw)
            info = row["packet_info"]
            if all(k in info for k in ("protocol_number", "src_ip", "dst_ip")):
                affected[(info["protocol_number"],
                    tuple(sorted((info["src_ip"], info["dst_ip"]))))].append(
                    float(row["timestamp_epoch"]))
            else:
                unidentifiable.append(float(row["timestamp_epoch"]))
    for times in affected.values(): times.sort()
    unidentifiable.sort()
    return affected, unidentifiable


def _near_exclusion(times: list[float], first_s: float, last_s: float) -> bool:
    index = bisect_left(times, first_s - 60)
    return index < len(times) and times[index] <= last_s + 60


def build(stage_root: Path, index_root: Path, output: Path, *, february: bool = False) -> dict:
    """Every replay record is joined with its receipt and written in bounded batches."""
    if output.exists() or output.with_name(output.name + ".partial").exists():
        raise FileExistsError(output)
    stage = read_json(stage_root / "stage_report.json")
    source_chunks = stage["source_chunks"]
    summarize_label_outcomes = february or source_chunks <= 5
    stage_status = ("COMPLETE_CONTINUOUS_FEBRUARY_PARENT_STAGE" if february
                    else "COMPLETE_CONTINUOUS_JANUARY_PARENT_STAGE")
    if stage["status"] != stage_status:
        raise ValueError("unqualified stage")
    for schema in ("v1", "v2"):
        report = stage["replays"][schema]
        if report["status"] != "COMPLETE" or report["receipt_parity"]["status"] != "EXACT":
            raise ValueError(f"unqualified {schema} replay")
    if stage["replays"]["v1"]["engine_sha256"] != stage["replays"]["v2"]["engine_sha256"]:
        raise ValueError("engine builds differ")
    partial = output.with_name(output.name + ".partial")
    partial.mkdir(parents=True)
    names = {
        "features_f0_no_iat.parquet": _features_schema(F0_NO_IAT, "F0-no-IAT/v1"),
        "features_f1_no_iat.parquet": _features_schema(F1_NO_IAT, "F1-no-IAT/v1"),
        "features_f0_v2.parquet": _features_schema(F0, "F0/v2"),
        "features_f1_v2.parquet": _features_schema(F1, "F1/v2"),
        "labels.parquet": pa.schema([("observation_id", pa.string()),
            ("binary_target", pa.int8()), ("attack_family", pa.string()),
            ("alignment_status", pa.string()), ("eligible", pa.bool_()),
            ("partition", pa.string())]),
        "provenance.parquet": pa.schema([("observation_id", pa.string()),
            ("parent", pa.string()), ("flow_id", pa.string()),
            ("engine_instance_id", pa.string()), ("engine_sha256", pa.string()),
            ("feature_schema", pa.string()), ("record_sha256", pa.string()),
            ("ingest_ordinal", pa.int64()), ("first_seen", pa.string()),
            ("last_seen", pa.string()), ("export_reason", pa.string()),
            ("tuple_group", pa.string()), ("src_ip", pa.string()),
            ("src_port", pa.int32()), ("dst_ip", pa.string()),
            ("dst_port", pa.int32()), ("protocol", pa.string())]),
        "alignment_evidence.parquet": pa.schema([("observation_id", pa.string()),
            ("source_rows", pa.list_(pa.string())), ("gt_rows", pa.list_(pa.string())),
            ("orientation", pa.string()), ("reason", pa.string())]),
        "exclusions.parquet": pa.schema([("observation_id", pa.string()),
            ("reasons", pa.list_(pa.string()))]),
    }
    sinks = {name: _ParquetSink(partial / name, schema) for name, schema in names.items()}
    index_report = read_json(index_root / "index_report.json")
    expected_index = ("FEBRUARY_INTERVAL_FILTERED_ANNOTATION_INDEX" if february
                      else "JANUARY_DATE_FILTERED_ANNOTATION_INDEX")
    if index_report["status"] != expected_index:
        raise ValueError("index not date filtered")
    db_path = index_root / ("february_annotations.sqlite" if february else "january_annotations.sqlite")
    if february and stream_digest(db_path, "sha256") != index_report["db_sha256"]:
        raise ValueError("February annotation index fingerprint changed")
    index = JanuaryIndex(db_path)
    quarantine, global_quarantine = _quarantine(stage_root / "packet_exclusions.jsonl")
    first_capture = float(stage["preparation"]["chunks"][0]["first_timestamp_epoch"])
    last_capture = float(stage["preparation"]["chunks"][-1]["last_timestamp_epoch"])
    statuses = Counter(); eligible = Counter(); families = Counter(); exclusions = Counter()
    excluded_support = Counter()
    samples = defaultdict(list)
    seen = set()
    count = 0
    started = time.perf_counter()
    paths = [stage_root / f"replay-{schema}" / f"native_features_{schema}.jsonl"
             for schema in ("v1", "v2")]
    receipt_path = stage_root / "replay-v1/observation_receipts.jsonl"
    try:
        with paths[0].open("rb") as v1, paths[1].open("rb") as v2, receipt_path.open() as receipts:
            sentinel = object()
            for raw1, raw2, receipt_line in zip_longest(v1, v2, receipts, fillvalue=sentinel):
                if sentinel in (raw1, raw2, receipt_line):
                    raise ValueError("v1/v2/receipt row count mismatch")
                count += 1
                left = parse_flow_feature_record(raw1)
                right = parse_flow_feature_record_v2(raw2)
                receipt = json.loads(receipt_line)
                lm, rm = left.metadata.model_dump(), right.metadata.model_dump()
                lm.pop("engine_instance_id"); rm.pop("engine_instance_id")
                if lm != rm or left.features.model_dump() != right.measurements.model_dump():
                    raise ValueError(f"v1/v2 metadata or measurement mismatch at row {count}")
                m = left.metadata
                if (receipt["flow_id"] != m.flow_id or
                    receipt["engine_instance_id"] != m.engine_instance_id or
                    receipt["ingest_ordinal"] != count or
                    receipt["record_sha256"] != hashlib.sha256(raw1.rstrip(b"\n")).hexdigest() or
                    receipt["validation_outcome"] != "VALID"):
                    raise ValueError(f"v1/receipt mismatch at row {count}")
                oid = "/".join((receipt["collection_run_id"], receipt["stream_epoch"],
                                 m.engine_instance_id, m.flow_id))
                if oid in seen:
                    raise ValueError("duplicate observation identity")
                seen.add(oid)
                f0, f1 = project_no_iat(left)
                v2f0, v2f1 = project_f0_f1(right)
                for name, fields, values in (
                    ("features_f0_no_iat.parquet", F0_NO_IAT, f0),
                    ("features_f1_no_iat.parquet", F1_NO_IAT, f1),
                    ("features_f0_v2.parquet", F0, v2f0),
                    ("features_f1_v2.parquet", F1, v2f1)):
                    sinks[name].add({"observation_id": oid,
                        **dict(zip(fields, values, strict=True))})
                a = index.align(m)
                if summarize_label_outcomes:
                    statuses[a["status"]] += 1
                why = []
                if a["binary_target"] is None:
                    why.append(a["status"])
                elif february and a["status"] != "EXACT":
                    why.append("CONTEXT_REQUIRES_EXACT_ALIGNMENT")
                first_s, last_s = a["first_ns"] / 1e9, a["last_ns"] / 1e9
                if first_s < first_capture + 60 or last_s > last_capture - 60:
                    why.append("STAGE_EDGE_CENSORING")
                if m.export_reason == "shutdown_flush":
                    why.append("SHUTDOWN_FLUSH_CENSORING")
                proto = {"TCP": 6, "UDP": 17, "ICMP": 1}.get(m.network.protocol)
                ips = tuple(sorted((m.network.src_ip, m.network.dst_ip)))
                if _near_exclusion(quarantine.get((proto, ips), []), first_s, last_s):
                    why.append("EXCLUDED_PACKET_PAIR_TIME_QUARANTINE")
                if _near_exclusion(global_quarantine, first_s, last_s):
                    why.append("UNIDENTIFIABLE_PACKET_TIME_QUARANTINE")
                allowed = not why
                if allowed and summarize_label_outcomes:
                    eligible[str(a["binary_target"])] += 1
                    if a["attack_family"]: families[a["attack_family"]] += 1
                elif not allowed and summarize_label_outcomes:
                    exclusions.update(why)
                    if february:
                        label = a["binary_target"] if a["binary_target"] is not None else "unassigned"
                        for reason in why:
                            excluded_support[f"{reason}:{label}:{a['attack_family'] or 'no_family'}"] += 1
                sinks["labels.parquet"].add({"observation_id": oid,
                    "binary_target": a["binary_target"] if allowed else None,
                    "attack_family": a["attack_family"] if allowed else None,
                    "alignment_status": a["status"], "eligible": allowed,
                    "partition": ("february_evaluation" if february else "training_candidate") if allowed else None})
                net = m.network
                sinks["provenance.parquet"].add({"observation_id": oid,
                    "parent": stage["parent"] if february else "unsw-20150122", "flow_id": m.flow_id,
                    "engine_instance_id": m.engine_instance_id,
                    "engine_sha256": stage["replays"]["v1"]["engine_sha256"],
                    "feature_schema": "flow_features.v1",
                    "record_sha256": receipt["record_sha256"],
                    "ingest_ordinal": count, "first_seen": m.first_seen,
                    "last_seen": m.timestamp, "export_reason": m.export_reason,
                    "tuple_group": json.dumps(tuple_key(net.src_ip, net.src_port,
                        net.dst_ip, net.dst_port, net.protocol), separators=(",", ":")),
                    "src_ip": net.src_ip, "src_port": net.src_port,
                    "dst_ip": net.dst_ip, "dst_port": net.dst_port,
                    "protocol": net.protocol})
                sinks["alignment_evidence.parquet"].add({"observation_id": oid,
                    "source_rows": a["source_rows"], "gt_rows": a["gt_rows"],
                    "orientation": a["orientation"], "reason": a["reason"]})
                if why:
                    sinks["exclusions.parquet"].add({"observation_id": oid, "reasons": why})
                if summarize_label_outcomes and len(samples[a["status"]]) < 3:
                    samples[a["status"]].append({"observation_id": oid,
                        "source_rows": a["source_rows"], "gt_rows": a["gt_rows"],
                        "reason": a["reason"], "exclusions": why})
        if count != stage["replays"]["v1"]["counters"]["feature_records_written"]:
            raise ValueError("dataset/replay flow count mismatch")
    except Exception:
        for sink in sinks.values(): sink.abort()
        index.close()
        raise
    for sink in sinks.values(): sink.close()
    index.close()
    report = {"status": ("FIVE_CHUNK_TRAINING_CANDIDATE_ONLY" if source_chunks == 5
                         else "PREFIX_NATIVE_TABLES_PENDING_PARTITION_ISOLATION"),
        "native_observations": count, "v1_v2_record_parity": "EXACT",
        "receipt_parity": "EXACT", "feature_dimensions": {"F0-no-IAT": 8,
            "F1-no-IAT": 19, "F0-v2": len(F0), "F1-v2": len(F1)},
        "alignment_status_counts": dict(statuses), "eligible_binary_counts": dict(eligible),
        "eligible_family_counts": dict(families), "exclusion_counts": dict(exclusions),
        "sample_audit": samples,
        "label_outcome_summaries_suppressed_until_diagnostic_lock": not summarize_label_outcomes,
        "quarantine_packet_count": sum(map(len, quarantine.values())) + len(global_quarantine),
        "unidentifiable_quarantine_packet_count": len(global_quarantine),
        "partition_counts": {"training_candidate": sum(eligible.values()) if summarize_label_outcomes else None,
            "model_selection": 0, "development_diagnostic": 0},
        "full_partition_gate": ("BLOCKED_STAGE_C_SOURCE_DUPLICATE" if source_chunks == 5
                                else "PENDING_CHRONOLOGICAL_GROUP_ISOLATION"),
        "index_sha256": index_report["db_sha256"],
        "v1_sha256": stream_digest(paths[0], "sha256"),
        "v2_sha256": stream_digest(paths[1], "sha256"),
        "elapsed_seconds": time.perf_counter() - started,
        "tables": {name: {"path": str(output / name),
            "rows": count if name != "exclusions.parquet" else None,
            "bytes": (partial / name).stat().st_size,
            "sha256": stream_digest(partial / name, "sha256")}
            for name in names}}
    if february:
        report.update(status="FEBRUARY_NATIVE_TABLES_VERIFIED",
                      partition_counts={"february_evaluation": sum(eligible.values())},
                      full_partition_gate="PENDING_HELD_OUT_INDEPENDENCE_AND_SEQUENCE_AUDIT",
                      excluded_support_by_reason_class_family=dict(excluded_support),
                      peak_process_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    write_json(partial / "dataset_report.json", report)
    partition_manifest = {"source":
        "research/manifests/phase_04b_january_plan.json",
        "processed_chunks": list(range(1, source_chunks + 1)),
        "status": "TRAINING_CANDIDATE_ONLY",
        "model_selection_rows": 0, "development_diagnostic_rows": 0,
        "reason": ("Stage C blocked before continuous extraction" if source_chunks == 5
                   else "Phase 4C prefix awaits chronological group isolation")}
    if february:
        partition_manifest = {"source": "research/NATIVE_HELDOUT_EVALUATION_PROTOCOL.md",
                              "processed_chunks": list(range(1, source_chunks + 1)),
                              "status": "FEBRUARY_HELD_OUT_AUDIT_PENDING"}
    write_json(partial / "partition_manifest.json", partition_manifest)
    partial.replace(output)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage-root", type=Path, required=True)
    parser.add_argument("--index-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--february", action="store_true")
    args = parser.parse_args()
    result = build(args.stage_root, args.index_root, args.output, february=args.february)
    print(json.dumps({k: result[k] for k in ("native_observations",
        "alignment_status_counts", "eligible_binary_counts", "partition_counts")}, sort_keys=True))


if __name__ == "__main__":
    main()
