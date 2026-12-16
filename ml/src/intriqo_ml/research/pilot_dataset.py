"""Build separate, bounded native feature, source-label and provenance tables."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import hashlib
import json
import logging
import math
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.flow_features_v2 import (
    FEATURES_V2, FlowFeatureRecordV2, parse_flow_feature_record_v2,
    project_flow_features_v2,
)
from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .dataset_qualification import read_json, write_json
from .genis_alignment import _epoch_ns, align_record, load_annotations

LOG = logging.getLogger(__name__)

F0 = FEATURES_V2
F1_EXTRA = ("byte_count", "bytes_per_second", "min_direction_mean_ipv4_bytes",
    "max_direction_mean_ipv4_bytes", "rst_packet_fraction", "initial_syn_packet_fraction",
    "syn_ack_packet_fraction", "ack_only_packet_fraction", "tcp_handshake_started",
    "tcp_syn_ack_seen", "tcp_handshake_completed")
F1 = (*F0, *F1_EXTRA)


def project_f0_f1(record: FlowFeatureRecordV2) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """F1 is F0 plus eleven existing native measurement equations."""
    f0 = project_flow_features_v2(record)
    m = record.measurements
    n = m.packet_count
    if n < 1 or n > 1 << 53 or m.byte_count > 1 << 53:
        raise ValueError("native count outside research projection range")
    forward = m.fwd_byte_count / m.fwd_packet_count if m.fwd_packet_count else 0.0
    reverse = m.rev_byte_count / m.rev_packet_count if m.rev_packet_count else 0.0
    extra = (float(m.byte_count), m.bytes_per_second, min(forward, reverse), max(forward, reverse),
        m.rst_count / n, m.initial_syn_count / n, m.syn_ack_count / n, m.ack_count / n,
        float(m.tcp_handshake_started), float(m.tcp_syn_ack_seen), float(m.tcp_handshake_completed))
    projected = (*f0, *extra)
    if len(projected) != 20 or not all(math.isfinite(x) and x >= 0 for x in projected):
        raise ValueError("invalid F0/F1 projected scalar")
    if not (0 <= projected[11] <= projected[12] <= 65535):
        raise ValueError("directional packet mean outside IPv4 range")
    return f0, projected


class _ParquetSink:
    def __init__(self, path: Path, schema: pa.Schema) -> None:
        self.path = path
        self.temporary = path.with_suffix(path.suffix + ".partial")
        self.schema = schema
        self.writer = pq.ParquetWriter(self.temporary, schema, compression="zstd")
        self.rows: list[dict[str, Any]] = []

    def add(self, row: dict[str, Any]) -> None:
        self.rows.append(row)
        if len(self.rows) >= 2048:
            self.flush()

    def flush(self) -> None:
        if self.rows:
            self.writer.write_table(pa.Table.from_pylist(self.rows, schema=self.schema))
            self.rows.clear()

    def close(self) -> None:
        self.flush()
        self.writer.close()
        self.temporary.replace(self.path)

    def abort(self) -> None:
        self.writer.close()
        self.temporary.unlink(missing_ok=True)


def _schemas() -> tuple[pa.Schema, pa.Schema, pa.Schema]:
    features = pa.schema([("observation_id", pa.string()),
        *((name, pa.float64()) for name in F1)]).with_metadata({
            b"f0_fields": json.dumps(F0).encode(), b"f1_fields": json.dumps(F1).encode(),
            b"feature_schema": b"intriqo.research.native.F0_F1.v1",
            b"model_input_fields_only": b"F0/F1 fields exclude observation_id"})
    labels = pa.schema([("observation_id", pa.string()), ("alignment_status", pa.string()),
        ("binary_target", pa.string()), ("source_label", pa.string()),
        ("attack_family", pa.string()), ("annotation_rows", pa.list_(pa.int32())),
        ("orientation", pa.string()), ("alignment_reason", pa.string()),
        ("eligible", pa.bool_())])
    provenance = pa.schema([("observation_id", pa.string()), ("capture_id", pa.string()),
        ("session_id", pa.string()), ("parent_group", pa.string()),
        ("collection_run_id", pa.string()), ("stream_epoch", pa.string()),
        ("engine_instance_id", pa.string()), ("flow_id", pa.string()),
        ("record_sha256", pa.string()), ("line_number", pa.int64()),
        ("ingest_ordinal", pa.int64()), ("received_at_utc", pa.string()),
        ("received_monotonic_ns", pa.int64()), ("observed_while_engine_running", pa.bool_()),
        ("packet_first_at", pa.string()), ("packet_last_at", pa.string()),
        ("export_reason", pa.string()), ("src_ip", pa.string()), ("dst_ip", pa.string()),
        ("src_port", pa.int32()), ("dst_port", pa.int32()), ("protocol", pa.string()),
        ("feature_validation_outcome", pa.string()), ("exclusion_reason", pa.string())])
    return features, labels, provenance


def build_capture_dataset(*, capture: dict[str, Any], pilot: dict[str, Any],
                          alignment_config: dict[str, Any], run_root: Path,
                          annotations: list[Any], source_verified: bool) -> dict[str, Any]:
    run_dir = run_root / capture["capture_id"]
    replay = read_json(run_dir / "replay_report.json")
    inspection = read_json(Path(pilot["derived_root"]) / capture["capture_id"] / "full_capture_inspection.json")
    capture_start = _epoch_ns(inspection["first_timestamp_epoch"])
    capture_end = _epoch_ns(inspection["last_timestamp_epoch"])
    output = run_dir / "dataset"
    if output.exists():
        raise FileExistsError(output)
    output.mkdir()
    schemas = _schemas()
    sinks = [_ParquetSink(output / name, schema) for name, schema in zip(
        ("features.parquet", "labels.parquet", "provenance.parquet"), schemas)]
    status_counts: Counter[str] = Counter()
    class_counts: Counter[str] = Counter()
    feature_counts: Counter[str] = Counter()
    by_protocol: Counter[str] = Counter()
    by_label: Counter[str] = Counter()
    by_reason: Counter[str] = Counter()
    audit: dict[str, list[dict[str, Any]]] = defaultdict(list)
    pairs: Counter[tuple[str, str]] = Counter()
    all_pairs: set[tuple[str, str]] = set()
    repeated_pairs: set[tuple[str, str]] = set()
    stream_epochs: set[str] = set()
    current_epoch: str | None = None
    history_resets = 0
    history_lengths: Counter[int] = Counter()
    try:
        with (run_dir / "native_features_v2.jsonl").open("rb") as raw_file, \
             (run_dir / "observation_receipts.jsonl").open(encoding="utf-8") as receipt_file:
            sentinel = object()
            for raw, receipt_line in zip_longest(raw_file, receipt_file, fillvalue=sentinel):
                if raw is sentinel or receipt_line is sentinel:
                    raise ValueError("native lines and receipt lines differ in count")
                receipt = json.loads(receipt_line)
                epoch = receipt["stream_epoch"]
                if current_epoch is not None and epoch != current_epoch:
                    history_resets += 1
                    pairs.clear()
                current_epoch = epoch
                stream_epochs.add(epoch)
                if hashlib.sha256(raw.rstrip(b"\n")).hexdigest() != receipt["record_sha256"]:
                    raise ValueError("receipt raw record hash mismatch")
                if receipt["validation_outcome"] not in ("VALID", "DUPLICATE"):
                    raise ValueError("invalid native record in pilot; manual quarantine required")
                record = parse_flow_feature_record_v2(raw)
                observation_id = "/".join((receipt["collection_run_id"], capture["capture_id"],
                    receipt["stream_epoch"], record.metadata.engine_instance_id, record.metadata.flow_id))
                if receipt["engine_instance_id"] != record.metadata.engine_instance_id or receipt["flow_id"] != record.metadata.flow_id:
                    raise ValueError("receipt identity differs from native record")
                feature_validation = "VALID"
                exclusion = None
                try:
                    _, f1 = project_f0_f1(record)
                    sinks[0].add({"observation_id": observation_id,
                        **dict(zip(F1, f1))})
                    feature_counts["VALID_F0_F1"] += 1
                except ValueError as exc:
                    feature_validation = "REJECTED"
                    exclusion = str(exc)
                    feature_counts["REJECTED_F0_F1"] += 1
                alignment = align_record(record, capture_id=capture["capture_id"],
                    capture_start_ns=capture_start, capture_end_ns=capture_end,
                    annotations=annotations, config=alignment_config,
                    source_verified=source_verified,
                    duplicate=receipt["validation_outcome"] == "DUPLICATE")
                if feature_validation != "VALID":
                    alignment = type(alignment)("REJECTED", None, None, None, (), None, 0,
                        "native F0/F1 projection rejected", False)
                sinks[1].add({"observation_id": observation_id, "alignment_status": alignment.status,
                    "binary_target": alignment.binary_target, "source_label": alignment.source_label,
                    "attack_family": alignment.attack_family,
                    "annotation_rows": list(alignment.annotation_rows), "orientation": alignment.orientation,
                    "alignment_reason": alignment.reason, "eligible": alignment.eligible})
                m = record.metadata
                sinks[2].add({"observation_id": observation_id, "capture_id": capture["capture_id"],
                    "session_id": capture["capture_session_id"], "parent_group": capture["parent_group"],
                    "collection_run_id": receipt["collection_run_id"], "stream_epoch": receipt["stream_epoch"],
                    "engine_instance_id": m.engine_instance_id, "flow_id": m.flow_id,
                    "record_sha256": receipt["record_sha256"], "line_number": receipt["line_number"],
                    "ingest_ordinal": receipt["ingest_ordinal"], "received_at_utc": receipt["received_at_utc"],
                    "received_monotonic_ns": receipt["received_monotonic_ns"],
                    "observed_while_engine_running": receipt["observed_while_engine_running"],
                    "packet_first_at": m.first_seen, "packet_last_at": m.timestamp,
                    "export_reason": m.export_reason, "src_ip": m.network.src_ip,
                    "dst_ip": m.network.dst_ip, "src_port": m.network.src_port,
                    "dst_port": m.network.dst_port, "protocol": m.network.protocol,
                    "feature_validation_outcome": feature_validation,
                    "exclusion_reason": exclusion or (None if alignment.eligible else alignment.reason)})
                status_counts[alignment.status] += 1
                class_counts[alignment.binary_target or "UNLABELLED"] += 1
                by_protocol[f"{m.network.protocol}:{alignment.status}"] += 1
                by_label[f"{alignment.source_label or 'NONE'}:{alignment.status}"] += 1
                by_reason[f"{m.export_reason}:{alignment.status}"] += 1
                if len(audit[alignment.status]) < 3 or alignment.orientation == "REVERSE" and len(audit["REVERSE"]) < 3:
                    case = {"observation_id": observation_id, "capture_id": capture["capture_id"],
                        "first_seen": m.first_seen, "last_seen": m.timestamp,
                        "tuple": m.network.model_dump(), **alignment.as_dict()}
                    if len(audit[alignment.status]) < 3:
                        audit[alignment.status].append(case)
                    if alignment.orientation == "REVERSE" and len(audit["REVERSE"]) < 3:
                        audit["REVERSE"].append(case)
                pair = tuple(sorted((m.network.src_ip, m.network.dst_ip)))
                pairs[pair] += 1
                all_pairs.add(pair)
                if pairs[pair] > 1:
                    repeated_pairs.add(pair)
                history_lengths[min(pairs[pair], 32)] += 1
    except Exception:
        for sink in sinks:
            sink.abort()
        raise
    else:
        for sink in sinks:
            sink.close()
    write_json(output / "audit_cases.json", dict(audit))
    report = {"capture_id": capture["capture_id"], "replay_status": replay["status"],
        "native_records": sum(status_counts.values()), "feature_validation": dict(feature_counts),
        "alignment_status": dict(status_counts), "binary_targets": dict(class_counts),
        "eligible_labelled": sum(status_counts[x] for x in ("EXACT", "QUALIFIED")),
        "excluded_labelled_or_unknown": sum(status_counts[x] for x in ("PARTIAL", "AMBIGUOUS", "UNKNOWN", "REJECTED")),
        "by_protocol_status": dict(by_protocol), "by_source_label_status": dict(by_label),
        "by_export_reason_status": dict(by_reason),
        "repeated_endpoint_pairs": len(repeated_pairs),
        "endpoint_pairs": len(all_pairs), "cold_starts": history_lengths[1],
        "history_length_counts_capped_32": {str(k): v for k, v in sorted(history_lengths.items())},
        "history_4_or_more": sum(v for k, v in history_lengths.items() if k >= 4),
        "history_8_or_more": sum(v for k, v in history_lengths.items() if k >= 8),
        "history_resets": history_resets, "stream_epochs": len(stream_epochs),
        "history_basis": "receipt-order only; unpaced offline replay",
        "training_admission": "BLOCKED" if replay["status"] != "COMPLETE" else "PILOT_ONLY",
        "artifacts": {name: str(output / name) for name in
            ("features.parquet", "labels.parquet", "provenance.parquet", "audit_cases.json")}}
    write_json(output / "dataset_report.json", report)
    LOG.info("dataset %s: %d observations; %d aligned", capture["capture_id"],
             report["native_records"], report["eligible_labelled"])
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("research/manifests/phase_02b_pilot_manifest.json"))
    parser.add_argument("--alignment-config", type=Path, default=Path("configs/research/genis_alignment.json"))
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    pilot = read_json(args.manifest)
    root = Path(pilot["derived_root"])
    verification = read_json(root / "selected_source_verification.json")
    if verification["archive_md5"] != pilot["source_archive"]["published_md5"]:
        raise ValueError("source verification receipt does not match frozen archive")
    verified = {c["capture_id"] for c in verification["captures"] if c["status"] == "SOURCE_CHECKSUM_VERIFIED"}
    annotation = Path(pilot["annotations"]["path"])
    if hashlib.sha256(annotation.read_bytes()).hexdigest() != pilot["annotations"]["sha256"]:
        raise ValueError("annotation changed after pilot freeze")
    annotations = load_annotations(annotation)
    config = read_json(args.alignment_config)
    run_root = root / args.run_id
    reports = [build_capture_dataset(capture=cap, pilot=pilot, alignment_config=config,
        run_root=run_root, annotations=annotations, source_verified=cap["capture_id"] in verified)
        for cap in pilot["captures"]]
    write_json(run_root / "pilot_dataset_summary.json", {"run_id": args.run_id,
        "reports": reports, "alignment_config": str(args.alignment_config)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
