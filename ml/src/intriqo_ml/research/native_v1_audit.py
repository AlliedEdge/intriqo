"""Compare independent v1/v2 replays and project separate no-IAT research features."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import math
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.flow_features import FlowFeatureRecord, parse_flow_feature_record
from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2

from .dataset_qualification import read_json, stream_digest, write_json
from .genis_alignment import _epoch_ns, align_record, load_annotations
from .pilot_dataset import F0, F1_EXTRA
from .pilot_dataset import project_f0_f1


F0_NO_IAT = F0[:-1]
F1_NO_IAT = (*F0_NO_IAT, *F1_EXTRA)


def project_no_iat(record: FlowFeatureRecord) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """Use validated v1 measurements; never synthesize an IAT scalar."""
    m = record.features
    n, b = m.packet_count, m.byte_count
    if n < 1 or n > 1 << 53 or b > 1 << 53 or b == 0:
        raise ValueError("native count outside research projection range")
    fwd_mean = m.fwd_byte_count / m.fwd_packet_count if m.fwd_packet_count else 0.0
    rev_mean = m.rev_byte_count / m.rev_packet_count if m.rev_packet_count else 0.0
    f0 = (m.duration_seconds, float(n), m.packets_per_second,
          min(m.fwd_packet_count, m.rev_packet_count) / n,
          m.bytes_per_packet, abs(m.fwd_byte_count - m.rev_byte_count) / b,
          m.syn_count / n, m.fin_count / n)
    extra = (float(b), m.bytes_per_second, min(fwd_mean, rev_mean), max(fwd_mean, rev_mean),
             m.rst_count / n, m.initial_syn_count / n, m.syn_ack_count / n,
             m.ack_count / n, float(m.tcp_handshake_started), float(m.tcp_syn_ack_seen),
             float(m.tcp_handshake_completed))
    f1 = (*f0, *extra)
    if len(f0) != 8 or len(f1) != 19 or not all(math.isfinite(x) and x >= 0 for x in f1):
        raise ValueError("invalid no-IAT projection")
    if not 0 <= f1[10] <= f1[11] <= 65535:
        raise ValueError("directional mean outside IPv4 range")
    return f0, f1


def _records(path: Path, schema: str, *, bound: int = 100_000) -> dict[str, Any]:
    parser = parse_flow_feature_record if schema == "v1" else parse_flow_feature_record_v2
    rows: dict[str, Any] = {}
    with path.open("rb") as source:
        for raw in source:
            record = parser(raw)
            flow_id = record.metadata.flow_id
            if flow_id in rows or len(rows) >= bound:
                raise ValueError("duplicate flow ID or audit bound exceeded")
            rows[flow_id] = record
    return rows


def audit_v1_v2(*, v1_path: Path, v2_path: Path, capture_id: str,
                inspection_path: Path, annotations_path: Path, config_path: Path,
                output_path: Path, features_path: Path) -> dict[str, Any]:
    v1 = _records(v1_path, "v1")
    v2 = _records(v2_path, "v2")
    common = set(v1) & set(v2)
    parity_errors: list[str] = []
    for flow_id in common:
        left, right = v1[flow_id], v2[flow_id]
        a, b = left.metadata.model_dump(), right.metadata.model_dump()
        a.pop("engine_instance_id")
        b.pop("engine_instance_id")
        if a != b or left.features.model_dump() != right.measurements.model_dump():
            parity_errors.append(flow_id)
            continue
        v1_f0, v1_f1 = project_no_iat(left)
        v2_f0, v2_f1 = project_f0_f1(right)
        if (any(abs(x - y) > 1e-9 * max(1.0, abs(y)) for x, y in zip(v1_f0, v2_f0[:-1]))
                or any(abs(x - y) > 1e-9 * max(1.0, abs(y)) for x, y in
                       zip(v1_f1, (*v2_f1[:8], *v2_f1[9:])))):
            parity_errors.append(flow_id)
    if parity_errors:
        raise ValueError(f"v1/v2 native measurement parity failed: {parity_errors[:5]}")
    if set(v2) - set(v1):
        raise ValueError("v2 contains flow IDs absent from v1")
    inspection = read_json(inspection_path)
    config = read_json(config_path)
    annotations = load_annotations(annotations_path)
    start = _epoch_ns(inspection["first_timestamp_epoch"])
    end = _epoch_ns(inspection["last_timestamp_epoch"])
    missing = []
    status_counts: Counter[str] = Counter()
    schema = pa.schema([("observation_id", pa.string()),
        *((field, pa.float64()) for field in F1_NO_IAT)]).with_metadata({
            b"feature_schema": b"intriqo.research.native.F1_no_IAT.v1",
            b"f0_no_iat_fields": json.dumps(F0_NO_IAT).encode(),
            b"f1_no_iat_fields": json.dumps(F1_NO_IAT).encode()})
    features_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = features_path.with_suffix(features_path.suffix + ".partial")
    writer = pq.ParquetWriter(temporary, schema, compression="zstd")
    batch: list[dict[str, Any]] = []
    try:
        for flow_id, record in v1.items():
            _, projected = project_no_iat(record)
            observation_id = "/".join((capture_id, record.metadata.engine_instance_id, flow_id))
            batch.append({"observation_id": observation_id, **dict(zip(F1_NO_IAT, projected))})
            if len(batch) >= 2048:
                writer.write_table(pa.Table.from_pylist(batch, schema=schema))
                batch.clear()
            if flow_id not in v2:
                alignment = align_record(record, capture_id=capture_id,
                    capture_start_ns=start, capture_end_ns=end, annotations=annotations,
                    config=config, source_verified=True)
                status_counts[alignment.status] += 1
                missing.append({"flow_id": flow_id, "tuple": record.metadata.network.model_dump(),
                    "first_seen": record.metadata.first_seen, "last_seen": record.metadata.timestamp,
                    "alignment": alignment.as_dict()})
        if batch:
            writer.write_table(pa.Table.from_pylist(batch, schema=schema))
    except Exception:
        writer.close()
        temporary.unlink(missing_ok=True)
        raise
    writer.close()
    temporary.replace(features_path)
    result = {"capture_id": capture_id, "v1_records": len(v1), "v2_records": len(v2),
        "matching_flow_ids": len(common), "measurement_parity": "EXACT",
        "missing_v2_count": len(missing), "missing_v2_alignment_status": dict(status_counts),
        "missing_v2_flows": missing, "f0_no_iat_features": len(F0_NO_IAT),
        "f1_no_iat_features": len(F1_NO_IAT), "no_iat_features_path": str(features_path),
        "v1_sha256": stream_digest(v1_path, "sha256"),
        "v2_sha256": stream_digest(v2_path, "sha256")}
    write_json(output_path, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("v1", "v2", "capture-id", "inspection", "annotations", "config", "output", "features"):
        parser.add_argument("--" + name, required=True, type=str if name == "capture-id" else Path)
    args = parser.parse_args()
    audit_v1_v2(v1_path=args.v1, v2_path=args.v2, capture_id=args.capture_id,
        inspection_path=args.inspection, annotations_path=args.annotations,
        config_path=args.config, output_path=args.output, features_path=args.features)


if __name__ == "__main__":
    main()
