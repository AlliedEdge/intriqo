"""Conservative GeNIS source-ground-truth to retired-flow alignment."""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from intriqo_ml.flow_features_v2 import FlowFeatureRecordV2
from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

Status = Literal["EXACT", "QUALIFIED", "PARTIAL", "AMBIGUOUS", "UNKNOWN", "REJECTED"]


def _epoch_ns(value: str) -> int:
    try:
        decimal = Decimal(value) * 1_000_000_000
        if decimal != decimal.to_integral_value():
            raise ValueError("timestamp has subnanosecond precision")
        return int(decimal)
    except InvalidOperation as exc:
        raise ValueError(f"invalid source timestamp: {value}") from exc


@dataclass(frozen=True)
class Annotation:
    row: int
    start_ns: int
    end_ns: int
    protocol: str | None
    src_ip: str
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    label: str


def load_annotations(path: Path) -> list[Annotation]:
    expected = ["StartTime", "LastTime", "Proto", "SrcAddr", "Sport", "DstAddr", "Dport", "Label"]
    rows = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != expected:
            raise ValueError("unexpected GeNIS annotation schema")
        for number, row in enumerate(reader, 2):
            start, end = _epoch_ns(row["StartTime"]), _epoch_ns(row["LastTime"])
            if start > end or not row["SrcAddr"] or not row["Label"]:
                raise ValueError(f"invalid GeNIS annotation at CSV line {number}")
            protocol = row["Proto"].upper() or None
            if protocol and protocol not in {"TCP", "UDP", "ICMP"}:
                raise ValueError(f"unsupported annotation protocol at CSV line {number}")
            rows.append(Annotation(number, start, end, protocol, row["SrcAddr"],
                int(row["Sport"]) if row["Sport"] else None,
                row["DstAddr"] or None, int(row["Dport"]) if row["Dport"] else None,
                row["Label"]))
    return rows


def _overlap(start: int, end: int, annotation: Annotation) -> bool:
    return start <= annotation.end_ns and annotation.start_ns <= end


def _orientation(record: FlowFeatureRecordV2, annotation: Annotation) -> str | None:
    network = record.metadata.network
    if annotation.protocol and network.protocol != annotation.protocol:
        return None
    direct = (network.src_ip == annotation.src_ip
        and (annotation.dst_ip is None or network.dst_ip == annotation.dst_ip)
        and (annotation.src_port is None or network.src_port == annotation.src_port)
        and (annotation.dst_port is None or network.dst_port == annotation.dst_port))
    reverse = (network.dst_ip == annotation.src_ip
        and (annotation.dst_ip is None or network.src_ip == annotation.dst_ip)
        and (annotation.src_port is None or network.dst_port == annotation.src_port)
        and (annotation.dst_port is None or network.src_port == annotation.dst_port))
    if direct and reverse:
        return "BOTH"
    return "DIRECT" if direct else "REVERSE" if reverse else None


@dataclass(frozen=True)
class Alignment:
    status: Status
    binary_target: str | None
    source_label: str | None
    attack_family: str | None
    annotation_rows: tuple[int, ...]
    orientation: str | None
    candidate_count: int
    reason: str
    eligible: bool

    def as_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["annotation_rows"] = list(self.annotation_rows)
        return result


def align_record(record: FlowFeatureRecordV2, *, capture_id: str,
                 capture_start_ns: int, capture_end_ns: int,
                 annotations: list[Annotation], config: dict[str, Any],
                 source_verified: bool, duplicate: bool = False) -> Alignment:
    """Closed packet intervals; partial overlap never becomes a training label."""
    if duplicate:
        return Alignment("REJECTED", None, None, None, (), None, 0, "duplicate observation identity", False)
    if not source_verified:
        return Alignment("REJECTED", None, None, None, (), None, 0, "capture source unverified", False)
    start, end = _timestamp_ns(record.metadata.first_seen), _timestamp_ns(record.metadata.timestamp)
    if start > end or start < capture_start_ns or end > capture_end_ns:
        return Alignment("REJECTED", None, None, None, (), None, 0,
                         "flow time outside verified capture bounds", False)
    in_capture = [a for a in annotations if _overlap(capture_start_ns, capture_end_ns, a)]
    if capture_id in config["benign_capture_evidence"]:
        if in_capture:
            return Alignment("AMBIGUOUS", None, None, None,
                tuple(a.row for a in in_capture), None, len(in_capture),
                "attack interval overlaps author-designated benign capture", False)
        source_label = config["benign_capture_evidence"][capture_id]["source_label"]
        return Alignment("QUALIFIED", "BENIGN", source_label, None, (), None, 0,
            "verified dedicated benign capture; author BUP method; no overlapping attack GT interval", True)
    if capture_id not in config["attack_capture_evidence"]:
        return Alignment("REJECTED", None, None, None, (), None, 0,
                         "capture absent from source-specific alignment scope", False)
    if not in_capture:
        return Alignment("REJECTED", None, None, None, (), None, 0,
                         "attack capture has no time-overlapping source annotation", False)
    expected_protocol = config.get("expected_protocol_by_source_label", {})
    candidates = [(a, orientation) for a in in_capture
                  if _overlap(start, end, a)
                  if a.protocol is not None or expected_protocol.get(a.label) in
                     (None, record.metadata.network.protocol)
                  if (orientation := _orientation(record, a)) is not None]
    if not candidates:
        return Alignment("UNKNOWN", None, None, None, (), None, 0,
                         "no source interval and bidirectional tuple match", False)
    if len(candidates) > 1:
        return Alignment("AMBIGUOUS", None, None, None,
            tuple(a.row for a, _ in candidates), None, len(candidates),
            "multiple source intervals match; no precedence or majority rule", False)
    annotation, orientation = candidates[0]
    if not (start >= annotation.start_ns and end <= annotation.end_ns):
        return Alignment("PARTIAL", None, annotation.label, None, (annotation.row,),
            orientation, 1, "native flow crosses source interval boundary", False)
    if annotation.dst_ip is None:
        return Alignment("PARTIAL", None, annotation.label, None, (annotation.row,),
            orientation, 1, "annotation destination address unavailable", False)
    complete = (annotation.protocol is not None and annotation.src_port is not None
                and annotation.dst_port is not None)
    qualified = (annotation.dst_port is not None or
                 record.metadata.network.protocol == "ICMP" and annotation.protocol == "ICMP")
    if not complete and not qualified:
        return Alignment("PARTIAL", None, annotation.label, None, (annotation.row,),
            orientation, 1, "annotation lacks transport specificity", False)
    status: Status = "EXACT" if complete else "QUALIFIED"
    family = annotation.label.split("-", 1)[0]
    return Alignment(status, "ATTACK", annotation.label, family, (annotation.row,),
        orientation, 1, "unique full-interval source tuple match", True)
