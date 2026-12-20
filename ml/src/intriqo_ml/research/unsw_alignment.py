"""Conservative original-CSV/attack-GT alignment for a bounded UNSW pilot."""

from __future__ import annotations

from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from intriqo_ml.flow_features import FlowMetadata
from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

NS = 1_000_000_000
PILOT_START = 1421927376
PILOT_END = 1421928305
JANUARY_CUTOFF = 1421999999
TOLERANCE = NS


def _port(value: str) -> int | None:
    try:
        result = int(value)
        return result if 0 <= result <= 65535 else None
    except ValueError:
        return None


def tuple_key(src: str, sport: int, dst: str, dport: int,
              protocol: str) -> tuple[Any, ...]:
    return (protocol.upper(), *sorted(((src.strip(), sport), (dst.strip(), dport))))


@dataclass(frozen=True)
class SourceFlow:
    source_id: str
    key: tuple[Any, ...]
    start_ns: int
    end_ns: int
    label: int
    family: str | None
    src: str
    sport: int
    dst: str
    dport: int


def load_original_january_prefix(csv_path: Path) -> tuple[dict[tuple[Any, ...], list[SourceFlow]], dict[str, Any]]:
    """Read only the January portion of original CSV 1; retain all time reversals."""
    if csv_path.name != "UNSW-NB15_1.csv":
        raise ValueError("Phase 4A pilot is limited to original CSV 1")
    index: dict[tuple[Any, ...], list[SourceFlow]] = defaultdict(list)
    counts: Counter[str] = Counter()
    previous = -1
    with csv_path.open(newline="", encoding="utf-8-sig") as source:
        for line, row in enumerate(csv.reader(source), 1):
            if len(row) != 49:
                raise ValueError(f"invalid original CSV width at line {line}")
            start, end = int(row[28]), int(row[29])
            if start > JANUARY_CUTOFF:
                counts["first_non_january_line"] = line
                break
            counts["january_rows_read"] += 1
            if start < previous:
                counts["source_time_reversals"] += 1
            previous = start
            if start > PILOT_END + 1 or end < PILOT_START - 1:
                continue
            counts["pilot_interval_rows"] += 1
            sport, dport = _port(row[1]), _port(row[3])
            if sport is None or dport is None or end < start or row[48] not in ("0", "1"):
                counts["invalid_pilot_rows"] += 1
                continue
            label = int(row[48])
            family = row[47].strip() or None
            if (label == 0 and family is not None) or (label == 1 and family is None):
                counts["invalid_pilot_rows"] += 1
                continue
            key = tuple_key(row[0], sport, row[2], dport, row[4])
            index[key].append(SourceFlow(f"UNSW-NB15_1.csv:{line}", key,
                start * NS, end * NS, label, family,
                row[0].strip(), sport, row[2].strip(), dport))
            counts[f"valid_label_{label}"] += 1
    return index, dict(counts)


def load_attack_gt_prefix(path: Path) -> tuple[dict[tuple[Any, ...], list[SourceFlow]], dict[str, Any]]:
    """Stop at first GT start after pilot; GT is checked for ordering separately."""
    index: dict[tuple[Any, ...], list[SourceFlow]] = defaultdict(list)
    counts: Counter[str] = Counter()
    previous = -1
    with path.open(newline="", encoding="utf-8-sig") as source:
        rows = csv.DictReader(source)
        for line, row in enumerate(rows, 2):
            start, end = int(row["Start time"]), int(row["Last time"])
            if start > PILOT_END + 1:
                counts["first_after_pilot_line"] = line
                break
            if start < previous:
                raise ValueError("GT is not time sorted; bounded prefix unsafe")
            previous = start
            counts["prefix_rows_read"] += 1
            if end < PILOT_START - 1:
                continue
            sport, dport = _port(row["Source Port"]), _port(row["Destination Port"])
            if sport is None or dport is None or end < start:
                counts["unindexable_gt_rows"] += 1
                continue
            key = tuple_key(row["Source IP"], sport, row["Destination IP"], dport,
                            row["Protocol"])
            family = row["Attack category"].strip()
            index[key].append(SourceFlow(f"NUSW-NB15_GT.csv:{line}", key,
                start * NS, end * NS, 1, family,
                row["Source IP"].strip(), sport,
                row["Destination IP"].strip(), dport))
            counts["indexed_gt_rows"] += 1
    return index, dict(counts)


def align(metadata: FlowMetadata,
          source_index: dict[tuple[Any, ...], list[SourceFlow]],
          gt_index: dict[tuple[Any, ...], list[SourceFlow]]) -> dict[str, Any]:
    net = metadata.network
    key = tuple_key(net.src_ip, net.src_port, net.dst_ip, net.dst_port, net.protocol)
    first, last = _timestamp_ns(metadata.first_seen), _timestamp_ns(metadata.timestamp)
    rows = [row for row in source_index.get(key, ())
            if first <= row.end_ns + TOLERANCE and last >= row.start_ns - TOLERANCE]
    gt = [row for row in gt_index.get(key, ())
          if first <= row.end_ns + TOLERANCE and last >= row.start_ns - TOLERANCE]
    return align_rows(metadata, rows, gt, first, last)


def align_rows(metadata: FlowMetadata, rows: list[SourceFlow], gt: list[SourceFlow],
               first: int, last: int) -> dict[str, Any]:
    """Apply the frozen Phase 4A decision rule to bounded candidate rows."""
    net = metadata.network
    result: dict[str, Any] = {"status": "UNKNOWN", "binary_target": None,
        "attack_family": None, "source_rows": [row.source_id for row in rows],
        "gt_rows": [row.source_id for row in gt], "reason": "no original source-flow match",
        "orientation": None, "first_ns": first, "last_ns": last}
    if not rows:
        return result
    covering = [row for row in rows
                if first >= row.start_ns - TOLERANCE and last <= row.end_ns + TOLERANCE]
    if not covering:
        result.update(status="PARTIAL", reason="source interval overlaps but does not cover native interval")
        return result
    labels = {(row.label, row.family) for row in rows}
    if len(labels) > 1:
        result.update(status="AMBIGUOUS", reason="conflicting original source labels on overlapping tuple")
        return result
    if len(covering) != 1:
        result.update(status="AMBIGUOUS", reason="multiple source segments cover native interval")
        return result
    chosen = covering[0]
    result["orientation"] = ("FORWARD" if (net.src_ip, net.src_port) == (chosen.src, chosen.sport)
                             else "REVERSE")
    if chosen.label == 0 and gt:
        result.update(status="AMBIGUOUS", reason="explicit benign source conflicts with attack GT")
        return result
    if chosen.label == 1 and any(g.family != chosen.family for g in gt):
        result.update(status="AMBIGUOUS", reason="source family conflicts with attack GT")
        return result
    corroborating_gt = [g for g in gt if g.family == chosen.family
                        and first >= g.start_ns - TOLERANCE
                        and last <= g.end_ns + TOLERANCE]
    if chosen.label == 1 and not corroborating_gt:
        result.update(status="PARTIAL", reason="positive source interval lacks whole-flow attack GT corroboration")
        return result
    exact = (abs(first - chosen.start_ns) <= TOLERANCE
             and abs(last - chosen.end_ns) <= TOLERANCE)
    result.update(status=("EXACT" if exact else
        "QUALIFIED_POSITIVE" if chosen.label else "QUALIFIED_BENIGN"),
        binary_target=chosen.label, attack_family=chosen.family,
        reason="unique source tuple/time and GT conflict/coverage screen passed")
    return result
