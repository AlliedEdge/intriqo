"""Bounded SQLite annotation index with date-first filtering for January UNSW."""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from .dataset_qualification import stream_digest
from intriqo_ml.flow_features import FlowMetadata
from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .unsw_alignment import NS, SourceFlow, _port, align_rows, tuple_key

JAN_START = 1421884800
JAN_END = 1421971200


def _key_text(key: tuple[Any, ...]) -> str:
    return json.dumps(key, separators=(",", ":"))


class JanuaryIndex:
    def __init__(self, path: Path) -> None:
        self.connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        self.cursor = self.connection.cursor()

    def close(self) -> None:
        self.connection.close()

    def lookup(self, kind: str, key: tuple[Any, ...], first_ns: int, last_ns: int,
               tolerance_ns: int = NS) -> list[SourceFlow]:
        rows = self.cursor.execute(
            "SELECT source_id,start_ns,end_ns,label,family,src,sport,dst,dport "
            "FROM annotations WHERE kind=? AND key=? AND start_ns<=? AND end_ns>=?",
            (kind, _key_text(key), last_ns + tolerance_ns, first_ns - tolerance_ns)).fetchall()
        return [SourceFlow(row[0], key, row[1], row[2], row[3], row[4],
                           row[5], row[6], row[7], row[8]) for row in rows]

    def align(self, metadata: FlowMetadata) -> dict[str, Any]:
        net = metadata.network
        key = tuple_key(net.src_ip, net.src_port, net.dst_ip, net.dst_port, net.protocol)
        first, last = _timestamp_ns(metadata.first_seen), _timestamp_ns(metadata.timestamp)
        source = self.lookup("source", key, first, last)
        gt = self.lookup("gt", key, first, last)
        return align_rows(metadata, source, gt, first, last)


def _flush(connection: sqlite3.Connection, batch: list[tuple]) -> None:
    if batch:
        connection.executemany("INSERT INTO annotations VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", batch)
        connection.commit()
        batch.clear()


def build_index(root: Path, output: Path, *, capture_interval: tuple[int, int] | None = None) -> dict:
    """Build the original January index, or index all CSVs for a qualified capture."""
    february = capture_interval is not None
    if february and capture_interval[0] > capture_interval[1]:
        raise ValueError("reversed capture interval")
    prefix = "february" if february else "january"
    filenames = tuple(f"UNSW-NB15_{n}.csv" for n in range(1, 5 if february else 3))

    def in_scope(start, end):
        if capture_interval is None:
            return JAN_START <= start < JAN_END
        first, last = capture_interval
        return start * NS <= last + NS and end * NS >= first - NS

    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    db = output / f"{prefix}_annotations.sqlite"
    connection = sqlite3.connect(db)
    connection.execute("PRAGMA cache_size=-65536")
    connection.execute("PRAGMA temp_store=FILE")
    connection.execute("CREATE TABLE annotations (source_id TEXT PRIMARY KEY,kind TEXT,key TEXT,"
        "start_ns INTEGER,end_ns INTEGER,label INTEGER,family TEXT,src TEXT,sport INTEGER,"
        "dst TEXT,dport INTEGER,protocol TEXT)")
    counts: Counter[str] = Counter()
    sources = []
    started = time.perf_counter()
    batch = []
    try:
        csv_root = root / "CSV Files"
        for name in filenames:
            path = csv_root / name
            sources.append({"path": str(path), "bytes": path.stat().st_size,
                "sha256": stream_digest(path, "sha256")})
            with path.open(newline="", encoding="utf-8-sig") as source:
                for line, row in enumerate(csv.reader(source), 1):
                    if len(row) < 30:
                        raise ValueError("source row lacks date fields")
                    start, end = int(row[28]), int(row[29])
                    if not in_scope(start, end):
                        counts[f"non_{prefix}_source_rows_filtered_date_first"] += 1
                        continue
                    counts[f"{prefix}_source_rows"] += 1
                    if len(row) != 49 or end < start:
                        counts[f"{prefix}_source_invalid_shape_or_time"] += 1
                        continue
                    sport, dport = _port(row[1]), _port(row[3])
                    if sport is None or dport is None:
                        counts[f"{prefix}_source_invalid_port"] += 1
                        continue
                    label, family = row[48], row[47].strip()
                    if label not in ("0", "1") or (label == "0" and family) or (label == "1" and not family):
                        counts[f"{prefix}_source_invalid_label_family"] += 1
                        continue
                    key = tuple_key(row[0], sport, row[2], dport, row[4])
                    batch.append((f"{name}:{line}", "source", _key_text(key), start * NS,
                        end * NS, int(label), family or None, row[0].strip(), sport,
                        row[2].strip(), dport, row[4].strip().upper()))
                    counts[f"indexed_source_label_{label}"] += 1
                    if february:
                        counts[f"source_input:{name}:{label}:{family or 'benign'}"] += 1
                    if len(batch) >= 10_000:
                        _flush(connection, batch)
            _flush(connection, batch)
        gt = csv_root / "NUSW-NB15_GT.csv"
        sources.append({"path": str(gt), "bytes": gt.stat().st_size,
            "sha256": stream_digest(gt, "sha256")})
        with gt.open(newline="", encoding="utf-8-sig") as source:
            rows = csv.reader(source)
            header = next(rows)
            if header[:2] != ["Start time", "Last time"]:
                raise ValueError("unexpected GT date fields")
            for line, row in enumerate(rows, 2):
                if len(row) < 2:
                    raise ValueError("GT row lacks date fields")
                start, end = int(row[0]), int(row[1])
                if not in_scope(start, end):
                    counts[f"non_{prefix}_gt_rows_filtered_date_first"] += 1
                    continue
                counts[f"{prefix}_gt_rows"] += 1
                if len(row) < 9 or end < start:
                    counts[f"{prefix}_gt_invalid_shape_or_time"] += 1
                    continue
                sport, dport = _port(row[6]), _port(row[8])
                if sport is None or dport is None:
                    counts[f"{prefix}_gt_invalid_port"] += 1
                    continue
                key = tuple_key(row[5], sport, row[7], dport, row[4])
                batch.append((f"NUSW-NB15_GT.csv:{line}", "gt", _key_text(key),
                    start * NS, end * NS, 1, row[2].strip(), row[5].strip(), sport,
                    row[7].strip(), dport, row[4].strip().upper()))
                counts["indexed_gt"] += 1
                if february:
                    counts[f"gt_family:{row[2].strip()}"] += 1
                if len(batch) >= 10_000:
                    _flush(connection, batch)
        _flush(connection, batch)
        connection.execute("CREATE INDEX lookup_annotation ON annotations(kind,key,start_ns,end_ns)")
        connection.commit()
    except Exception:
        connection.close()
        (output / "failure.json").write_text(json.dumps({"status": "INDEX_BUILD_FAILED"}) + "\n")
        raise
    connection.close()
    result = {"status": "JANUARY_DATE_FILTERED_ANNOTATION_INDEX",
        "date_start_inclusive": JAN_START, "date_end_exclusive": JAN_END,
        "source_files": sources, "counts": dict(counts),
        "db_path": str(db), "db_bytes": db.stat().st_size,
        "db_sha256": stream_digest(db, "sha256"),
        "wall_seconds": time.perf_counter() - started,
        "february_observation_fields_interpreted": False,
        "mixed_date_file_stream_access": True,
        "mixed_date_filter_rule": "Only start/end timestamps parsed before any other field; non-January rows skipped without logging labels or features"}
    if february:
        result.update(status="FEBRUARY_INTERVAL_FILTERED_ANNOTATION_INDEX",
                      capture_interval_ns=capture_interval,
                      february_observation_fields_interpreted=True,
                      mixed_date_filter_rule="Exact interval intersection with frozen one-second allowance")
        result.pop("date_start_inclusive")
        result.pop("date_end_exclusive")
    (output / "index_report.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = build_index(args.root, args.output)
    print(json.dumps({"counts": result["counts"], "db_bytes": result["db_bytes"]}, sort_keys=True))


if __name__ == "__main__":
    main()
