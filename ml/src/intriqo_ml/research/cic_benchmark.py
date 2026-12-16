"""Streaming corrected-CIC benchmark preparation with sealed day groups."""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
import logging
import math
from pathlib import Path
import sqlite3
from typing import Any
from zipfile import ZipFile

import pyarrow as pa
import pyarrow.parquet as pq

from .dataset_qualification import read_json, stream_digest, write_json


EXCLUDED = {"id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port",
    "Protocol", "Timestamp", "Label", "Attempted Category"}
LOG = logging.getLogger(__name__)


def target(label: str, attempted_category: str, config: dict[str, Any]) -> tuple[int | None, str]:
    if label == config["benign_label"]:
        if attempted_category != "-1":
            raise ValueError("benign row has attempted category")
        return 0, "ELIGIBLE"
    if label in config["attack_labels"]:
        if attempted_category != "-1":
            raise ValueError("attack row has attempted category")
        return 1, "ELIGIBLE"
    if label in config["attempted_labels"]:
        if attempted_category == "-1":
            raise ValueError("attempted label lacks category")
        return None, "ATTEMPTED_EXCLUDED"
    raise ValueError(f"unexpected source label: {label}")


def feature_columns(config: dict[str, Any], family: str = "B0") -> tuple[str, ...]:
    b0 = tuple(config["B0"])
    b1 = (*b0, *config["B1_extra"])
    if len(b1) != len(set(b1)) or any(x in EXCLUDED for x in b1):
        raise ValueError("feature allowlist contains duplicates or leakage columns")
    if family == "B0":
        return b0
    if family == "B1":
        return b1
    raise ValueError("unknown feature family")


def _fingerprint(row: list[str], columns: tuple[int, ...]) -> str:
    h = hashlib.sha256()
    for index in columns:
        value = row[index].encode("utf-8")
        h.update(len(value).to_bytes(4, "little"))
        h.update(value)
    return h.hexdigest()


def verify_development_sources(config: dict[str, Any], days: list[str],
                               verification: dict[str, Any]) -> None:
    """Recheck local ZIP and selected extracted members; never open sealed CSV rows."""
    archive = Path(config["archive"])
    if stream_digest(archive, "sha256") != verification["archive_sha256"]:
        raise ValueError("local archive changed after verification")
    expected = {x["day"]: x for x in verification["members"]}
    with ZipFile(archive) as packed:
        for day in days:
            info = expected[day]
            source = Path(config["source_root"]) / (day + ".csv")
            if source.stat().st_size != info["bytes"] or packed.getinfo(day + ".csv").file_size != info["bytes"]:
                raise ValueError(f"source size differs: {day}")
            digest = hashlib.sha256()
            with source.open("rb") as local, packed.open(day + ".csv") as member:
                while block := local.read(4 * 1024 * 1024):
                    other = member.read(len(block))
                    if other != block:
                        raise ValueError(f"source ZIP member differs: {day}")
                    digest.update(block)
                if member.read(1):
                    raise ValueError(f"source ZIP member has trailing bytes: {day}")
            if digest.hexdigest() != info["sha256"]:
                raise ValueError(f"source SHA256 differs: {day}")


class _Sink:
    def __init__(self, path: Path, schema: pa.Schema) -> None:
        self.path = path
        self.tmp = path.with_suffix(path.suffix + ".partial")
        self.schema = schema
        self.writer = pq.ParquetWriter(self.tmp, schema, compression="zstd")
        self.rows: list[dict[str, Any]] = []

    def add(self, row: dict[str, Any]) -> None:
        self.rows.append(row)
        if len(self.rows) >= 4096:
            self.flush()

    def flush(self) -> None:
        if self.rows:
            self.writer.write_table(pa.Table.from_pylist(self.rows, schema=self.schema))
            self.rows.clear()

    def close(self) -> None:
        self.flush()
        self.writer.close()
        self.tmp.replace(self.path)


def prepare(config_path: Path, output: Path) -> dict[str, Any]:
    config = read_json(config_path)
    if output.exists():
        raise FileExistsError(output)
    source = Path(config["source_root"])
    verification = read_json(Path(config["source_verification"]))
    expected = {x["day"]: x for x in verification["members"]}
    days = [*config["partitions"]["train"], *config["partitions"]["validation"]]
    if set(days) & set(config["partitions"]["sealed_test"]):
        raise ValueError("sealed test overlaps development")
    verify_development_sources(config, days, verification)
    b0, b1 = feature_columns(config), feature_columns(config, "B1")
    output.mkdir(parents=True)
    db = sqlite3.connect(output / "fingerprints.sqlite")
    db.execute("PRAGMA journal_mode=OFF")
    db.execute("PRAGMA synchronous=OFF")
    db.execute("CREATE TABLE seen (hash TEXT PRIMARY KEY, first_day TEXT, first_row INTEGER, label TEXT, n INTEGER NOT NULL DEFAULT 1, conflict INTEGER NOT NULL DEFAULT 0, cross_day INTEGER NOT NULL DEFAULT 0)")
    headers: dict[str, list[str]] = {}
    source_hashes = {}
    counts: Counter[str] = Counter()
    try:
        for day in days:
            path = source / (day + ".csv")
            if path.stat().st_size != expected[day]["bytes"] or stream_digest(path, "sha256") != expected[day]["sha256"]:
                raise ValueError(f"development source changed: {day}")
            source_hashes[day] = expected[day]["sha256"]
            with path.open(encoding="utf-8-sig", newline="") as handle:
                reader = csv.reader(handle)
                header = next(reader)
                if len(header) != 91 or len(header) != len(set(header)) or not set(b1).issubset(header):
                    raise ValueError(f"unexpected CIC schema: {day}")
                canonical_header = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if hashlib.sha256(canonical_header).hexdigest() != config["source_header_sha256"]:
                    raise ValueError(f"source header differs from frozen schema: {day}")
                if headers and header != next(iter(headers.values())):
                    raise ValueError("development day schemas differ")
                headers[day] = header
                index = {name: i for i, name in enumerate(header)}
                identity = tuple(i for i, name in enumerate(header) if name not in {"id", "Label", "Attempted Category"})
                batch = []
                for row_number, row in enumerate(reader, 2):
                    counts[f"{day}:rows"] += 1
                    if len(row) != len(header):
                        counts[f"{day}:invalid_width"] += 1
                        continue
                    label = row[index["Label"]]
                    attempted = row[index["Attempted Category"]]
                    target(label, attempted, config)
                    digest = _fingerprint(row, identity)
                    batch.append((digest, day, row_number, label))
                    if len(batch) >= 4096:
                        _insert_batch(db, batch)
                        batch.clear()
                if batch:
                    _insert_batch(db, batch)
                db.commit()
        stats = db.execute("SELECT SUM(n-1), SUM(conflict), SUM(cross_day) FROM seen WHERE n>1 OR conflict>0 OR cross_day>0").fetchone()
        feature_schema = pa.schema([("observation_id", pa.string()),
            *((x, pa.float32()) for x in b1)]).with_metadata({
                b"contract": b"cic_benchmark.v1", b"B0": json.dumps(b0).encode(),
                b"B1": json.dumps(b1).encode()})
        label_schema = pa.schema([("observation_id", pa.string()), ("binary_target", pa.int8()),
            ("source_label", pa.string()), ("attempted_category", pa.string())])
        provenance_schema = pa.schema([("observation_id", pa.string()), ("day", pa.string()),
            ("source_csv", pa.string()), ("source_row", pa.int64()),
            ("identity_sha256", pa.string()), ("partition", pa.string())])
        for day in days:
            d = output / day
            d.mkdir()
            sinks = [_Sink(d / (name + ".parquet"), schema) for name, schema in (
                ("features", feature_schema), ("labels", label_schema),
                ("provenance", provenance_schema))]
            rejects = (d / "quarantine.jsonl.partial").open("w", encoding="utf-8")
            reason_counts: Counter[str] = Counter()
            excluded_labels: Counter[str] = Counter()
            labels: Counter[str] = Counter()
            try:
                with (source / (day + ".csv")).open(encoding="utf-8-sig", newline="") as handle:
                    reader = csv.reader(handle)
                    header = next(reader)
                    index = {name: i for i, name in enumerate(header)}
                    identity = tuple(i for i, name in enumerate(header) if name not in {"id", "Label", "Attempted Category"})
                    for row_number, row in enumerate(reader, 2):
                        observation_id = f"cic2017-improved/{day}/{row_number}"
                        reason = None
                        if len(row) != len(header):
                            reason = "INVALID_WIDTH"
                        else:
                            label = row[index["Label"]]
                            attempted = row[index["Attempted Category"]]
                            y, disposition = target(label, attempted, config)
                            if y is None:
                                reason = disposition
                            digest = _fingerprint(row, identity)
                            first_day, first_row, conflict, cross_day = db.execute(
                                "SELECT first_day,first_row,conflict,cross_day FROM seen WHERE hash=?", (digest,)).fetchone()
                            if conflict:
                                reason = "CONFLICTING_LABEL_DUPLICATE"
                            elif cross_day:
                                reason = "CROSS_DAY_DUPLICATE"
                            elif (first_day, first_row) != (day, row_number):
                                reason = "DUPLICATE"
                            values = {}
                            if reason is None:
                                for feature in b1:
                                    raw = row[index[feature]]
                                    try:
                                        number = float(raw)
                                    except ValueError:
                                        reason = "MISSING_OR_NONNUMERIC"
                                        break
                                    if not math.isfinite(number) or abs(number) > 3.4028235e38:
                                        reason = "NONFINITE_OR_FLOAT32_OVERFLOW"
                                        break
                                    values[feature] = number
                            if reason is None:
                                sinks[0].add({"observation_id": observation_id, **values})
                                sinks[1].add({"observation_id": observation_id,
                                    "binary_target": y, "source_label": label,
                                    "attempted_category": attempted})
                                sinks[2].add({"observation_id": observation_id, "day": day,
                                    "source_csv": day + ".csv", "source_row": row_number,
                                    "identity_sha256": digest,
                                    "partition": "train" if day in config["partitions"]["train"] else "validation"})
                                labels[label] += 1
                        if reason is not None:
                            reason_counts[reason] += 1
                            evidence = {"observation_id": observation_id, "reason": reason}
                            if len(row) == len(header):
                                evidence["source_label"] = row[index["Label"]]
                                evidence["attempted_category"] = row[index["Attempted Category"]]
                                excluded_labels[evidence["source_label"]] += 1
                            rejects.write(json.dumps(evidence, sort_keys=True) + "\n")
            finally:
                for sink in sinks:
                    sink.close()
                rejects.close()
                (d / "quarantine.jsonl.partial").replace(d / "quarantine.jsonl")
            write_json(d / "report.json", {"day": day, "source_sha256": source_hashes[day],
                "source_rows": counts[f"{day}:rows"], "eligible_rows": sum(labels.values()),
                "eligible_source_labels": dict(labels), "exclusions": dict(reason_counts),
                "excluded_source_labels": dict(excluded_labels),
                "feature_contract": "cic_benchmark.v1", "label_mapping": config["label_mapping_version"]})
            LOG.info(json.dumps({"event": "prepared_day", "day": day,
                "source_rows": counts[f"{day}:rows"], "eligible_rows": sum(labels.values()),
                "exclusions": dict(reason_counts)}, sort_keys=True))
        result = {"schema_version": "cic_benchmark.preparation.v1",
            "preparation_code_sha256": stream_digest(Path(__file__), "sha256"),
            "source_archive_sha256": verification["archive_sha256"],
            "source_integrity": "LOCAL_ARCHIVE_PARITY_NOT_INDEPENDENTLY_AUTHENTICATED",
            "days": {day: read_json(output / day / "report.json") for day in days},
            "duplicate_scan": {"extra_copies": stats[0] or 0,
                "conflicting_identity_groups": stats[1] or 0,
                "cross_day_identity_groups": stats[2] or 0},
            "sealed_test": config["partitions"]["sealed_test"],
            "reserved_external": "CSECICIDS2018_improved"}
        write_json(output / "preparation_manifest.json", result)
        return result
    finally:
        db.close()


def _insert_batch(db: sqlite3.Connection, batch: list[tuple[str, str, int, str]]) -> None:
    db.executemany("INSERT INTO seen(hash,first_day,first_row,label) VALUES(?,?,?,?) ON CONFLICT(hash) DO UPDATE SET n=n+1, conflict=MAX(conflict,label!=excluded.label), cross_day=MAX(cross_day,first_day!=excluded.first_day)", batch)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("configs/research/cic_benchmark_v1.json"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    prepare(args.config, args.output)


if __name__ == "__main__":
    main()
