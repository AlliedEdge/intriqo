"""Audit qualified raw observations and prepare immutable, label-separated inputs."""

from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from itertools import zip_longest
import json
from pathlib import Path
import resource
import shutil
import sqlite3
import time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from intriqo_ml.native_v2_eval.alignment import _timestamp_ns

from .dataset_qualification import read_json, stream_digest, write_json
from .native_v1_audit import F1_NO_IAT
from .pilot_dataset import _ParquetSink
from .temporal_sequences import SequenceBuilder
from .unsw_february_replay import source_gate
from .unsw_february_scan import ROOT
from .unsw_prefix_partitions import _rows


class DiskIdentities:
    """Set interface for the existing builder, retaining exact IDs on disk."""

    def __init__(self, connection):
        self.connection = connection
        self.size = 0
        self.connection.execute(
            "CREATE TABLE context (id TEXT PRIMARY KEY) WITHOUT ROWID"
        )

    def __contains__(self, value):
        return (
            self.connection.execute(
                "SELECT 1 FROM context WHERE id=?", (value,)
            ).fetchone()
            is not None
        )

    def __len__(self):
        return self.size

    def add(self, value):
        self.connection.execute("INSERT INTO context VALUES (?)", (value,))
        self.size += 1


def features(row):
    x = np.asarray([row[k] for k in F1_NO_IAT], dtype="<f4")
    if not np.isfinite(x).all() or np.any(x < 0):
        raise ValueError("Invalid F1-no-IAT predictor")
    return x


def fingerprint(row, values, first, last):
    body = json.dumps(
        [row["tuple_group"], first, last, row["export_reason"]], separators=(",", ":")
    ).encode()
    return sha256(body + b"\x00" + values.tobytes()).digest()


def same_id(*rows):
    if (
        any(row is None for row in rows)
        or len({row["observation_id"] for row in rows}) != 1
    ):
        raise ValueError("Ordered table join mismatch")
    return rows[0]["observation_id"]


def index_january(db):
    jan = ROOT / "phase_04c/prefix31-isolated-v1"
    matrix_root = jan.parent / "prefix31-f1-matrices-v1"
    matrix = read_json(matrix_root / "matrix_manifest.json")
    expected_matrix_hash = read_json(ROOT / "phase_04d/frozen_models.json")[
        "matrix_manifest_sha256"
    ]
    if (
        stream_digest(matrix_root / "matrix_manifest.json", "sha256")
        != expected_matrix_hash
        or stream_digest(jan / "partition_report.json", "sha256")
        != matrix["source_partition_report_sha256"]
    ):
        raise ValueError(
            "January partition artifacts did not match the frozen model receipts"
        )
    authorized = {}
    for part in ("training", "model_selection"):
        path = matrix_root / (part + ".parquet")
        if stream_digest(path, "sha256") != matrix["files"][part]["sha256"]:
            raise ValueError(f"January reference partition changed: {part}")
        for oid in pq.read_table(path, columns=["observation_id"])[
            "observation_id"
        ].to_pylist():
            if oid in authorized:
                raise ValueError("Duplicate January reference identity")
            authorized[oid] = part

    def scoped_rows(path, columns=None):
        for batch in pq.ParquetFile(path).iter_batches(
            batch_size=8192, columns=columns
        ):
            keep = pa.array(
                [oid in authorized for oid in batch["observation_id"].to_pylist()]
            )
            yield from batch.filter(keep).to_pylist()

    manifest = read_json(jan / "partition_report.json")
    for name in (
        "labels.parquet",
        "provenance.parquet",
        "alignment_evidence.parquet",
        "features_f1_no_iat.parquet",
    ):
        if stream_digest(jan / name, "sha256") != manifest["tables"][name]["sha256"]:
            raise ValueError(f"January provenance fingerprint changed: {name}")
    for table, column in (
        ("vectors", "digest BLOB"),
        ("observations", "digest BLOB"),
        ("source_keys", "id TEXT"),
        ("connection_keys", "id TEXT"),
    ):
        db.execute(f"CREATE TABLE {table} ({column} PRIMARY KEY) WITHOUT ROWID")
    support = Counter()
    tables = [
        scoped_rows(
            jan / name,
            ["observation_id", "partition"] if name == "labels.parquet" else None,
        )
        for name in (
            "labels.parquet",
            "provenance.parquet",
            "alignment_evidence.parquet",
            "features_f1_no_iat.parquet",
        )
    ]
    for label, row, evidence, f in zip_longest(*tables):
        oid = same_id(label, row, evidence, f)
        if label["partition"] != authorized[oid]:
            raise ValueError(
                "January reference partition differs from its sealed ID assignment"
            )
        support[label["partition"]] += 1
        x = features(f)
        first, last = _timestamp_ns(row["first_seen"]), _timestamp_ns(row["last_seen"])
        db.execute(
            "INSERT OR IGNORE INTO vectors VALUES (?)", (sha256(x.tobytes()).digest(),)
        )
        db.execute(
            "INSERT OR IGNORE INTO observations VALUES (?)",
            (fingerprint(row, x, first, last),),
        )
        db.execute(
            "INSERT OR IGNORE INTO connection_keys VALUES (?)", (row["tuple_group"],)
        )
        db.executemany(
            "INSERT OR IGNORE INTO source_keys VALUES (?)",
            [(key,) for key in evidence["source_rows"] + evidence["gt_rows"]],
        )
    db.commit()
    if support != {"training": 381009, "model_selection": 74058}:
        raise ValueError("January reference support changed")
    return dict(support)


def batch_windows(pointers, current, length):
    """Offline independent reconstruction via the predecessor links."""
    result = np.full((len(current), length), -1, dtype=np.int32)
    result[:, -1] = current
    for col in range(length - 2, -1, -1):
        newer = result[:, col + 1]
        valid = newer >= 0
        result[valid, col] = pointers[newer[valid]]
    return result


def prepare_reference(out):
    """Index the two authorised January partitions while the engine replays."""
    source_gate(out)
    path = out / "january_reference.sqlite"
    partial = path.with_suffix(".partial")
    if path.exists() or partial.exists():
        raise FileExistsError(path)
    started = time.perf_counter()
    with sqlite3.connect(partial) as connection:
        connection.execute("PRAGMA cache_size=-65536")
        support = index_january(connection)
    connection.close()
    partial.replace(path)
    write_json(
        out / "january_reference.json",
        {
            "partitions": support,
            "sha256": stream_digest(path, "sha256"),
            "bytes": path.stat().st_size,
            "seconds": time.perf_counter() - started,
            "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        },
    )


def build(out):
    protocol, source_rows = source_gate(out)
    started = time.perf_counter()
    src = out / "native"
    table_report = read_json(src / "dataset_report.json")
    replay = read_json(out / "replay/stage_report.json")
    if table_report["status"] != "FEBRUARY_NATIVE_TABLES_VERIFIED":
        raise ValueError("Native tables not verified")
    for name, receipt in table_report["tables"].items():
        if stream_digest(src / name, "sha256") != receipt["sha256"]:
            raise ValueError(f"Native table changed: {name}")
    if pq.read_schema(src / "features_f1_no_iat.parquet").names[1:] != list(F1_NO_IAT):
        raise ValueError("Unordered native feature schema")
    partial = out / "evaluation.partial"
    final = out / "evaluation"
    if final.exists() or partial.exists():
        raise FileExistsError(final)
    partial.mkdir()
    reference = out / "january_reference.sqlite"
    if reference.exists():
        receipt = read_json(out / "january_reference.json")
        if stream_digest(reference, "sha256") != receipt["sha256"]:
            raise ValueError("January reference index changed")
        shutil.copyfile(reference, partial / "overlap.sqlite")
    db = sqlite3.connect(partial / "overlap.sqlite", uri=True)
    db.execute("PRAGMA cache_size=-65536")
    db.execute("PRAGMA temp_store=FILE")
    jan_support = receipt["partitions"] if reference.exists() else index_january(db)
    db.execute("CREATE TABLE retained_source (id TEXT PRIMARY KEY) WITHOUT ROWID")
    annotations = out / "annotation_index/february_annotations.sqlite"
    db.execute("ATTACH DATABASE ? AS labels", (f"file:{annotations}?mode=ro",))
    all_rows = table_report["native_observations"]
    builder = SequenceBuilder(length=16, max_observations=max(500000, all_rows + 1))
    builder.seen = DiskIdentities(db)
    head = {}
    index = {}
    preceding = np.full(all_rows, -1, dtype=np.int32)
    deltas = np.empty((all_rows, 2), dtype=np.int32)
    schemas = {
        "features.parquet": pa.schema(
            [("observation_id", pa.string()), *[(k, pa.float32()) for k in F1_NO_IAT]]
        ),
        "labels.parquet": pa.schema(
            [
                ("observation_id", pa.string()),
                ("binary_target", pa.int8()),
                ("attack_family", pa.string()),
                ("raw_attack_family", pa.string()),
            ]
        ),
        "windows.parquet": pa.schema(
            [
                ("observation_id", pa.string()),
                ("ingest_ordinal", pa.int64()),
                ("l1", pa.int32()),
                ("l16", pa.list_(pa.int32(), 16)),
                ("valid", pa.uint8()),
                ("mask", pa.list_(pa.bool_(), 16)),
            ]
        ),
    }
    sinks = {
        name: _ParquetSink(partial / name, schema) for name, schema in schemas.items()
    }
    exclusion_iterator = _rows(src / "exclusions.parquet")
    exclusion = next(exclusion_iterator, None)
    overlaps, support, families, lengths, lifecycle, spanning = (
        Counter() for _ in range(6)
    )
    per_family_prefix = Counter()
    span_times = [
        int(Decimal(r["first_timestamp_epoch"]) * 10**9)
        for r in replay["preparation"]["chunks"][1:]
    ]
    prior = 0
    state = None
    ambiguous_targets = 0
    unique_spanning_flows = 0
    taxonomy = {k.casefold(): k for k in protocol["taxonomy"]}
    taxonomy["backdoor"] = "Backdoors"
    names = (
        "features_f1_no_iat.parquet",
        "labels.parquet",
        "provenance.parquet",
        "alignment_evidence.parquet",
    )
    for f, label, row, evidence in zip_longest(*[_rows(src / name) for name in names]):
        oid = same_id(f, label, row, evidence)
        ordinal = row["ingest_ordinal"]
        if ordinal != prior + 1 or row["parent"] != protocol["acquisition"]:
            raise ValueError("Noncontinuous receipt ordinal or wrong parent")
        prior = ordinal
        first, last = _timestamp_ns(row["first_seen"]), _timestamp_ns(row["last_seen"])
        if not source_rows[0]["min_ns"] <= first <= last <= source_rows[-1]["max_ns"]:
            raise ValueError("Native flow times outside qualified acquisition")
        lifecycle[row["export_reason"]] += 1
        crossed = range(bisect_right(span_times, first), bisect_right(span_times, last))
        unique_spanning_flows += bool(crossed)
        for boundary in crossed:
            spanning[str(boundary + 2)] += 1
        why = []
        if exclusion is not None and oid == exclusion["observation_id"]:
            why = exclusion["reasons"]
            exclusion = next(exclusion_iterator, None)
        x = features(f)
        context_ok = label["alignment_status"] == "EXACT" and not why
        if context_ok != label["eligible"]:
            raise ValueError("Target and context filters differ")
        if not context_ok:
            ambiguous_targets += int(label["binary_target"] is None)
            continue
        overlaps["exact_feature_vector_rows"] += (
            db.execute(
                "SELECT 1 FROM vectors WHERE digest=?", (sha256(x.tobytes()).digest(),)
            ).fetchone()
            is not None
        )
        overlaps["observation_fingerprint_rows"] += (
            db.execute(
                "SELECT 1 FROM observations WHERE digest=?",
                (fingerprint(row, x, first, last),),
            ).fetchone()
            is not None
        )
        overlaps["bare_connection_key_rows"] += (
            db.execute(
                "SELECT 1 FROM connection_keys WHERE id=?", (row["tuple_group"],)
            ).fetchone()
            is not None
        )
        for annotation in evidence["source_rows"] + evidence["gt_rows"]:
            overlaps["shared_annotation_references"] += (
                db.execute(
                    "SELECT 1 FROM source_keys WHERE id=?", (annotation,)
                ).fetchone()
                is not None
            )
        pair = tuple(sorted((row["src_ip"], row["dst_ip"])))
        scope = (row["parent"], row["engine_instance_id"])
        if state != scope:
            head.clear()
            index.clear()
            state = scope
        x_window, mask, ids = builder.push(
            observation_id=oid,
            session=scope[0],
            epoch=scope[1],
            partition="february_evaluation",
            entity=pair,
            ordinal=ordinal,
            features=x,
            shutdown=row["export_reason"] == "shutdown_flush",
        )
        position = sum(support.values())
        covering = []
        for key in evidence["source_rows"]:
            matches = db.execute(
                "SELECT source_id,start_ns,end_ns FROM labels.annotations "
                "WHERE source_id=? AND start_ns<=? AND end_ns>=?",
                (key, first + 10**9, last - 10**9),
            )
            covering.extend(matches.fetchall())
        if len(covering) != 1:
            raise ValueError("Expected one uniquely covering source annotation")
        source_id, source_start, source_end = covering[0]
        deltas[position] = [abs(first - source_start), abs(last - source_end)]
        if np.any(deltas[position] > 10**9):
            raise ValueError("Exact observation exceeds frozen clock tolerance")
        previous = head.get(pair)
        if previous is not None:
            preceding[position] = previous
        head[pair] = position
        old_positions = index.get(pair, {})
        recent_positions = {k: old_positions[k] for k in ids[:-1]}
        recent_positions[oid] = position
        index[pair] = recent_positions
        valid = int(mask.sum())
        indices = [-1] * (16 - valid) + [recent_positions[k] for k in ids]
        if not np.array_equal(x_window[-1], x):
            raise ValueError("Target is not the final causal step")
        lengths[str(valid)] += 1
        target = label["binary_target"]
        if target not in (0, 1):
            raise ValueError("Eligible observation without explicit binary label")
        family = label["attack_family"]
        canonical = taxonomy.get(family.casefold()) if family else None
        if (target == 1 and canonical is None) or (target == 0 and family is not None):
            raise ValueError(f"Unexpected admitted source family: {family!r}")
        if canonical:
            families[canonical] += 1
        support[str(target)] += 1
        per_family_prefix[f"{canonical or 'benign'}:{valid}"] += 1
        sinks["features.parquet"].add(
            {"observation_id": oid, **dict(zip(F1_NO_IAT, x.tolist()))}
        )
        sinks["labels.parquet"].add(
            {
                "observation_id": oid,
                "binary_target": target,
                "attack_family": canonical,
                "raw_attack_family": family,
            }
        )
        sinks["windows.parquet"].add(
            {
                "observation_id": oid,
                "ingest_ordinal": ordinal,
                "l1": position,
                "l16": indices,
                "valid": valid,
                "mask": mask.tolist(),
            }
        )
        db.execute("INSERT OR IGNORE INTO retained_source VALUES (?)", (source_id,))
        if position % 10000 == 0:
            db.commit()
    if prior != all_rows or exclusion is not None or builder.evictions:
        raise ValueError("Incomplete table join or unexpected entity evictions")
    if (
        overlaps["observation_fingerprint_rows"]
        or overlaps["shared_annotation_references"]
    ):
        raise ValueError(f"Cross-acquisition leakage: {overlaps}")
    for sink in sinks.values():
        sink.close()
    validated = 0
    for batch in pq.ParquetFile(partial / "windows.parquet").iter_batches(
        batch_size=8192
    ):
        saved = np.asarray(batch["l16"].to_pylist(), dtype=np.int32)
        positions = batch["l1"].to_numpy()
        expected = batch_windows(preceding, positions, 16)
        if not np.array_equal(saved, expected) or not np.array_equal(
            expected >= 0, np.asarray(batch["mask"].to_pylist(), dtype=bool)
        ):
            raise ValueError("Offline and online causal histories differ")
        validated += len(saved)
    if validated != sum(support.values()):
        raise ValueError("Sequence count mismatch")
    source_coverage = [list(v) for v in db.execute("""
        SELECT label, family, count(*), count(retained_source.id)
        FROM labels.annotations LEFT JOIN retained_source ON annotations.source_id=retained_source.id
        WHERE kind='source' GROUP BY label,family ORDER BY label,family
    """)]
    db.close()
    result = {
        "native_observations": all_rows,
        "eligible_support": dict(support),
        "families": dict(families),
        "lengths_l16": dict(lengths),
        "lengths_l1": {"1": validated},
        "cold_starts_l16": lengths["1"],
        "prefix_by_family": dict(per_family_prefix),
        "sequence_online_batch_exact_rows": validated,
        "retirement_counts": dict(lifecycle),
        "cross_chunk_flow_boundary_counts": dict(spanning),
        "unique_cross_chunk_flows": unique_spanning_flows,
        "overlap_counts": dict(overlaps),
        "reference_january_support": jan_support,
        "source_rows_total_and_represented_by_label_family": source_coverage,
        "clock_endpoint_absolute_delta_seconds": (
            {
                field: dict(
                    zip(
                        ("median", "p95", "max"),
                        np.quantile(
                            deltas[:validated, i] / 10**9, (0.5, 0.95, 1)
                        ).tolist(),
                    )
                )
                for i, field in enumerate(("first", "last"))
            }
            if validated
            else {}
        ),
        "unassigned_excluded_observations": ambiguous_targets,
        "seconds": time.perf_counter() - started,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "files": {
            p.name: {"bytes": p.stat().st_size, "sha256": stream_digest(p, "sha256")}
            for p in sorted(partial.iterdir())
            if p.is_file()
        },
    }
    write_json(partial / "evaluation_audit.json", result)
    partial.replace(final)
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--reference-only", action="store_true")
    options = parser.parse_args()
    (prepare_reference if options.reference_only else build)(options.output)
