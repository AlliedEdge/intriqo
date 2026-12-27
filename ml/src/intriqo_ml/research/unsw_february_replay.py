"""Prepare one source-qualified continuous parent and reuse native v1/v2 replay."""

import argparse
import json
from pathlib import Path
import resource
import shutil
import time

from .dataset_qualification import read_json, stream_digest, write_json
from .pilot_replay import replay_capture
from .unsw_february_scan import ROOT, frozen
from .unsw_january_index import build_index
from .unsw_parent_stream import (
    ENGINE,
    SOURCE_ROOT,
    _available_ram,
    prepare_filtered_capture,
)


def source_gate(out):
    protocol = frozen(out)
    scan = read_json(out / "source_scan.json")
    if scan["status"] != "COMPLETE_INVENTORY_SCAN" or not scan["prefix"]:
        raise ValueError("No qualified continuous February prefix")
    n = len(scan["prefix"])
    rows = scan["chunks"][:n]
    if scan["prefix"] != list(range(1, n + 1)) or any(r["failures"] for r in rows):
        raise ValueError("Unqualified source prefix")
    if any(
        not 0 < b["min_ns"] - a["max_ns"] <= protocol["max_gap_ns"]
        for a, b in zip(rows, rows[1:])
    ):
        raise ValueError("Source time ranges are not contiguous and disjoint")
    january = read_json(ROOT / "phase_04c/prefix31_source_manifest.json")
    if (
        max(r["max_timestamp_epoch"] for r in january["chunks"]) * 1e9
        >= rows[0]["min_ns"]
    ):
        raise ValueError("February time overlaps January development")
    return protocol, rows


def make_index(out):
    _, rows = source_gate(out)
    result = build_index(
        SOURCE_ROOT,
        out / "annotation_index",
        capture_interval=(rows[0]["min_ns"], rows[-1]["max_ns"]),
    )
    print(json.dumps(result), flush=True)


def replay(out, *, resume_v2=False):
    protocol, rows = source_gate(out)
    if stream_digest(ENGINE, "sha256") != protocol["engine_sha256"]:
        raise ValueError("Research engine differs from frozen build")
    free = shutil.disk_usage(out).free
    ram = _available_ram()
    if free < 120 * 2**30 or ram < 8 * 2**30:
        raise ValueError("Replay disk/RAM gate")
    final = out / "replay"
    stage = out / "replay.partial"
    if final.exists() or (stage.exists() and not resume_v2):
        raise FileExistsError(final)
    paths = [Path(r["path"]) for r in rows]
    relative = [p.relative_to(SOURCE_ROOT).as_posix() for p in paths]
    started = time.perf_counter()
    reports = {}
    if resume_v2:
        prepared = read_json(stage / "preparation_report.json")
        first = read_json(stage / "replay-v1/replay_report.json")
        if (
            first["status"] != "COMPLETE"
            or first["receipt_parity"]["status"] != "EXACT"
            or first["pcap_sha256"] != prepared["output_sha256"]
            or first["engine_sha256"] != protocol["engine_sha256"]
            or [item["source_sha256"] for item in prepared["chunks"]]
            != [item["sha256"] for item in rows]
        ):
            raise ValueError(
                "Cannot resume without the verified v1 and its prepared source"
            )
        failed = stage / "replay-v2"
        archived = out / "v2_receipt_timeout"
        if (
            archived.exists()
            or not (failed / "observation_receipts.jsonl.partial").is_file()
        ):
            raise ValueError("Expected an unpublished v2 collector run")
        failed.replace(archived)
        reports["v1"] = first
    else:
        prepared = prepare_filtered_capture(
            paths=paths,
            workspace=stage,
            disjoint_source_ranges={
                p: (r["min_ns"], r["max_ns"]) for p, r in zip(relative, rows)
            },
            expected_hashes={p: r["sha256"] for p, r in zip(relative, rows)},
        )
    if any(
        a["packet_count"] != b["packets"]
        for a, b in zip(prepared["chunks"], rows, strict=True)
    ):
        raise ValueError("Wiretap/native structural packet counts differ")
    parent = protocol["acquisition"]
    capture = {
        "capture_id": parent,
        "capture_session_id": parent,
        "parent_group": parent,
    }
    for schema in (("v2",) if resume_v2 else ("v1", "v2")):
        before = time.perf_counter()
        report = replay_capture(
            capture=capture,
            pcap=stage / "filtered_parent.pcap",
            engine=ENGINE,
            output_dir=stage / f"replay-{schema}",
            run_id=f"phase06a-{schema}",
            timeout=3600,
            feature_queue_capacity=65536,
            max_receipt_identities=5_000_000,
            schema=schema,
            receipt_drain_timeout=180 if schema == "v2" else 10,
        )
        report["wall_seconds"] = time.perf_counter() - before
        counts = report["counters"]
        if (
            report["status"] != "COMPLETE"
            or report["engine_sha256"] != protocol["engine_sha256"]
            or report["pcap_sha256"] != prepared["output_sha256"]
            or counts["packets_seen"] != prepared["output_packets"]
            or counts["packets_parsed"] != prepared["counts"].get("valid", 0)
            or counts["packets_unsupported"] != prepared["counts"].get("unsupported", 0)
            or any(
                counts.get(k, 0)
                for k in (
                    "packets_malformed",
                    "packets_dropped",
                    "packets_truncated",
                    "event_sink_failures",
                    "sink_failures",
                    "flows_active",
                )
            )
            or counts["feature_records_written"] != counts["flows_created"]
            or counts["flows_created"]
            != sum(
                counts[k] for k in ("flows_expired", "flows_flushed", "flows_evicted")
            )
        ):
            raise ValueError(
                f"{schema} packet/flow/receipt accounting or sink gate failed"
            )
        reports[schema] = report
        for name in ("native_records_path", "receipts_path"):
            report[name] = report[name].replace(str(stage), str(final))
        write_json(stage / f"replay-{schema}/replay_report.json", report)
        print(schema, counts["flows_created"], report["wall_seconds"], flush=True)
    (stage / "filtered_parent.pcap").unlink()
    prepared["packet_exclusions_path"] = str(final / "packet_exclusions.jsonl")
    prepared["temporary_output_path"] = prepared.pop("output_path")
    prepared["temporary_output_deleted"] = True
    write_json(stage / "preparation_report.json", prepared)
    write_json(
        stage / "stage_report.json",
        {
            "status": "COMPLETE_CONTINUOUS_FEBRUARY_PARENT_STAGE",
            "parent": parent,
            "source_chunks": len(rows),
            "source_scan_sha256": stream_digest(out / "source_scan.json", "sha256"),
            "preparation": prepared,
            "replays": reports,
            "wall_seconds": time.perf_counter() - started,
            "resumed_after_v2_receipt_timeout": resume_v2,
            "successful_processing_seconds": (
                prepared["wall_seconds"]
                + sum(r["wall_seconds"] for r in reports.values())
            ),
            "disk_free_at_start_bytes": free,
            "available_ram_at_start_bytes": ram,
            "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "peak_child_rss_kib": resource.getrusage(
                resource.RUSAGE_CHILDREN
            ).ru_maxrss,
        },
    )
    stage.replace(final)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("index", "replay"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--resume-v2", action="store_true")
    args = parser.parse_args()
    if args.action == "index":
        make_index(args.output)
    else:
        replay(args.output, resume_v2=args.resume_v2)
