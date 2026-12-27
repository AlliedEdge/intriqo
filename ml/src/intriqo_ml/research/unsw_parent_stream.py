"""Bounded, loss-audited January parent-stream extraction across PCAP chunks."""

from __future__ import annotations

import argparse
from collections import Counter, deque
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import time
from typing import Any

from .dataset_qualification import _packets, _timestamp_text, stream_digest, write_json
from .pilot_replay import replay_capture
from .unsw_packet_diagnostic import classify

SOURCE_ROOT = Path("/run/media/rayan/Workspace/08_Datasets/UNSW-NB15")
RECOVERY = SOURCE_ROOT / ".unsw-nb15-recovery/manifest.json"
ENGINE = Path("../build/intriqo-runtime-release/engine/intriqo-engine")
STAGES = {"A": 2, "B": 5, "C": 53, "D": 20, "E": 31}
PHASE04C_PLANS = {
    "D": Path(__file__).resolve().parents[3] / "research/manifests/phase_04c_prefix20_plan.json",
    "E": Path(__file__).resolve().parents[3] / "research/manifests/phase_04c_prefix31_plan.json"}
PHASE04C_SCANS = {
    "D": Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04c/prefix20_source_scan.json"),
    "E": Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04c/prefix31_source_manifest.json")}
NANO_HEADER = struct.pack("<IHHIIII", 0xa1b23c4d, 2, 4, 0, 0, 16 * 1024 * 1024, 113)


def _jsonl(stream, value: dict[str, Any]) -> None:
    stream.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")


def _available_ram() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("MemAvailable unavailable")


def _source_files(first: int, last: int) -> list[Path]:
    if first != 1 or last not in STAGES.values():
        raise ValueError("only frozen January Stage A/B/C chunk ranges allowed")
    folder = SOURCE_ROOT / "pcap files/pcaps 22-1-2015"
    paths = [folder / f"{i}.pcap" for i in range(first, last + 1)]
    if any(not path.is_file() for path in paths):
        raise FileNotFoundError("missing January source chunk")
    return paths


def _preflight_full_parent_sources(paths: list[Path]) -> None:
    """Reject duplicate files and reversed chunk starts before a large temp copy."""
    hashes: dict[str, int] = {}
    prior_start = None
    for number, path in enumerate(paths, 1):
        source_hash = stream_digest(path, "sha256")
        if source_hash in hashes:
            raise ValueError(f"duplicate capture bytes at chunks {hashes[source_hash]} and {number}")
        hashes[source_hash] = number
        first_packet = next(_packets(path), None)
        if first_packet is None or first_packet[0] is None:
            raise ValueError(f"empty or untimed source chunk {number}")
        first = first_packet[0]
        if prior_start is not None and first < prior_start:
            raise ValueError(f"capture start time reverses at chunk {number}")
        prior_start = first


def _packets_ns(path: Path):
    """Use integer clocks for classic PCAP, with the same structural checks."""
    scales = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
              b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    with path.open("rb", buffering=4 * 1024 * 1024) as stream:
        fmt = scales.get(stream.read(4))
        if fmt is not None:
            endian, scale = fmt
            header = stream.read(20)
            if len(header) != 20:
                raise ValueError("truncated classic PCAP header")
            major, minor, _, _, snaplen, link = struct.unpack(endian + "HHIIII", header)
            if (major, minor) != (2, 4) or not snaplen:
                raise ValueError("unsupported classic PCAP header")
            unpack = struct.Struct(endian + "IIII").unpack
            cap = min(snaplen, 16 * 1024 * 1024)
            ticks = 1_000_000_000 // scale
            while packet_header := stream.read(16):
                if len(packet_header) != 16:
                    raise ValueError("truncated classic PCAP record header")
                seconds, fraction, captured, original = unpack(packet_header)
                if fraction >= ticks or captured > original or captured > cap:
                    raise ValueError("invalid classic PCAP timestamp or lengths")
                data = stream.read(captured)
                if len(data) != captured:
                    raise ValueError("truncated classic PCAP record body")
                yield seconds * 1_000_000_000 + fraction * scale, captured, original, link, data
            return
    for ts, captured, original, link, data, _, _ in _packets(path):
        if ts is None or (ts * 1_000_000_000).denominator != 1:
            raise ValueError("missing or non-nanosecond-exact packet timestamp")
        if len(data) != captured or original < captured:
            raise ValueError("invalid packet lengths")
        yield int(ts * 1_000_000_000), captured, original, link, data


def prepare_filtered_capture(*, paths: list[Path], workspace: Path,
                             disjoint_source_ranges: dict[str, tuple[int, int]] | None = None,
                             expected_hashes: dict[str, str] | None = None) -> dict[str, Any]:
    """Create a temporary nanosecond PCAP, omitting only logged invalid traffic."""
    if workspace.exists():
        raise FileExistsError(workspace)
    workspace.mkdir(parents=True)
    listed = {row["path"]: row for row in json.loads(RECOVERY.read_text())["files"]}
    temporary = workspace / "filtered_parent.pcap.partial"
    published = workspace / "filtered_parent.pcap"
    exclusions_path = workspace / "packet_exclusions.jsonl"
    recent: deque[tuple[bytes, int]] = deque()
    seen: dict[bytes, tuple[int, int]] = {}
    duplicate_samples = []
    all_counts: Counter[str] = Counter()
    chunks = []
    emitted = 0
    source_packets = 0
    previous_ts = None
    started = time.perf_counter()
    with temporary.open("xb") as sink, exclusions_path.open("x", encoding="utf-8") as exclusions:
        sink.write(NANO_HEADER)
        for chunk_number, path in enumerate(paths, 1):
            relative = path.relative_to(SOURCE_ROOT).as_posix()
            expected = listed.get(relative)
            if expected is None or path.stat().st_size != expected["size"]:
                raise ValueError(f"recovery size mismatch: {relative}")
            source_sha = stream_digest(path, "sha256")
            if expected_hashes is not None and source_sha != expected_hashes[relative]:
                raise ValueError(f"source hash changed after qualification: {relative}")
            counts: Counter[str] = Counter()
            first_ts = None
            last_ts = None
            links = set()
            source_index = 0
            for timestamp_ns, captured, original, link, data in _packets_ns(path):
                source_index += 1
                source_packets += 1
                ts = timestamp_ns
                if disjoint_source_ranges is not None:
                    lower, upper = disjoint_source_ranges[relative]
                    if not lower <= ts <= upper:
                        raise ValueError(f"packet outside qualified time range: {relative}:{source_index}")
                if link != 113:
                    raise ValueError(f"incompatible datalink {link}: {relative}:{source_index}")
                links.add(link)
                if first_ts is None:
                    if previous_ts is not None and ts < previous_ts:
                        raise ValueError(f"cross-chunk capture order reverses at chunk {chunk_number}")
                    first_ts = ts
                last_ts = ts
                if previous_ts is not None and ts < previous_ts:
                    counts["timestamp_reversal"] += 1
                previous_ts = ts
                category, info = classify(data, captured, original, link, details=False)
                counts[category] += 1
                all_counts[category] += 1
                if disjoint_source_ranges is None:
                    packet_id = hashlib.blake2b(struct.pack("<QII", timestamp_ns, captured, original) + data,
                                            digest_size=16).digest()
                    prior = seen.get(packet_id)
                    if prior is not None:
                        counts["duplicate_packet_candidate"] += 1
                        all_counts["duplicate_packet_candidate"] += 1
                        if prior[0] != chunk_number:
                            counts["cross_chunk_duplicate_candidate"] += 1
                            all_counts["cross_chunk_duplicate_candidate"] += 1
                        if len(duplicate_samples) < 30:
                            duplicate_samples.append({"chunk": chunk_number, "packet_index": source_index,
                                "prior_chunk": prior[0], "packet_hash_blake2b16": packet_id.hex()})
                    recent.append((packet_id, source_packets))
                    seen[packet_id] = (chunk_number, source_packets)
                    if len(recent) > 100_000:
                        old_id, old_ordinal = recent.popleft()
                        if seen.get(old_id, (None, None))[1] == old_ordinal:
                            seen.pop(old_id, None)
                if category not in ("valid", "unsupported"):
                    _jsonl(exclusions, {"chunk": chunk_number, "packet_index": source_index,
                        "source_path": str(path), "timestamp_epoch": _timestamp_text(Fraction(ts, 10**9)),
                        "category": category, "raw_packet_sha256": hashlib.sha256(data).hexdigest(),
                        "packet_info": info})
                    continue
                seconds, nanos = divmod(timestamp_ns, 1_000_000_000)
                if seconds > 0xffffffff or captured > 16 * 1024 * 1024:
                    raise ValueError("packet outside output classic PCAP bounds")
                sink.write(struct.pack("<IIII", seconds, nanos, captured, original))
                sink.write(data)
                emitted += 1
            chunks.append({"number": chunk_number, "path": str(path),
                "bytes": path.stat().st_size, "source_sha256": source_sha,
                "packet_count": source_index, "counts": dict(counts),
                "first_timestamp_epoch": _timestamp_text(Fraction(first_ts, 10**9)),
                "last_timestamp_epoch": _timestamp_text(Fraction(last_ts, 10**9)),
                "datalinks": sorted(links)})
            write_json(workspace / "preparation_progress.json", {"chunks_complete": chunks,
                "source_packets": source_packets, "output_packets": emitted})
    temporary.replace(published)
    output_sha = stream_digest(published, "sha256")
    result = {"status": "FILTERED_PARENT_PREPARED", "chunks": chunks,
        "source_packets": source_packets, "output_packets": emitted,
        "counts": dict(all_counts), "duplicate_samples": duplicate_samples,
        "packet_exclusions_path": str(exclusions_path),
        "output_path": str(published), "output_bytes": published.stat().st_size,
        "output_sha256": output_sha,
        "output_timestamp_precision": "nanosecond (all source timestamps exactly represented)",
        "output_datalink": 113, "admitted_packet_payload_bytes_modified": False,
        "admitted_packet_times_or_order_modified": False,
        "duplicate_audit": ("strictly disjoint verified source timestamp ranges"
                            if disjoint_source_ranges is not None else "100000-record signature window"),
        "wall_seconds": time.perf_counter() - started,
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    if emitted + sum(all_counts[k] for k in all_counts
                     if k not in ("valid", "unsupported", "timestamp_reversal",
                                  "duplicate_packet_candidate", "cross_chunk_duplicate_candidate")) != source_packets:
        raise ValueError("source/output/exclusion packet accounting failed")
    write_json(workspace / "preparation_report.json", result)
    return result


def run_stage(stage: str, output: Path, *, with_v2: bool) -> dict[str, Any]:
    if stage not in STAGES or output.exists():
        raise ValueError("unknown stage or immutable output exists")
    paths = _source_files(1, STAGES[stage])
    if stage in ("D", "E"):
        plan = json.loads(PHASE04C_PLANS[stage].read_text())
        scan = json.loads(PHASE04C_SCANS[stage].read_text())
        expected_decision = ("B_VERIFIED_CONTINUOUS_DEVELOPMENT_PREFIX" if stage == "D"
                             else "B_LONGEST_VERIFIABLE_CONTINUOUS_PREFIX_BEFORE_CHUNK32_DISCONTINUITY")
        if (plan["decision_path"] != expected_decision or
            scan["status"] != "COMPLETE_STRUCTURAL_SCAN" or
            scan["numbers"] != list(range(1, STAGES[stage] + 1)) or
            any(row["sha256_locally_computed"] != stream_digest(path, "sha256")
                for row, path in zip(scan["chunks"], paths, strict=True))):
            raise ValueError("Phase 4C frozen source manifest gate failed")
    if stage in ("C", "D", "E"):
        if shutil.disk_usage(output.parent).free < 100 * 1024**3 or _available_ram() < 8 * 1024**3:
            raise RuntimeError(f"Stage {stage} free disk/RAM gate failed")
        _preflight_full_parent_sources(paths)
    partial = output.with_name(output.name + ".partial")
    prepared = prepare_filtered_capture(paths=paths, workspace=partial)
    capture = {"capture_id": f"unsw-20150122-stage-{stage.lower()}",
        "capture_session_id": "unsw-20150122", "parent_group": "unsw-20150122"}
    reports = {}
    for schema in (("v1", "v2") if with_v2 else ("v1",)):
        report = replay_capture(capture=capture, pcap=partial / "filtered_parent.pcap",
            engine=ENGINE, output_dir=partial / f"replay-{schema}",
            run_id=f"phase04b-stage-{stage.lower()}-{schema}", timeout=3600,
            feature_queue_capacity=65536, max_receipt_identities=5_000_000,
            schema=schema)
        counts = report["counters"]
        if (report["status"] != "COMPLETE"
                or counts.get("packets_seen") != prepared["output_packets"]
                or counts.get("packets_parsed") != prepared["counts"].get("valid", 0)
                or counts.get("packets_unsupported") != prepared["counts"].get("unsupported", 0)
                or counts.get("packets_malformed") != 0
                or counts.get("feature_records_written") != counts.get("flows_created")):
            raise ValueError(f"Stage {stage} {schema} engine/packet/flow accounting failed")
        reports[schema] = report
    prepared["cross_chunk_packet_duplicate_candidates_require_review"] = bool(
        prepared["counts"].get("cross_chunk_duplicate_candidate", 0))
    (partial / "filtered_parent.pcap").unlink()
    prepared["temporary_output_path"] = prepared.pop("output_path")
    prepared["temporary_output_deleted"] = True
    prepared["packet_exclusions_path"] = str(output / "packet_exclusions.jsonl")
    write_json(partial / "preparation_report.json", prepared)
    for schema, report in reports.items():
        report["native_records_path"] = str(output / f"replay-{schema}" / f"native_features_{schema}.jsonl")
        report["receipts_path"] = str(output / f"replay-{schema}" / "observation_receipts.jsonl")
        report["temporary_pcap_deleted"] = True
        write_json(partial / f"replay-{schema}" / "replay_report.json", report)
    final = {"status": "COMPLETE_CONTINUOUS_JANUARY_PARENT_STAGE",
        "stage": stage, "source_chunks": STAGES[stage],
        "preparation": prepared, "replays": reports,
        "temporary_combined_capture_deleted_after_verification": True,
        "research_only": True}
    write_json(partial / "stage_report.json", final)
    partial.replace(output)
    return final


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=STAGES, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--with-v2", action="store_true")
    args = parser.parse_args()
    try:
        result = run_stage(args.stage, args.output, with_v2=args.with_v2)
    except Exception as exc:
        partial = args.output.with_name(args.output.name + ".partial")
        if partial.is_dir():
            for name in ("filtered_parent.pcap", "filtered_parent.pcap.partial"):
                (partial / name).unlink(missing_ok=True)
            write_json(partial / "failure.json", {"status": "FAILED_STAGE_PRESERVED",
                "stage": args.stage, "error_type": type(exc).__name__, "error": str(exc),
                "temporary_capture_removed": True})
            failed = args.output.with_name(args.output.name + ".failed")
            if not failed.exists():
                partial.replace(failed)
        raise
    print(json.dumps({"status": result["status"], "source_chunks": result["source_chunks"],
        "source_packets": result["preparation"]["source_packets"],
        "flows": {schema: report["counters"]["flows_created"]
                  for schema, report in result["replays"].items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
