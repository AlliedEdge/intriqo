"""Complete streaming structural/time scan of selected January source chunks."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time

from .dataset_qualification import _packets, stream_digest, write_json
from .unsw_parent_stream import RECOVERY, SOURCE_ROOT


def scan(numbers: list[int], output: Path, *, override_root: Path | None = None) -> dict:
    if output.exists():
        raise FileExistsError(output)
    listed = {entry["path"]: entry for entry in json.loads(RECOVERY.read_text())["files"]}
    base = SOURCE_ROOT / "pcap files/pcaps 22-1-2015"
    started = time.perf_counter()
    chunks = []
    previous_last = None
    seen_hashes = {}
    for number in numbers:
        local = base / f"{number}.pcap"
        staged = override_root / f"{number}.pcap" if override_root else None
        path = staged if staged is not None and staged.exists() else local
        relative = local.relative_to(SOURCE_ROOT).as_posix()
        expected = listed[relative]
        if path.stat().st_size != expected["size"]:
            raise ValueError(f"source size mismatch at chunk {number}")
        digest = stream_digest(path, "sha256")
        first = None
        last = None
        minimum = None
        maximum = None
        reversals = 0
        packets = 0
        links = Counter()
        resolutions = Counter()
        prior = None
        for ts, captured, original, link, data, resolution, _ in _packets(path):
            packets += 1
            if ts is None or captured != len(data) or original < captured:
                raise ValueError(f"invalid packet timestamp/length at {number}:{packets}")
            if (ts * 1_000_000_000).denominator != 1:
                raise ValueError(f"non-nanosecond-exact timestamp at {number}:{packets}")
            if first is None:
                first = ts
            if prior is not None and ts < prior:
                reversals += 1
            last = ts
            minimum = ts if minimum is None or ts < minimum else minimum
            maximum = ts if maximum is None or ts > maximum else maximum
            prior = ts
            links[link] += 1
            resolutions[str(resolution)] += 1
        if packets == 0:
            raise ValueError(f"empty capture at chunk {number}")
        boundary = None if previous_last is None else float(first - previous_last)
        row = {"number": number, "path": str(path), "expected_remote_unique_id": expected["id"],
            "expected_remote_etag": expected["etag"],
            "bytes": path.stat().st_size, "sha256_locally_computed": digest,
            "packet_count": packets, "first_timestamp_epoch": float(first),
            "last_timestamp_epoch": float(last), "min_timestamp_epoch": float(minimum),
            "max_timestamp_epoch": float(maximum), "within_chunk_timestamp_reversals": reversals,
            "boundary_gap_seconds": boundary,
            "datalink_packet_counts": dict(links), "resolution_packet_counts": dict(resolutions),
            "duplicate_of_prior_chunk": seen_hashes.get(digest)}
        chunks.append(row)
        write_json(output.with_suffix(".progress.json"), {"chunks_complete": chunks})
        print(json.dumps({"number": number, "packets": packets,
            "boundary_gap_seconds": boundary, "duplicate": seen_hashes.get(digest)}), flush=True)
        previous_last = last
        seen_hashes.setdefault(digest, number)
    bad = [row["number"] for row in chunks if row["duplicate_of_prior_chunk"] or
        (row["boundary_gap_seconds"] is not None and row["boundary_gap_seconds"] < 0) or
        set(row["datalink_packet_counts"]) != {113}]
    result = {"status": "COMPLETE_STRUCTURAL_SCAN" if not bad else "STRUCTURAL_GATE_FAILED",
        "numbers": numbers, "chunks": chunks, "hard_gate_fail_chunks": bad,
        "packets": sum(row["packet_count"] for row in chunks),
        "bytes": sum(row["bytes"] for row in chunks),
        "wall_seconds": time.perf_counter() - started,
        "remote_sha256_independently_available": False}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--last", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--override-root", type=Path)
    args = parser.parse_args()
    if not (1 <= args.first <= args.last <= 53):
        raise ValueError("invalid January chunk range")
    scan(list(range(args.first, args.last + 1)), args.output, override_root=args.override_root)


if __name__ == "__main__":
    main()
