"""Freeze the verified longest January source prefix before native extraction."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .dataset_qualification import read_json, stream_digest, write_json


def combine(first_scan: Path, second_scan: Path, staged_scan: Path,
            repair_receipt: Path, plan: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    first = read_json(first_scan)
    second = read_json(second_scan)
    duplicate = read_json(staged_scan)
    repair = read_json(repair_receipt)
    frozen = read_json(plan)
    if (first["status"] != "COMPLETE_STRUCTURAL_SCAN" or
        second["status"] != "COMPLETE_STRUCTURAL_SCAN" or
        first["numbers"] != list(range(1, 21)) or
        second["numbers"] != list(range(21, 32)) or
        repair["status"] != "THREE_SUSPICIOUS_OFFICIAL_FILES_STAGED" or
        frozen["decision_path"] != "B_LONGEST_VERIFIABLE_CONTINUOUS_PREFIX_BEFORE_CHUNK32_DISCONTINUITY"):
        raise ValueError("source and plan receipts do not qualify prefix31")
    chunks = [*first["chunks"], *second["chunks"]]
    boundary = chunks[20]["first_timestamp_epoch"] - chunks[19]["last_timestamp_epoch"]
    chunks[20]["boundary_gap_seconds"] = boundary
    hashes = [row["sha256_locally_computed"] for row in chunks]
    if len(set(hashes)) != 31:
        raise ValueError("duplicate capture file in prefix31")
    gaps = [row["boundary_gap_seconds"] for row in chunks[1:]]
    if (any(gap is None or not 0 <= gap <= 2 for gap in gaps) or
        any(set(row["datalink_packet_counts"]) != {"113"} or
            set(row["resolution_packet_counts"]) != {"1/1000000"}
            for row in chunks)):
        raise ValueError("prefix31 boundary/datalink/precision gate failed")
    if chunks[-1]["last_timestamp_epoch"] >= 1421971200:
        raise ValueError("prefix31 extends past January 22 UTC label window")
    selected_duplicate = {row["number"]: row for row in duplicate["chunks"]}
    if (selected_duplicate[21]["sha256_locally_computed"] != hashes[20] or
        selected_duplicate[32]["sha256_locally_computed"] != hashes[20] or
        selected_duplicate[52]["sha256_locally_computed"] != hashes[20] or
        selected_duplicate[32]["first_timestamp_epoch"] >= chunks[-1]["last_timestamp_epoch"]):
        raise ValueError("chunk32 discontinuity or official duplication evidence changed")
    result = {"status": "COMPLETE_STRUCTURAL_SCAN", "numbers": list(range(1, 32)),
        "chunks": chunks, "packets": sum(row["packet_count"] for row in chunks),
        "bytes": sum(row["bytes"] for row in chunks),
        "maximum_boundary_gap_seconds": max(gaps),
        "minimum_boundary_gap_seconds": min(gaps),
        "boundary_20_to_21_seconds": boundary,
        "within_chunk_timestamp_reversals": sum(row["within_chunk_timestamp_reversals"] for row in chunks),
        "first_timestamp_epoch": chunks[0]["first_timestamp_epoch"],
        "last_timestamp_epoch": chunks[-1]["last_timestamp_epoch"],
        "cut1_epoch_after_chunk20": chunks[19]["last_timestamp_epoch"],
        "cut2_epoch_after_chunk25": chunks[24]["last_timestamp_epoch"],
        "next_chunk32": {"sha256_locally_computed": hashes[20],
            "duplicate_of_chunk": 21,
            "first_timestamp_epoch": selected_duplicate[32]["first_timestamp_epoch"]},
        "source_scan_receipts": {"chunks1_20_sha256": stream_digest(first_scan, "sha256"),
            "chunks21_31_sha256": stream_digest(second_scan, "sha256"),
            "staged_duplicates_sha256": stream_digest(staged_scan, "sha256"),
            "official_repair_receipt_sha256": stream_digest(repair_receipt, "sha256")},
        "frozen_plan_sha256": stream_digest(plan, "sha256"),
        "remote_authoritative_sha256_available": False,
        "independent_capture_date_test": False}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("first-scan", "second-scan", "staged-scan", "repair-receipt", "plan", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = combine(args.first_scan, args.second_scan, args.staged_scan,
        args.repair_receipt, args.plan, args.output)
    print(json.dumps({k: result[k] for k in ("status", "packets", "bytes",
        "maximum_boundary_gap_seconds", "cut1_epoch_after_chunk20",
        "cut2_epoch_after_chunk25")}, sort_keys=True))


if __name__ == "__main__":
    main()
