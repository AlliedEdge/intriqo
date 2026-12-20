"""Bounded January source preflight; stop on a hard ordering/duplicate gate."""

from __future__ import annotations

import argparse
from collections import defaultdict
from itertools import islice
import json
from pathlib import Path
import shutil

from .dataset_qualification import _packets, stream_digest, write_json
from .unsw_parent_stream import RECOVERY, SOURCE_ROOT, _available_ram


def preflight(output: Path, sample_packets: int = 20_000) -> dict:
    if output.exists():
        raise FileExistsError(output)
    listed = {row["path"]: row for row in json.loads(RECOVERY.read_text())["files"]}
    folder = SOURCE_ROOT / "pcap files/pcaps 22-1-2015"
    chunks = []
    by_size = defaultdict(list)
    for number in range(1, 54):
        path = folder / f"{number}.pcap"
        relative = path.relative_to(SOURCE_ROOT).as_posix()
        size = path.stat().st_size
        if listed[relative]["size"] != size:
            raise ValueError(f"recovery size mismatch at chunk {number}")
        with path.open("rb") as source:
            magic = source.read(4).hex()
        sample = list(islice(_packets(path), sample_packets))
        if not sample:
            raise ValueError(f"empty chunk {number}")
        times = [packet[0] for packet in sample]
        if any(t is None for t in times):
            raise ValueError(f"missing sample timestamp at chunk {number}")
        chunks.append({"number": number, "path": str(path), "bytes": size,
            "format_magic": magic, "sample_packets": len(sample),
            "sample_first_timestamp_epoch": float(times[0]),
            "sample_last_timestamp_epoch": float(times[-1]),
            "sample_timestamp_reversals": sum(b < a for a, b in zip(times, times[1:])),
            "sample_datalinks": sorted({packet[3] for packet in sample}),
            "sample_resolutions": sorted({str(packet[5]) for packet in sample})})
        by_size[size].append(number)
    exact_duplicate_files = []
    for numbers in by_size.values():
        if len(numbers) < 2:
            continue
        digests = defaultdict(list)
        for number in numbers:
            digests[stream_digest(folder / f"{number}.pcap", "sha256")].append(number)
        for sha, group in digests.items():
            if len(group) > 1:
                exact_duplicate_files.append({"chunks": group, "sha256": sha})
    sample_order_reversals = [{"previous_chunk": a["number"],
        "next_chunk": b["number"],
        "previous_sample_first_epoch": a["sample_first_timestamp_epoch"],
        "next_sample_first_epoch": b["sample_first_timestamp_epoch"]}
        for a, b in zip(chunks, chunks[1:])
        if b["sample_first_timestamp_epoch"] < a["sample_first_timestamp_epoch"]]
    free = shutil.disk_usage(output.parent).free
    ram = _available_ram()
    total = sum(row["bytes"] for row in chunks)
    status = ("BLOCKED_DUPLICATE_OR_ORDERING" if exact_duplicate_files or sample_order_reversals
              else "SAMPLED_STRUCTURE_ONLY")
    result = {"status": status, "sample_packets_per_chunk": sample_packets,
        "sample_only_not_complete_structural_validation": True,
        "source_chunk_count": len(chunks), "source_total_bytes": total,
        "chunks": chunks, "exact_duplicate_files": exact_duplicate_files,
        "sample_order_reversals": sample_order_reversals,
        "available_disk_bytes": free, "available_ram_bytes": ram,
        "stage_c_launched": False,
        "gate_decision": "STOP_BEFORE_FULL_EXTRACTION" if status.startswith("BLOCKED") else
                         "REQUIRES_COMPLETE_PACKET_VALIDATION"}
    write_json(output, result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = preflight(args.output)
    print(json.dumps({k: result[k] for k in ("status", "source_chunk_count",
        "source_total_bytes", "exact_duplicate_files", "sample_order_reversals")}, sort_keys=True))


if __name__ == "__main__":
    main()
