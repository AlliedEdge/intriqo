"""Complete read-only wiretap source audit for the frozen February inventory."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import io
import json
from pathlib import Path
import resource
import subprocess
import time

from .dataset_qualification import _packets, stream_digest, write_json
from .unsw_parent_stream import SOURCE_ROOT

ROOT = SOURCE_ROOT.parent / ".intriqo-research-derived"
PROTOCOL = Path("research/NATIVE_HELDOUT_EVALUATION_PROTOCOL.md")


def frozen(out):
    protocol = json.loads((out / "protocol.json").read_text())
    if stream_digest(PROTOCOL, "sha256") != protocol["protocol_sha256"]:
        raise ValueError("Qualification protocol fingerprint changed")
    for path, sha in protocol["prior_artifacts"].items():
        if stream_digest(ROOT / path, "sha256") != sha:
            raise ValueError(f"Prior receipt changed: {path}")
    recovery = SOURCE_ROOT / ".unsw-nb15-recovery/manifest.json"
    if stream_digest(recovery, "sha256") != protocol["recovery_sha256"]:
        raise ValueError("Recovery inventory changed")
    return protocol


def january_hashes():
    result = {}
    for name in (
        "phase_04c/prefix31_source_manifest.json",
        "phase_04c/midnight_boundary_source_scan.json",
        "phase_04c/staged_duplicates_source_scan.json",
    ):
        for row in json.loads((ROOT / name).read_text()).get("chunks", []):
            if row.get("sha256_locally_computed"):
                result[row["sha256_locally_computed"]] = row["path"]
    stage = json.loads((ROOT / "phase_04b/stage_c_preflight.json").read_text())
    for row in stage["exact_duplicate_files"]:
        result[row["sha256"]] = "January preflight exact duplicate group"
    return result


def inspect(path, expected):
    actual = path.stat().st_size
    if actual != expected:
        raise ValueError(f"size mismatch: {actual} vs {expected}")
    process = subprocess.run(
        [
            "capinfos",
            "-T",
            "-t",
            "-E",
            "-c",
            "-s",
            "-a",
            "-e",
            "-S",
            "-o",
            "-H",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    [row] = list(csv.DictReader(io.StringIO(process.stdout), delimiter="\t"))
    start = int(Decimal(row["Start time"]) * 10**9)
    end = int(Decimal(row["End time"]) * 10**9)
    n = int(row["Number of packets"])
    with path.open("rb") as capture:
        magic = capture.read(4).hex()
    first, _, _, link, _, tick, iface = next(_packets(path))
    if (
        not n
        or int(row["File size (bytes)"]) != actual
        or first is None
        or link != 113
        or row["File encapsulation"] != "linux-sll"
        or (tick * 10**9).denominator != 1
    ):
        raise ValueError("unsupported capture structure or clock")
    return {
        "bytes": actual,
        "sha256": row["SHA256"],
        "format": row["File type"],
        "magic": magic,
        "datalink": link,
        "first_interface": iface,
        "first_interface_tick": str(tick),
        "packets": n,
        "min_ns": start,
        "max_ns": end,
        "first_ns": int(first * 10**9),
        "strict_time_order": row["Strict time order"],
        "min_utc": datetime.fromtimestamp(start // 10**9, timezone.utc).isoformat(),
        "max_utc": datetime.fromtimestamp(end // 10**9, timezone.utc).isoformat(),
        "parser_messages": process.stderr.strip(),
    }


def overlap_probe(lower, upper, budget=100000):
    """Sample the later chunk's prefix against the preceding chunk's suffix."""
    from collections import deque
    from itertools import islice

    def signature(row):
        time, captured, original, link, data, *_ = row
        return (
            time,
            captured,
            original,
            link,
            hashlib.blake2b(data, digest_size=16).digest(),
        )

    tail = set(map(signature, deque(_packets(lower), maxlen=budget)))
    head = list(map(signature, islice(_packets(upper), budget)))
    return {
        "tail_sample": len(tail),
        "head_sample": len(head),
        "exact_timestamp_and_payload_signature_matches": sum(k in tail for k in head),
    }


def scan(out):
    protocol = frozen(out)
    target = out / "source_scan.json"
    if target.exists():
        raise FileExistsError(target)
    previous = None
    rows = []
    earlier = {}
    known_jan = january_hashes()
    prefix = []
    started = time.perf_counter()
    expected_paths = {SOURCE_ROOT / item["path"] for item in protocol["inventory"]}
    actual_paths = {
        p for p in next(iter(expected_paths)).parent.iterdir() if p.is_file()
    }
    unexpected = sorted(str(p) for p in actual_paths - expected_paths)
    for n, item in enumerate(protocol["inventory"], 1):
        path = SOURCE_ROOT / item["path"]
        row = {"number": n, "path": str(path), "expected": item, "failures": []}
        try:
            row.update(inspect(path, item["size"]))
        except (
            ValueError,
            OSError,
            KeyError,
            StopIteration,
            subprocess.SubprocessError,
        ) as exc:
            row["failures"].append(str(exc))
        if "sha256" in row:
            digest = row["sha256"]
            if digest in earlier:
                row["duplicate_of"] = earlier[digest]
                row["failures"].append("exact February file alias")
            earlier.setdefault(digest, n)
            if digest in known_jan:
                row["january_alias"] = known_jan[digest]
                row["failures"].append("exact January file alias")
            if previous and "max_ns" in previous:
                row["boundary_gap_ns"] = row["min_ns"] - previous["max_ns"]
                gap = row["boundary_gap_ns"]
                if not 0 < gap <= protocol["max_gap_ns"]:
                    row["failures"].append("overlapping or discontinuous boundary")
                if gap <= 0:
                    row["overlap_probe"] = (
                        {"method": "entire-file digest match"}
                        if digest == previous["sha256"]
                        else overlap_probe(Path(previous["path"]), path)
                    )
        if not row["failures"] and len(prefix) == n - 1:
            prefix.append(n)
        rows.append(row)
        previous = row
        write_json(out / "source_progress.json", {"chunks": rows, "prefix": prefix})
        print(
            n,
            row.get("packets"),
            row.get("boundary_gap_ns"),
            row["failures"],
            flush=True,
        )
    scan_result = {
        "status": "COMPLETE_INVENTORY_SCAN",
        "chunks": rows,
        "prefix": prefix,
        "missing_paths": sorted(str(p) for p in expected_paths - actual_paths),
        "unexpected_paths": unexpected,
        "january_receipt_distinct_hashes": len(known_jan),
        "packet_total_structurally_read": sum(r.get("packets", 0) for r in rows),
        "formats": dict(Counter(r.get("format", "failed") for r in rows)),
        "capinfos_version": subprocess.check_output(
            ["capinfos", "-v"], text=True
        ).splitlines()[0],
        "scan_seconds": time.perf_counter() - started,
        "parent_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "child_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    }
    write_json(target, scan_result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    scan(parser.parse_args().output)
