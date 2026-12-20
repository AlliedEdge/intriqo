"""Losslessly concatenate adjacent, compatible classic PCAP chunks for research."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import time

from .dataset_qualification import stream_digest


def combine(first: Path, second: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".partial")
    source_hashes = []
    output_hash = hashlib.sha256()
    source_body_bytes = []
    started = time.perf_counter()
    header = None
    try:
        with temporary.open("xb") as sink:
            for index, path in enumerate((first, second)):
                source_hash = hashlib.sha256()
                body_bytes = 0
                with path.open("rb") as stream:
                    current = stream.read(24)
                    if len(current) != 24 or current[:4] not in (
                        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                        raise ValueError("invalid classic PCAP source header")
                    if header is None:
                        header = current
                        sink.write(current)
                        output_hash.update(current)
                    elif current != header:
                        raise ValueError("adjacent PCAP global headers differ")
                    source_hash.update(current)
                    while chunk := stream.read(4 * 1024 * 1024):
                        sink.write(chunk)
                        source_hash.update(chunk)
                        output_hash.update(chunk)
                        body_bytes += len(chunk)
                source_hashes.append(source_hash.hexdigest())
                source_body_bytes.append(body_bytes)
        if output_hash.hexdigest() != stream_digest(temporary, "sha256"):
            raise ValueError("combined PCAP readback hash mismatch")
        temporary.replace(output)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    receipt = {"status": "LOSSLESS_CLASSIC_PCAP_BODY_CONCATENATION",
        "sources": [str(first), str(second)],
        "source_sha256": source_hashes, "source_body_bytes": source_body_bytes,
        "global_header_sha256": hashlib.sha256(header).hexdigest(),
        "output_path": str(output), "output_sha256": output_hash.hexdigest(),
        "output_bytes": output.stat().st_size,
        "byte_identity_rule": "first 24-byte global header followed by both complete packet-record byte streams in original order",
        "source_timestamps_or_packet_bytes_modified": False,
        "wall_seconds": time.perf_counter() - started}
    receipt_path = output.with_suffix(output.suffix + ".receipt.json")
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(combine(args.first, args.second, args.output), sort_keys=True))


if __name__ == "__main__":
    main()
