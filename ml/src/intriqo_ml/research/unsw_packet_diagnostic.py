"""Research-only packet accounting mirroring the current native IPv4 parser."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Any

from .dataset_qualification import _packets, _timestamp_text


def classify(data: bytes, captured: int, original: int, link: int, *,
             details: bool = True) -> tuple[str, dict[str, Any]]:
    """Classify one PCAP record without changing its bytes or timestamp."""
    if original > captured:
        return "truncated", {}
    if link == 113:
        if len(data) < 16:
            return "malformed:sll_header", {}
        if data[14:16] != b"\x08\x00":
            return "unsupported", {}
        ip = 16
    elif link == 1:
        if len(data) < 14:
            return "malformed:ethernet_header", {}
        if data[12:14] != b"\x08\x00":
            return "unsupported", {}
        ip = 14
    elif link in (12, 101, 228):
        ip = 0
    else:
        raise ValueError(f"unsupported pilot link type {link}")
    if len(data) <= ip:
        return "malformed:empty_ip", {}
    version = data[ip] >> 4
    if version != 4:
        if version == 6 and link in (12, 101):
            return "unsupported", {}
        return "malformed:ip_version", {}
    if len(data) < ip + 20:
        return "malformed:ip_header_short", {}
    ihl = (data[ip] & 15) * 4
    if ihl < 20 or len(data) < ip + ihl:
        return "malformed:ip_ihl", {}
    proto = data[ip + 9]
    flags = int.from_bytes(data[ip + 6:ip + 8], "big")
    info = {}
    if details:
        info = {"src_ip": ".".join(map(str, data[ip + 12:ip + 16])),
            "dst_ip": ".".join(map(str, data[ip + 16:ip + 20])),
            "protocol_number": proto, "ip_identification": int.from_bytes(data[ip + 4:ip + 6], "big"),
            "fragment_offset_units": flags & 0x1fff, "more_fragments": bool(flags & 0x2000)}
    total = int.from_bytes(data[ip + 2:ip + 4], "big")
    if total < ihl or len(data) < ip + total:
        return ("malformed:ip_total_length", info) if details else classify(data, captured, original, link)
    l4 = ip + ihl
    payload = total - ihl
    if proto == 6:
        if payload < 20:
            parser = "malformed:tcp_short"
        else:
            header_length = (data[l4 + 12] >> 4) * 4
            parser = ("malformed:tcp_header_length" if header_length < 20 or header_length > payload
                      else "valid")
            if details:
                info["src_port"] = int.from_bytes(data[l4:l4 + 2], "big")
                info["dst_port"] = int.from_bytes(data[l4 + 2:l4 + 4], "big")
    elif proto == 17:
        if payload < 8:
            parser = "malformed:udp_short"
        else:
            udp_length = int.from_bytes(data[l4 + 4:l4 + 6], "big")
            parser = ("malformed:udp_length" if udp_length < 8 or udp_length > payload
                      else "valid")
            if details:
                info["src_port"] = int.from_bytes(data[l4:l4 + 2], "big")
                info["dst_port"] = int.from_bytes(data[l4 + 2:l4 + 4], "big")
    elif proto == 1:
        parser = "malformed:icmp_short" if payload < 4 else "valid"
    else:
        parser = "valid"
    if not details and (parser != "valid" or flags & 0x3fff):
        return classify(data, captured, original, link)
    if flags & 0x3fff:
        info["parser_would_accept_fragment"] = parser == "valid"
        info["parser_result_without_fragment_screen"] = parser
        return "fragment", info
    return parser, info


def scan(path: Path, output: Path) -> dict[str, Any]:
    if output.exists():
        raise FileExistsError(output)
    counts: Counter[str] = Counter()
    excluded = []
    previous_timestamp = None
    first_timestamp = None
    last_timestamp = None
    links = set()
    resolutions = set()
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(block)
    for index, (timestamp, captured, original, link, data, resolution, _) in enumerate(_packets(path), 1):
        category, info = classify(data, captured, original, link)
        counts[category] += 1
        links.add(link)
        resolutions.add(str(resolution))
        if previous_timestamp is not None and timestamp < previous_timestamp:
            counts["timestamp_reversal"] += 1
        previous_timestamp = timestamp
        first_timestamp = timestamp if first_timestamp is None else first_timestamp
        last_timestamp = timestamp
        if category not in ("valid", "unsupported"):
            excluded.append({"packet_index": index, "timestamp_epoch": _timestamp_text(timestamp),
                "category": category, "packet_sha256": hashlib.sha256(data).hexdigest(),
                "packet_info": info})
    result = {"status": "COMPLETE_PACKET_DIAGNOSTIC",
        "path": str(path), "source_size": path.stat().st_size,
        "source_sha256": digest.hexdigest(), "packet_count": sum(v for k, v in counts.items() if k != "timestamp_reversal"),
        "counts": dict(counts), "excluded_packets": excluded,
        "datalinks": sorted(links), "resolutions": sorted(resolutions),
        "first_timestamp_epoch": _timestamp_text(first_timestamp),
        "last_timestamp_epoch": _timestamp_text(last_timestamp)}
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".partial")
    temporary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    temporary.replace(output)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = scan(args.pcap, args.output)
    print(json.dumps({"packet_count": result["packet_count"], "counts": result["counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
