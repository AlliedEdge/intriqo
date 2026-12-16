"""Independent bounded replay diagnostic for native IAT export exclusions.

This mirrors only the existing IPv4 parser, bidirectional key and 60-second
retirement rules to identify which flow IDs cannot produce v2 IAT. It does not
create substitute native features or labels.
"""

from __future__ import annotations

from dataclasses import dataclass
from heapq import heappop, heappush
import ipaddress
from pathlib import Path
from typing import Any

from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2

from .dataset_qualification import _packets, write_json


Key = tuple[str, str, int, int, str]


def _native_ipv4_tuple(link: int, data: bytes, captured: int, original: int) -> Key | None:
    if original > captured or link != 1 or len(data) < 34 or data[12:14] != b"\x08\x00":
        return None
    ip = 14
    version_ihl = data[ip]
    if version_ihl >> 4 != 4 or version_ihl & 15 < 5:
        return None
    ihl = (version_ihl & 15) * 4
    if len(data) < ip + ihl:
        return None
    total = int.from_bytes(data[ip + 2:ip + 4], "big")
    if total < ihl or len(data) < ip + total:
        return None
    src = str(ipaddress.IPv4Address(data[ip + 12:ip + 16]))
    dst = str(ipaddress.IPv4Address(data[ip + 16:ip + 20]))
    protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(data[ip + 9], "OTHER")
    payload = total - ihl
    l4 = ip + ihl
    sport = dport = 0
    if protocol == "TCP":
        if payload < 20:
            return None
        sport = int.from_bytes(data[l4:l4 + 2], "big")
        dport = int.from_bytes(data[l4 + 2:l4 + 4], "big")
        offset = data[l4 + 12] >> 4
        if offset < 5 or offset * 4 > payload:
            return None
    elif protocol == "UDP":
        if payload < 8:
            return None
        sport = int.from_bytes(data[l4:l4 + 2], "big")
        dport = int.from_bytes(data[l4 + 2:l4 + 4], "big")
        length = int.from_bytes(data[l4 + 4:l4 + 6], "big")
        if length < 8 or length > payload:
            return None
    elif protocol == "ICMP" and payload < 4:
        return None
    return src, dst, sport, dport, protocol


@dataclass
class _Flow:
    id: int
    key: Key
    first_ns: int
    last_ns: int
    previous_ns: int
    packet_count: int = 0
    reverse_time_packets: int = 0


def audit_unsupported_flows(pcap: Path, native_jsonl: Path, *, idle_seconds: int = 60,
                            max_active_flows: int = 100_000) -> dict[str, Any]:
    flows: dict[Key, _Flow] = {}
    idle: list[tuple[int, int, Key]] = []
    retired: dict[int, _Flow] = {}
    parsed = 0
    next_id = 1
    timeout_ns = idle_seconds * 1_000_000_000
    for timestamp, captured, original, link, data, _tick, _interface in _packets(pcap):
        if timestamp is None:
            raise ValueError("packet timestamp missing")
        key = _native_ipv4_tuple(link, data, captured, original)
        if key is None:
            continue
        parsed += 1
        now = int(timestamp * 1_000_000_000)
        while idle and now - idle[0][0] >= timeout_ns:
            last, flow_id, old_key = heappop(idle)
            current = flows.get(old_key)
            if current is not None and current.id == flow_id and current.last_ns == last:
                retired[current.id] = current
                del flows[old_key]
        reverse: Key = (key[1], key[0], key[3], key[2], key[4])
        canonical = key if key in flows else reverse if reverse in flows else key
        flow = flows.get(canonical)
        if flow is None:
            if len(flows) >= max_active_flows:
                raise ValueError("diagnostic does not simulate capacity eviction")
            flow = _Flow(next_id, canonical, now, now, now)
            flows[canonical] = flow
            heappush(idle, (now, next_id, canonical))
            next_id += 1
        else:
            if now < flow.previous_ns:
                flow.reverse_time_packets += 1
            flow.previous_ns = now
            if now > flow.last_ns:
                flow.last_ns = now
                heappush(idle, (now, flow.id, canonical))
        flow.packet_count += 1
    for flow in flows.values():
        retired[flow.id] = flow
    emitted: set[int] = set()
    with native_jsonl.open("rb") as source:
        for raw in source:
            record = parse_flow_feature_record_v2(raw)
            flow_id = int(record.metadata.flow_id)
            if flow_id in emitted:
                raise ValueError("duplicate native flow ID")
            emitted.add(flow_id)
    missing = sorted(set(retired) - emitted)
    unexpected = sorted(emitted - set(retired))
    details = [{"flow_id": flow_id, "tuple": retired[flow_id].key,
        "first_epoch_ns": retired[flow_id].first_ns,
        "last_epoch_ns": retired[flow_id].last_ns,
        "packet_count": retired[flow_id].packet_count,
        "within_flow_timestamp_reversals": retired[flow_id].reverse_time_packets}
        for flow_id in missing]
    return {"parser_reconstructed_packets": parsed, "flows_created": next_id - 1,
        "native_emitted_flows": len(emitted), "missing_native_flow_count": len(missing),
        "unexpected_native_flow_ids": unexpected,
        "all_missing_have_invalid_iat": all(row["within_flow_timestamp_reversals"] > 0 for row in details),
        "invalid_iat_flow_count": sum(flow.reverse_time_packets > 0 for flow in retired.values()),
        "missing_flows": details}


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--native-jsonl", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    write_json(args.output, audit_unsupported_flows(args.pcap, args.native_jsonl))


if __name__ == "__main__":
    main()
