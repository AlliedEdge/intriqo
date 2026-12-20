"""Synthetic UNSW alignment and lossless chunk-concatenation contracts."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from intriqo_ml.research.unsw_alignment import SourceFlow, align, tuple_key
from intriqo_ml.research.unsw_pcap_concat import combine


def _metadata(first="2015-01-22T11:50:14.100000000Z",
              last="2015-01-22T11:50:14.200000000Z", reverse=False):
    endpoints = (("10.0.0.1", 1000), ("10.0.0.2", 80))
    if reverse:
        endpoints = endpoints[::-1]
    return SimpleNamespace(first_seen=first, timestamp=last, network=SimpleNamespace(
        src_ip=endpoints[0][0], src_port=endpoints[0][1],
        dst_ip=endpoints[1][0], dst_port=endpoints[1][1], protocol="TCP"))


def _flow(label=0, family=None, end=1421927414):
    key = tuple_key("10.0.0.1", 1000, "10.0.0.2", 80, "tcp")
    return SourceFlow("source:1", key, 1421927414_000000000,
                      end * 1_000_000_000, label, family,
                      "10.0.0.1", 1000, "10.0.0.2", 80)


def test_bidirectional_exact_and_gt_conflict():
    benign = _flow()
    key = benign.key
    result = align(_metadata(reverse=True), {key: [benign]}, {})
    assert result["status"] == "EXACT"
    assert result["binary_target"] == 0
    assert result["orientation"] == "REVERSE"
    attack = _flow(1, "Exploits")
    result = align(_metadata(), {key: [benign]}, {key: [attack]})
    assert result["status"] == "AMBIGUOUS"
    assert result["binary_target"] is None


def test_positive_requires_whole_flow_gt_and_partial_source_excluded():
    attack = _flow(1, "Exploits", end=1421927416)
    key = attack.key
    result = align(_metadata(last="2015-01-22T11:50:15.500000000Z"),
                   {key: [attack]}, {key: [_flow(1, "Exploits")]})
    assert result["status"] == "PARTIAL"
    assert result["binary_target"] is None
    result = align(_metadata(last="2015-01-22T11:50:17.500000000Z"),
                   {key: [attack]}, {key: [attack]})
    assert result["status"] == "PARTIAL"
    result = align(_metadata(), {key: [attack, attack]}, {key: [attack]})
    assert result["status"] == "AMBIGUOUS"


def test_unknown_remains_unlabelled():
    result = align(_metadata(), {}, {})
    assert result["status"] == "UNKNOWN"
    assert result["binary_target"] is None


def test_pcap_concatenation_preserves_packet_bytes(tmp_path: Path):
    header = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
    first, second = tmp_path / "1.pcap", tmp_path / "2.pcap"
    first.write_bytes(header + b"abc")
    second.write_bytes(header + b"defg")
    output = tmp_path / "combined.pcap"
    receipt = combine(first, second, output)
    assert output.read_bytes() == header + b"abcdefg"
    assert receipt["source_body_bytes"] == [3, 4]
    with pytest.raises(FileExistsError):
        combine(first, second, output)
