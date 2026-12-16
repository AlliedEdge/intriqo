"""Small source-shaped and synthetic Phase 2B qualification checks."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import shutil
import struct
import time

import pytest

from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2
from intriqo_ml.flow_features import parse_flow_feature_record
from intriqo_ml.native_v2_eval.alignment import _timestamp_ns
from intriqo_ml.research.capture_conversion import convert_capture
from intriqo_ml.research.flow_loss_audit import audit_unsupported_flows
from intriqo_ml.research.genis_alignment import Annotation, align_record
from intriqo_ml.research.native_v1_audit import F0_NO_IAT, F1_NO_IAT, project_no_iat
from intriqo_ml.research.pilot_dataset import F0, F1, project_f0_f1
from intriqo_ml.research.pilot_replay import ReceiptCollector

from test_flow_features_v2 import valid_v2


def _record():
    return parse_flow_feature_record_v2(json.dumps(valid_v2()))


def _annotation(record, **overrides):
    network = record.metadata.network
    values = dict(row=2, start_ns=_timestamp_ns(record.metadata.first_seen) - 1,
                  end_ns=_timestamp_ns(record.metadata.timestamp) + 1,
                  protocol=network.protocol, src_ip=network.src_ip,
                  src_port=network.src_port, dst_ip=network.dst_ip,
                  dst_port=network.dst_port, label="bruteforce-smb")
    values.update(overrides)
    return Annotation(**values)


def _align(record, annotations, *, capture_id="attack", duplicate=False):
    start = _timestamp_ns(record.metadata.first_seen)
    end = _timestamp_ns(record.metadata.timestamp)
    config = {"benign_capture_evidence": {"benign": {"source_label": "benign-admin"}},
              "attack_capture_evidence": {"attack": {}}}
    return align_record(record, capture_id=capture_id,
        capture_start_ns=start - 10, capture_end_ns=end + 10,
        annotations=annotations, config=config, source_verified=True, duplicate=duplicate)


def test_f1_projects_only_native_measurements() -> None:
    f0, f1 = project_f0_f1(_record())
    assert len(F0) == len(f0) == 9
    assert len(F1) == len(f1) == 20
    assert f1[:9] == f0
    assert f1[9:] == pytest.approx((120, 40, 40, 40, 0, 1/3, 1/3, 1/3, 1, 1, 1))


def test_v1_no_iat_projection_matches_common_v2_fields() -> None:
    payload = valid_v2()
    v2 = parse_flow_feature_record_v2(json.dumps(payload))
    v1 = parse_flow_feature_record(json.dumps({"schema_version": "flow_features.v1",
        "metadata": payload["metadata"], "features": payload["measurements"]}))
    f0, f1 = project_no_iat(v1)
    _, full = project_f0_f1(v2)
    assert len(F0_NO_IAT) == len(f0) == 8
    assert len(F1_NO_IAT) == len(f1) == 19
    assert f1 == pytest.approx((*full[:8], *full[9:]))


def test_exact_reverse_optional_fields_and_boundaries() -> None:
    record = _record()
    exact = _annotation(record)
    assert _align(record, [exact]).status == "EXACT"
    payload = valid_v2()
    net = payload["metadata"]["network"]
    net["src_ip"], net["dst_ip"] = net["dst_ip"], net["src_ip"]
    net["src_port"], net["dst_port"] = net["dst_port"], net["src_port"]
    reversed_record = parse_flow_feature_record_v2(json.dumps(payload))
    reverse = _align(reversed_record, [exact])
    assert (reverse.status, reverse.orientation) == ("EXACT", "REVERSE")
    assert _align(record, [replace(exact, src_port=None, protocol=None)]).status == "QUALIFIED"
    assert _align(record, [replace(exact, protocol=None)]).status == "QUALIFIED"
    assert _align(record, [replace(exact, src_port=None, dst_port=None)]).status == "PARTIAL"
    assert _align(record, [replace(exact, start_ns=_timestamp_ns(record.metadata.first_seen) + 1)]).status == "PARTIAL"
    point = replace(exact, start_ns=_timestamp_ns(record.metadata.timestamp),
                    end_ns=_timestamp_ns(record.metadata.timestamp))
    assert _align(record, [point]).status == "PARTIAL"


def test_ambiguity_unknown_duplicate_and_benign() -> None:
    record = _record()
    first = _annotation(record)
    second = replace(first, row=3, label="dos-hulk")
    assert _align(record, [first, second]).status == "AMBIGUOUS"
    assert _align(record, [replace(first, src_ip="203.0.113.9")]).status == "UNKNOWN"
    assert _align(record, []).status == "REJECTED"
    assert _align(record, [first], duplicate=True).status == "REJECTED"
    benign = _align(record, [], capture_id="benign")
    assert (benign.status, benign.binary_target, benign.source_label) == ("QUALIFIED", "BENIGN", "benign-admin")
    assert _align(record, [first], capture_id="benign").status == "AMBIGUOUS"


def test_missing_gt_protocol_requires_documented_service_protocol() -> None:
    record = _record()
    annotation = _annotation(record, protocol=None, src_port=None)
    config = {"benign_capture_evidence": {}, "attack_capture_evidence": {"attack": {}},
              "expected_protocol_by_source_label": {"bruteforce-smb": "UDP"}}
    start = _timestamp_ns(record.metadata.first_seen)
    end = _timestamp_ns(record.metadata.timestamp)
    result = align_record(record, capture_id="attack", capture_start_ns=start - 1,
        capture_end_ns=end + 1, annotations=[annotation], config=config,
        source_verified=True)
    assert result.status == "UNKNOWN"


def _block(kind: int, body: bytes) -> bytes:
    length = len(body) + 12
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def _pcapng(path: Path, *, mixed: bool = False) -> None:
    section = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    option = struct.pack("<HH", 9, 1) + b"\x09\x00\x00\x00" + struct.pack("<HH", 0, 0)
    interface = _block(1, struct.pack("<HHI", 1, 0, 65535) + option)
    frame = b"\x00" * 12 + b"\x08\x00" + b"\x45\x00\x00\x14" + b"\x00" * 16
    packet = lambda interface_id, tick: _block(6, struct.pack("<IIIII", interface_id, 0, tick,
        len(frame), len(frame)) + frame + b"\x00" * ((-len(frame)) % 4))
    path.write_bytes(section + interface + (interface if mixed else b"")
                     + packet(0, 2) + packet(1 if mixed else 0, 1))


@pytest.mark.skipif(shutil.which("editcap") is None, reason="editcap unavailable")
def test_nanosecond_conversion_preserves_reversal_and_rejects_mixed(tmp_path: Path) -> None:
    source = tmp_path / "source.pcapng"
    _pcapng(source)
    result = convert_capture(source, tmp_path / "converted.pcap", capture_id="fixture")
    assert result["status"] == "EXACT_PACKET_PARITY"
    assert result["source_packets"]["timestamp_reversals"] == 1
    assert result["packet_comparison_count"] == 2
    native = tmp_path / "native.jsonl"
    native.write_bytes(b"")
    loss = audit_unsupported_flows(tmp_path / "converted.pcap", native)
    assert loss["flows_created"] == 1
    assert loss["missing_native_flow_count"] == 1
    assert loss["all_missing_have_invalid_iat"] is True
    _pcapng(source, mixed=True)
    with pytest.raises(ValueError, match="mixed interfaces"):
        convert_capture(source, tmp_path / "mixed.pcap", capture_id="fixture-mixed")


def test_receipt_collector_stamps_complete_live_record(tmp_path: Path) -> None:
    source = tmp_path / "native.jsonl"
    output = tmp_path / "receipts.jsonl"
    capture = {"capture_id": "fixture", "capture_session_id": "fixture",
               "parent_group": "fixture-parent"}
    class Running:
        def poll(self):
            return None
    collector = ReceiptCollector(source, output, run_id="unit", capture=capture)
    collector.process = Running()
    collector.start()
    raw = json.dumps(valid_v2()).encode()
    with source.open("wb") as stream:
        stream.write(raw + b"\n")
        stream.flush()
        for _ in range(200):
            if collector.counts["valid"]:
                break
            time.sleep(0.005)
    collector.finish()
    receipts = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(receipts) == 1
    assert receipts[0]["validation_outcome"] == "VALID"
    assert receipts[0]["observed_while_engine_running"] is True
    assert receipts[0]["ingest_ordinal"] == 1
