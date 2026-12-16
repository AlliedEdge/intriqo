"""Synthetic tests for the Phase 2A research CLI."""

import hashlib
from pathlib import Path
import struct
from zipfile import ZipFile

import pytest
import intriqo_ml.research.dataset_qualification as qualification

from intriqo_ml.research.dataset_qualification import (
    inspect_capture, inventory, main, read_json, verify, write_json,
)


def test_inventory_and_source_size_states(tmp_path: Path) -> None:
    base = tmp_path / "sample"
    base.mkdir()
    (base / "a.pcap").write_bytes(b"abc")
    (base / "empty.tmp").touch()
    recovery = base / "manifest.json"
    write_json(recovery, {"files": [{"path": "a.pcap", "size": 3},
                                      {"path": "missing.csv", "size": 2}]})
    config = {"dataset_root": str(tmp_path), "datasets": [{"name": "sample",
        "recovery_manifest": "sample/manifest.json"}]}
    found = inventory(config)["datasets"][0]
    assert found["file_count"] == 3
    assert next(f for f in found["files"] if f["path"] == "empty.tmp")["flags"] == ["EMPTY", "INCOMPLETE_OR_STAGED"]
    statuses = {f["path"]: f["status"] for f in verify(config)["files"]}
    assert statuses == {"a.pcap": "SOURCE_SIZE_VERIFIED", "empty.tmp": "UNVERIFIED",
                        "manifest.json": "UNVERIFIED", "missing.csv": "MISSING"}
    (base / "a.pcap").write_bytes(b"bad size")
    assert verify(config)["files"][0]["status"] == "CORRUPTED"
    assert read_json(recovery)["files"][0]["size"] == 3


def test_cli_reports_missing_source(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    output = tmp_path / "integrity.json"
    write_json(config, {"dataset_root": str(tmp_path), "datasets": [{"name": "absent"}]})
    assert main(["verify", "--config", str(config), "--output", str(output)]) == 2
    assert read_json(output)["datasets"] == [{"dataset": "absent", "status": "MISSING"}]


def test_archive_checksum_is_distinct_from_extraction(tmp_path: Path) -> None:
    base = tmp_path / "sample"
    base.mkdir()
    archive = tmp_path / "source.zip"
    with ZipFile(archive, "w") as stream:
        stream.writestr("data.csv", "abc")
    (base / "data.csv").write_text("xyz")  # same length, different content
    config = {"dataset_root": str(tmp_path), "datasets": [{"name": "sample", "archives": [
        {"path": "source.zip", "md5": hashlib.md5(archive.read_bytes()).hexdigest()}]}]}
    metadata = verify(config)
    assert metadata["archives"][0]["status"] == "SOURCE_CHECKSUM_VERIFIED"
    assert metadata["files"][0]["status"] == "STRUCTURE_VERIFIED"
    compared = verify(config, metadata, hash_extracted=True)
    assert compared["archives"][0]["status"] == "SOURCE_CHECKSUM_VERIFIED"
    assert compared["files"][0]["status"] == "CORRUPTED"


def test_archive_byte_comparison_resumes_checkpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = tmp_path / "sample"
    base.mkdir()
    archive = tmp_path / "source.zip"
    with ZipFile(archive, "w") as stream:
        stream.writestr("one.csv", "one")
        stream.writestr("two.csv", "two")
    for name in ("one.csv", "two.csv"):
        (base / name).write_text(name[:3])
    config = {"dataset_root": str(tmp_path), "datasets": [{"name": "sample", "archives": [
        {"path": "source.zip", "md5": hashlib.md5(archive.read_bytes()).hexdigest()}]}]}
    receipt = tmp_path / "receipt.json"
    def stop_after_first(state: dict) -> None:
        write_json(receipt, state)
        raise RuntimeError("interrupted")
    with pytest.raises(RuntimeError, match="interrupted"):
        verify(config, hash_extracted=True, checkpoint=stop_after_first)
    assert read_json(receipt)["incomplete"] is True
    original_compare = qualification._zip_member_equal
    def compare_only_remaining(stream: ZipFile, name: str, path: Path) -> bool:
        assert name != "one.csv"
        return original_compare(stream, name, path)
    monkeypatch.setattr(qualification, "_zip_member_equal", compare_only_remaining)
    resumed = verify(config, read_json(receipt), hash_extracted=True)
    assert resumed["incomplete"] is False
    assert [f["status"] for f in resumed["files"]] == ["SOURCE_CHECKSUM_VERIFIED"] * 2


def _ipv4() -> bytes:
    return b"\x45\x00\x00\x14" + b"\x00" * 16


def test_pcap_bounded_and_complete(tmp_path: Path) -> None:
    path = tmp_path / "sample.pcap"
    ethernet = b"\x00" * 12 + b"\x08\x00" + _ipv4()
    payload = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    payload += struct.pack("<IIII", 2, 0, len(ethernet), len(ethernet)) + ethernet
    payload += struct.pack("<IIII", 1, 0, len(ethernet), len(ethernet) + 1) + ethernet
    path.write_bytes(payload)
    assert inspect_capture(path, 1)["scope"] == "BOUNDED_SAMPLE"
    full = inspect_capture(path, None)
    assert full["scope"] == "COMPLETE_FILE"
    assert full["counts"]["timestamp_reversals"] == 1
    assert full["counts"]["truncated_packets"] == 1
    assert full["counts"]["ipv4"] == 2
    path.write_bytes(payload[:-1])
    assert inspect_capture(path, None)["scope"] == "FAILED"


def test_linux_cooked_link_parses_ipv4(tmp_path: Path) -> None:
    path = tmp_path / "cooked.pcap"
    cooked = b"\x00" * 14 + b"\x08\x00" + _ipv4()
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 113)
                     + struct.pack("<IIII", 1, 0, len(cooked), len(cooked)) + cooked)
    assert inspect_capture(path, None)["counts"]["ipv4"] == 1


def test_pcapng_interface_resolution(tmp_path: Path) -> None:
    path = tmp_path / "sample.pcapng"
    def block(kind: int, body: bytes) -> bytes:
        length = len(body) + 12
        return struct.pack("<II", kind, length) + body + struct.pack("<I", length)
    section = block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    option = struct.pack("<HH", 9, 1) + b"\x09\x00\x00\x00" + struct.pack("<HH", 0, 0)
    interface = block(1, struct.pack("<HHI", 101, 0, 65535) + option)
    packet = block(6, struct.pack("<IIIII", 0, 0, 1_000_000_000, 20, 20) + _ipv4())
    path.write_bytes(section + interface + packet)
    result = inspect_capture(path, None)
    assert result["scope"] == "COMPLETE_FILE"
    assert result["first_timestamp_epoch"] == "1"
    assert result["timestamp_resolution_seconds"] == {"0.000000001": 1}
    assert result["datalinks"] == {"101": 1}
