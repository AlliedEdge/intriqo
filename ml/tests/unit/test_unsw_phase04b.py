"""January annotation screening and indexed alignment contracts."""

import csv
from pathlib import Path
import struct
from types import SimpleNamespace

import pytest

from intriqo_ml.research.unsw_january_index import JanuaryIndex, build_index
from intriqo_ml.research.unsw_parent_stream import NANO_HEADER, _preflight_full_parent_sources


def _source_row(start: int, label: str, family: str = "") -> list[str]:
    row = [""] * 49
    row[0:5] = ["10.0.0.1", "1000", "10.0.0.2", "80", "tcp"]
    row[28:30] = [str(start), str(start)]
    row[47:49] = [family, label]
    return row


def _metadata() -> SimpleNamespace:
    return SimpleNamespace(first_seen="2015-01-22T11:50:14.100000000Z",
        timestamp="2015-01-22T11:50:14.200000000Z",
        network=SimpleNamespace(src_ip="10.0.0.2", src_port=80,
            dst_ip="10.0.0.1", dst_port=1000, protocol="TCP"))


def test_date_first_filter_and_indexed_alignment(tmp_path: Path):
    folder = tmp_path / "CSV Files"
    folder.mkdir()
    with (folder / "UNSW-NB15_1.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(_source_row(1421927414, "0"))
        feb = _source_row(1424000000, "bad", "unread-family")
        feb[1] = "invalid-port"
        writer.writerow(feb)
    (folder / "UNSW-NB15_2.csv").write_text("")
    with (folder / "NUSW-NB15_GT.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["Start time", "Last time", "Attack category", "Unused",
            "Protocol", "Source IP", "Source Port", "Destination IP", "Destination Port"])
        writer.writerow([1424000000, 1424000001, "unread-family", "", "tcp",
            "10.0.0.1", "invalid-port", "10.0.0.2", "80"])
    report = build_index(tmp_path, tmp_path / "index")
    assert report["counts"]["non_january_source_rows_filtered_date_first"] == 1
    assert report["counts"]["non_january_gt_rows_filtered_date_first"] == 1
    assert report["counts"]["indexed_source_label_0"] == 1
    index = JanuaryIndex(tmp_path / "index/january_annotations.sqlite")
    result = index.align(_metadata())
    index.close()
    assert result["status"] == "EXACT"
    assert result["binary_target"] == 0
    assert result["orientation"] == "REVERSE"
    assert result["source_rows"] == ["UNSW-NB15_1.csv:1"]


def _capture(path: Path, seconds: int) -> None:
    path.write_bytes(NANO_HEADER + struct.pack("<IIII", seconds, 0, 4, 4) + b"test")


def test_full_parent_preflight_rejects_duplicate_and_reversed_sources(tmp_path: Path):
    first, second = tmp_path / "1.pcap", tmp_path / "2.pcap"
    _capture(first, 100)
    second.write_bytes(first.read_bytes())
    with pytest.raises(ValueError, match="duplicate capture bytes"):
        _preflight_full_parent_sources([first, second])
    _capture(second, 99)
    with pytest.raises(ValueError, match="start time reverses"):
        _preflight_full_parent_sources([first, second])
