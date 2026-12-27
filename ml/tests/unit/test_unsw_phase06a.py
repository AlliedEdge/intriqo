"""February clock, structural, and sequence qualification tests."""

import csv
from pathlib import Path
import sqlite3
import struct

import numpy as np
import pytest

from intriqo_ml.research.dataset_qualification import _packets
from intriqo_ml.research.unsw_february_corpus import DiskIdentities, batch_windows
from intriqo_ml.research.unsw_january_index import build_index
from intriqo_ml.research.unsw_packet_diagnostic import classify
from intriqo_ml.research.unsw_parent_stream import NANO_HEADER, _packets_ns


def test_integer_reader_preserves_precision_and_rejects_truncation(tmp_path: Path):
    pcap = tmp_path / "fixture.pcap"
    body = bytes(16)
    packet = struct.pack("<IIII", 1424219007, 658518101, len(body), len(body)) + body
    pcap.write_bytes(NANO_HEADER + packet)
    old = next(_packets(pcap))
    assert list(_packets_ns(pcap)) == [(int(old[0] * 10**9), *old[1:5])]
    pcap.write_bytes(NANO_HEADER + packet[:-1])
    with pytest.raises(ValueError, match="truncated classic PCAP record body"):
        list(_packets_ns(pcap))


@pytest.mark.parametrize(
    "fragment,invalid", [(False, False), (True, False), (True, True), (False, True)]
)
def test_packet_fast_path_retains_quarantine_details(fragment, invalid):
    layer2 = bytes(14) + b"\x08\x00"
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (17 if invalid else 28).to_bytes(2, "big")
    ip[6] = 0x20 if fragment else 0
    ip[9] = 17
    data = layer2 + ip + struct.pack(">HHHH", 1234, 4321, 8, 0)
    full = classify(data, len(data), len(data), 113)
    fast = classify(data, len(data), len(data), 113, details=False)
    assert full[0] == fast[0]
    if fragment or invalid:
        assert full == fast


def test_capture_interval_index_handles_midnight_and_ignores_outside_labels(
    tmp_path: Path,
):
    folder = tmp_path / "CSV Files"
    folder.mkdir()
    start = 1424217599
    for number in range(1, 5):
        path = folder / f"UNSW-NB15_{number}.csv"
        with path.open("w", newline="") as target:
            w = csv.writer(target)
            for timestamp in (start - 100, start, start + 2):
                row = [""] * 49
                row[:5] = ["192.0.2.1", "1800", "192.0.2.2", "80", "tcp"]
                row[28:30] = [timestamp, timestamp]
                row[48] = "invalid" if timestamp == start - 100 else "0"
                w.writerow(row)
    (folder / "NUSW-NB15_GT.csv").write_text("Start time,Last time\n")
    result = build_index(
        tmp_path,
        tmp_path / "index",
        capture_interval=(start * 10**9, (start + 2) * 10**9),
    )
    assert result["counts"]["indexed_source_label_0"] == 8
    assert result["counts"]["non_february_source_rows_filtered_date_first"] == 4


def test_offline_predecessor_chain_and_disk_duplicate_guard():
    values = np.array([-1, -1, 0, 1, 2], dtype=np.int32)
    assert batch_windows(values, np.array([3, 4]), 4).tolist() == [
        [-1, -1, 1, 3],
        [-1, 0, 2, 4],
    ]
    with sqlite3.connect(":memory:") as db:
        seen = DiskIdentities(db)
        seen.add("stream/one")
        assert "stream/one" in seen and "stream/two" not in seen and len(seen) == 1
        with pytest.raises(sqlite3.IntegrityError):
            seen.add("stream/one")
