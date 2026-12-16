"""Research-only, loss-checked GeNIS PCAPNG to nanosecond PCAP conversion."""

from __future__ import annotations

import hashlib
from itertools import zip_longest
import logging
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Any
from zipfile import ZipFile

from .dataset_qualification import _packets, stream_digest, write_json

LOG = logging.getLogger(__name__)


def verify_selected_sources(pilot: dict[str, Any]) -> dict[str, Any]:
    """Authenticate the source ZIP, then byte-compare only frozen members."""
    archive_path = Path(pilot["source_archive"]["path"])
    published = pilot["source_archive"]["published_md5"]
    actual = stream_digest(archive_path, "md5")
    if actual.lower() != published.lower():
        raise ValueError("source archive differs from published MD5")
    results = []
    with ZipFile(archive_path) as archive:
        for capture in pilot["captures"]:
            path = Path(capture["path"])
            member = capture["archive_member"]
            if path.stat().st_size != capture["bytes"] or archive.getinfo(member).file_size != capture["bytes"]:
                raise ValueError(f"frozen size mismatch: {member}")
            local_sha = hashlib.sha256()
            source_sha = hashlib.sha256()
            with path.open("rb") as local, archive.open(member) as packed:
                while left := local.read(4 * 1024 * 1024):
                    right = packed.read(len(left))
                    if right != left:
                        raise ValueError(f"archive member differs from extracted capture: {member}")
                    local_sha.update(left)
                    source_sha.update(right)
                if packed.read(1):
                    raise ValueError(f"archive member has trailing bytes: {member}")
            if local_sha.hexdigest() != capture["sha256"]:
                raise ValueError(f"frozen SHA-256 mismatch: {member}")
            results.append({"capture_id": capture["capture_id"], "archive_member": member,
                "bytes": capture["bytes"], "sha256": local_sha.hexdigest(),
                "archive_member_sha256": source_sha.hexdigest(), "status": "SOURCE_CHECKSUM_VERIFIED"})
            LOG.info("verified selected source %s", capture["capture_id"])
    annotation = pilot["annotations"]
    annotation_sha = stream_digest(Path(annotation["path"]), "sha256")
    if annotation_sha != annotation["sha256"]:
        raise ValueError("frozen annotation SHA-256 mismatch")
    return {"archive_path": str(archive_path), "archive_md5": actual,
            "annotation_sha256": annotation_sha, "captures": results}


def _packet_fingerprint(path: Path) -> dict[str, Any]:
    count = 0
    digest = hashlib.sha256()
    interfaces: set[str] = set()
    links: set[int] = set()
    resolutions: set[str] = set()
    reversals = 0
    previous = None
    for timestamp, captured, original, link, data, tick, interface in _packets(path):
        if timestamp is None or (timestamp * 1_000_000_000).denominator != 1:
            raise ValueError("packet timestamp unavailable or not nanosecond representable")
        if captured != len(data) or captured > original:
            raise ValueError("invalid captured/original lengths")
        if previous is not None and timestamp < previous:
            reversals += 1
        previous = timestamp
        interfaces.add(interface)
        links.add(link)
        resolutions.add(str(tick))
        count += 1
        digest.update(struct.pack("<QIII", int(timestamp * 1_000_000_000), captured, original, link))
        digest.update(data)
    if not count:
        raise ValueError("empty capture")
    return {"packet_count": count, "packet_record_sha256": digest.hexdigest(),
            "interfaces": sorted(interfaces), "datalinks": sorted(links),
            "clock_ticks": sorted(resolutions), "timestamp_reversals": reversals}


def _compare_packets(source: Path, converted: Path) -> int:
    count = 0
    sentinel = object()
    for left, right in zip_longest(_packets(source), _packets(converted), fillvalue=sentinel):
        if left is sentinel or right is sentinel:
            raise ValueError(f"packet count differs at record {count + 1}")
        if left[:5] != right[:5]:
            raise ValueError(f"packet timestamp, length, link or contents differ at record {count + 1}")
        count += 1
    return count


def convert_capture(source: Path, output: Path, *, capture_id: str,
                    editcap: str = "editcap") -> dict[str, Any]:
    """Reject mixed interfaces, convert once, and compare every packet exactly."""
    source_info = _packet_fingerprint(source)
    if len(source_info["interfaces"]) != 1 or len(source_info["datalinks"]) != 1:
        raise ValueError("mixed interfaces or datalinks cannot be represented by one classic PCAP")
    if source_info["datalinks"] not in ([1], [101], [113], [276]):
        raise ValueError("unsupported native replay datalink")
    output.parent.mkdir(parents=True, exist_ok=True)
    existing = output.is_file()
    if not existing:
        temporary = output.with_name(output.name + ".partial")
        if temporary.exists():
            temporary.unlink()
        command = [editcap, "-F", "nsecpcap", str(source), str(temporary)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
            if result.returncode:
                raise RuntimeError(f"editcap failed: {result.stderr.strip()[:500]}")
            converted_info = _packet_fingerprint(temporary)
            compared = _compare_packets(source, temporary)
            if converted_info["packet_count"] != source_info["packet_count"] or compared != source_info["packet_count"]:
                raise ValueError("conversion packet count differs")
            if converted_info["packet_record_sha256"] != source_info["packet_record_sha256"]:
                raise ValueError("conversion packet digest differs")
            if converted_info["clock_ticks"] != ["1/1000000000"]:
                raise ValueError("conversion lost nanosecond PCAP precision")
            temporary.replace(output)
        finally:
            if temporary.exists():
                temporary.unlink()
    converted_info = _packet_fingerprint(output)
    compared = _compare_packets(source, output)
    if (converted_info["packet_record_sha256"] != source_info["packet_record_sha256"]
            or compared != source_info["packet_count"]
            or converted_info["clock_ticks"] != ["1/1000000000"]):
        raise ValueError("existing converted PCAP fails source parity")
    receipt = {"capture_id": capture_id, "source": str(source), "converted": str(output),
        "source_sha256": stream_digest(source, "sha256"),
        "converted_sha256": stream_digest(output, "sha256"),
        "source_packets": source_info, "converted_packets": converted_info,
        "packet_comparison_count": compared, "status": "EXACT_PACKET_PARITY",
        "converter": {"tool": editcap, "format": "nsecpcap", "reused_existing_output": existing}}
    write_json(output.with_suffix(".parity.json"), receipt)
    LOG.info("converted %s: %d exact packets", capture_id, compared)
    return receipt
