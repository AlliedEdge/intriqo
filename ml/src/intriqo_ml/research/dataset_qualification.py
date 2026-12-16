"""Bounded, reproducible inventory and source-evidence verification.

Run with ``python -m intriqo_ml.research.dataset_qualification --help``.
No dataset file is modified. Archive member comparison checks extraction sizes,
not extracted bytes; ``--hash-extracted`` performs streaming byte comparisons.
"""

from __future__ import annotations

import argparse
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction
import hashlib
import json
import logging
import os
from pathlib import Path
import struct
import tempfile
from typing import Any, Callable, Iterator
from zipfile import BadZipFile, ZipFile

LOG = logging.getLogger(__name__)
STATUSES = ("SOURCE_CHECKSUM_VERIFIED", "SOURCE_SIZE_VERIFIED", "STRUCTURE_VERIFIED",
            "PARTIALLY_VERIFIED", "UNVERIFIED", "MISSING", "CORRUPTED")
PACKET_EXT = {".pcap", ".pcapng", ".cap"}
ARCHIVE_EXT = {".zip", ".rar", ".gz", ".7z", ".tar"}
ANNOTATION_WORDS = ("ground-truth", "_gt.", "list_events", "label", "annotation")


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(obj, stream, indent=2, sort_keys=True, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def file_kind(path: Path) -> str:
    name = path.name.lower()
    if path.suffix.lower() in PACKET_EXT:
        return "raw_capture"
    if path.suffix.lower() in ARCHIVE_EXT:
        return "archive"
    if any(word in name for word in ANNOTATION_WORDS):
        return "annotation"
    if path.suffix.lower() in {".csv", ".parquet"}:
        return "derived_table"
    return "other"


def file_flags(path: Path, size: int) -> list[str]:
    name = path.name.lower()
    flags = []
    if size == 0:
        flags.append("EMPTY")
    if name.endswith((".part", ".partial", ".tmp", ".download", ".crdownload")):
        flags.append("INCOMPLETE_OR_STAGED")
    if name.endswith((".lock", ".swp", "~")) or "/.unsw-nb15-recovery/" in f"/{path.as_posix()}":
        flags.append("TEMPORARY_OR_RECOVERY")
    return flags


def inventory(config: dict[str, Any]) -> dict[str, Any]:
    root = Path(config["dataset_root"])
    datasets = []
    for dataset in config["datasets"]:
        base = root / dataset["name"]
        files = []
        associated_archives = []
        for item in dataset.get("archives", []):
            archive = root / item["path"]
            associated_archives.append({"path": item["path"],
                "bytes": archive.stat().st_size if archive.is_file() else None,
                "format": archive.suffix.lower().lstrip("."), "present": archive.is_file(),
                "source_checksum_available": bool(item.get("md5"))})
        if base.is_dir():
            for path in sorted(base.rglob("*")):
                if not path.is_file():
                    continue
                stat = path.stat()
                files.append({"path": path.relative_to(base).as_posix(), "bytes": stat.st_size,
                              "format": path.suffix.lower().lstrip(".") or "none",
                              "kind": file_kind(path), "flags": file_flags(path, stat.st_size)})
        datasets.append({"name": dataset["name"], "source": dataset.get("source"),
                         "version": dataset.get("version", "unconfirmed"),
                         "present": base.is_dir(), "file_count": len(files),
                         "total_bytes": sum(f["bytes"] for f in files),
                         "associated_archives": associated_archives, "files": files})
        LOG.info("inventory %s: %d files", dataset["name"], len(files))
    return {"schema_version": 1, "dataset_root": str(root), "datasets": datasets}


def stream_digest(path: Path, algorithm: str = "md5") -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as stream:
        while block := stream.read(4 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _cached_digest(path: Path, prior: dict[str, Any], algorithm: str) -> tuple[str, bool]:
    stat = path.stat()
    if (prior.get("bytes") == stat.st_size and prior.get("mtime_ns") == stat.st_mtime_ns
            and prior.get("algorithm") == algorithm and prior.get("digest")):
        return prior["digest"], True
    return stream_digest(path, algorithm), False


def _archive_members(path: Path) -> dict[str, int]:
    with ZipFile(path) as archive:
        members = {}
        for item in archive.infolist():
            if item.is_dir():
                continue
            name = item.filename.removeprefix("./")
            if name.startswith("/") or ".." in Path(name).parts or name in members:
                raise ValueError(f"unsafe or duplicate archive member: {name}")
            members[name] = item.file_size
        return members


def _zip_member_equal(archive: ZipFile, name: str, extracted: Path) -> bool:
    with archive.open(name) as source, extracted.open("rb") as target:
        while left := source.read(4 * 1024 * 1024):
            if left != target.read(len(left)):
                return False
        return not target.read(1)


def verify(config: dict[str, Any], prior: dict[str, Any] | None = None,
           hash_extracted: bool = False, selected_archive: str | None = None,
           checkpoint: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    root = Path(config["dataset_root"])
    old_archives = {a["path"]: a for a in (prior or {}).get("archives", [])}
    old_files = {(f["dataset"], f["path"]): f for f in (prior or {}).get("files", [])}
    file_records: dict[tuple[str, str], dict[str, Any]] = {}
    archives: list[dict[str, Any]] = []
    recovery: list[dict[str, Any]] = []
    dataset_states: list[dict[str, str]] = []
    for dataset in config["datasets"]:
        name = dataset["name"]
        base = root / name
        dataset_states.append({"dataset": name, "status": "STRUCTURE_VERIFIED" if base.is_dir() else "MISSING"})
        if dataset.get("recovery_manifest"):
            manifest = read_json(root / dataset["recovery_manifest"])
            expected_dirs = manifest.get("directories", [])
            recovery.append({"dataset": name, "manifest_complete_claim": manifest.get("complete"),
                "manifest_file_count": len(manifest["files"]),
                "missing_directories": [d for d in expected_dirs if not (base / d).is_dir()],
                "source": manifest.get("source"),
                "report": read_json(base / ".unsw-nb15-recovery/report.json")
                          if (base / ".unsw-nb15-recovery/report.json").is_file() else None})
            for entry in manifest["files"]:
                relative = entry["path"]
                path = base / relative
                expected = entry["size"]
                actual = path.stat().st_size if path.is_file() else None
                status = ("MISSING" if actual is None else "SOURCE_SIZE_VERIFIED"
                          if actual == expected else "CORRUPTED")
                file_records[(name, relative)] = {"dataset": name, "path": relative,
                    "bytes": actual, "source_bytes": expected, "status": status,
                    "evidence": "source recovery manifest size + current stat; no source digest"}
        for archive_config in dataset.get("archives", []):
            relative_archive = archive_config["path"]
            if selected_archive and Path(relative_archive).name != selected_archive:
                continue
            archive_path = root / relative_archive
            record: dict[str, Any] = {"dataset": name, "path": relative_archive,
                "status": "MISSING", "source_digest": archive_config.get("md5"),
                "member_count": 0, "missing_members": [], "size_mismatch_members": [],
                "content_mismatch_members": []}
            if not archive_path.is_file():
                archives.append(record)
                continue
            stat = archive_path.stat()
            record.update(bytes=stat.st_size, mtime_ns=stat.st_mtime_ns)
            try:
                members = _archive_members(archive_path)
                record["member_count"] = len(members)
                if archive_config.get("md5"):
                    digest, cached = _cached_digest(archive_path, old_archives.get(relative_archive, {}), "md5")
                    record.update(algorithm="md5", digest=digest)
                    if cached:
                        LOG.info("reused source digest receipt for %s", relative_archive)
                    record["status"] = ("SOURCE_CHECKSUM_VERIFIED" if digest.lower() == archive_config["md5"].lower()
                                        else "CORRUPTED")
                else:
                    record["status"] = "STRUCTURE_VERIFIED"
                record["checked_members"] = 0
                record["extraction_status"] = "PARTIALLY_VERIFIED"
                with ZipFile(archive_path) as zipped:
                    for member, expected in sorted(members.items()):
                        # Archive paths may already include the dataset directory.
                        extracted = root / member if Path(member).parts[0] == name else base / member
                        actual = extracted.stat().st_size if extracted.is_file() else None
                        status = ("MISSING" if actual is None else "CORRUPTED" if actual != expected
                                  else "STRUCTURE_VERIFIED")
                        try:
                            rel = extracted.relative_to(base).as_posix()
                        except ValueError:
                            rel = member
                        mtime_ns = extracted.stat().st_mtime_ns if actual is not None else None
                        if status == "STRUCTURE_VERIFIED" and hash_extracted:
                            old = old_files.get((name, rel), {})
                            reused = (old.get("bytes") == actual and old.get("mtime_ns") == mtime_ns
                                      and old.get("archive_digest") == record.get("digest")
                                      and old.get("archive_mtime_ns") == record.get("mtime_ns")
                                      and old.get("status") in ("SOURCE_CHECKSUM_VERIFIED", "PARTIALLY_VERIFIED"))
                            if reused or _zip_member_equal(zipped, member, extracted):
                                status = "SOURCE_CHECKSUM_VERIFIED" if record["status"] == "SOURCE_CHECKSUM_VERIFIED" else "PARTIALLY_VERIFIED"
                                if reused:
                                    LOG.debug("reused extracted member receipt for %s", rel)
                            else:
                                status = "CORRUPTED"
                                record["content_mismatch_members"].append(member)
                        if actual is None:
                            record["missing_members"].append(member)
                        elif actual != expected:
                            record["size_mismatch_members"].append(member)
                        file_records[(name, rel)] = {"dataset": name, "path": rel,
                            "bytes": actual, "mtime_ns": mtime_ns, "source_bytes": expected,
                            "archive_digest": record.get("digest"), "archive_mtime_ns": record.get("mtime_ns"),
                            "status": status,
                            "evidence": "archive member size" if not hash_extracted else "streaming archive member byte comparison"}
                        record["checked_members"] += 1
                        if checkpoint and hash_extracted:
                            checkpoint({"schema_version": 1, "dataset_root": str(root),
                                "mode": "hash_extracted", "incomplete": True,
                                "files": sorted(file_records.values(), key=lambda r: (r["dataset"], r["path"])),
                                "archives": sorted([*archives, record], key=lambda r: r["path"]),
                                "datasets": dataset_states,
                                "recovery": recovery,
                                "status_counts": dict(sorted(Counter(r["status"] for r in file_records.values()).items()))})
                if record["missing_members"] or record["size_mismatch_members"] or record["content_mismatch_members"]:
                    record["extraction_status"] = "CORRUPTED"
                else:
                    record["extraction_status"] = "SOURCE_CHECKSUM_VERIFIED" if hash_extracted and record["status"] == "SOURCE_CHECKSUM_VERIFIED" else "STRUCTURE_VERIFIED"
            except (BadZipFile, OSError, ValueError, EOFError) as exc:
                record.update(status="CORRUPTED", error=f"{type(exc).__name__}: {exc}")
            archives.append(record)
            LOG.info("archive %s: %s", relative_archive, record["status"])
        if base.is_dir():
            for path in sorted(base.rglob("*")):
                if path.is_file():
                    rel = path.relative_to(base).as_posix()
                    if (name, rel) not in file_records:
                        file_records[(name, rel)] = {"dataset": name, "path": rel,
                            "bytes": path.stat().st_size, "status": "UNVERIFIED",
                            "evidence": "local presence only; no trusted source comparison"}
    return {"schema_version": 1, "dataset_root": str(root), "mode": "hash_extracted" if hash_extracted else "metadata",
            "incomplete": False,
            "files": sorted(file_records.values(), key=lambda r: (r["dataset"], r["path"])),
            "archives": sorted(archives, key=lambda r: r["path"]),
            "datasets": dataset_states,
            "recovery": recovery,
            "status_counts": dict(sorted(Counter(r["status"] for r in file_records.values()).items()))}


def _packets(path: Path) -> Iterator[tuple[Fraction | None, int, int, int, bytes, Fraction, str]]:
    """Yield exact timestamp, lengths, link type, data, clock tick, interface key."""
    with path.open("rb") as stream:
        magic = stream.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            stream.seek(0)
            endian = "<"
            interfaces: list[tuple[int, Fraction]] = []
            section = -1
            while header := stream.read(8):
                if len(header) != 8:
                    raise ValueError("truncated PCAPNG block header")
                if header[:4] == b"\x0a\x0d\x0d\x0a":
                    bom = stream.read(4)
                    endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else "?"
                    if endian == "?":
                        raise ValueError("invalid PCAPNG byte order")
                    length = struct.unpack(endian + "I", header[4:])[0]
                    if length < 28 or length > 16 * 1024 * 1024:
                        raise ValueError("invalid PCAPNG section length")
                    rest = bom + stream.read(length - 12)
                    if len(rest) != length - 8 or struct.unpack(endian + "I", rest[-4:])[0] != length:
                        raise ValueError("truncated PCAPNG section")
                    interfaces = []
                    section += 1
                    continue
                length = struct.unpack(endian + "I", header[4:])[0]
                if length < 12 or length > 16 * 1024 * 1024 or length % 4:
                    raise ValueError("invalid PCAPNG block length")
                body = stream.read(length - 8)
                if len(body) != length - 8 or struct.unpack(endian + "I", body[-4:])[0] != length:
                    raise ValueError("truncated PCAPNG block")
                block_type = struct.unpack(endian + "I", header[:4])[0]
                if block_type == 1:
                    if len(body) < 12:
                        raise ValueError("short interface block")
                    link = struct.unpack(endian + "H", body[:2])[0]
                    resolution = Fraction(1, 1_000_000)
                    options = body[8:-4]
                    pos = 0
                    while pos + 4 <= len(options):
                        code, size = struct.unpack(endian + "HH", options[pos:pos + 4])
                        pos += 4
                        value = options[pos:pos + size]
                        pos += (size + 3) & ~3
                        if code == 9 and value:
                            resolution = Fraction(1, (2 if value[0] & 128 else 10) ** (value[0] & 127))
                        if code == 0:
                            break
                    interfaces.append((link, resolution))
                elif block_type == 6:
                    if len(body) < 24:
                        raise ValueError("short enhanced packet block")
                    interface, high, low, captured, original = struct.unpack(endian + "IIIII", body[:20])
                    if interface >= len(interfaces) or captured > len(body) - 24:
                        raise ValueError("invalid enhanced packet")
                    link, resolution = interfaces[interface]
                    yield ((high << 32 | low) * resolution, captured, original, link, body[20:20 + captured], resolution,
                           f"{section}:{interface}")
                elif block_type == 3:
                    if not interfaces or len(body) < 8:
                        raise ValueError("invalid simple packet")
                    original = struct.unpack(endian + "I", body[:4])[0]
                    data = body[4:-4]
                    yield (None, len(data), original, interfaces[0][0], data, interfaces[0][1], f"{section}:0")
            return
        formats = {b"\xd4\xc3\xb2\xa1": ("<", Fraction(1, 1_000_000)),
                   b"\xa1\xb2\xc3\xd4": (">", Fraction(1, 1_000_000)),
                   b"\x4d\x3c\xb2\xa1": ("<", Fraction(1, 1_000_000_000)),
                   b"\xa1\xb2\x3c\x4d": (">", Fraction(1, 1_000_000_000))}
        if magic not in formats:
            raise ValueError("unknown capture magic")
        endian, resolution = formats[magic]
        header = stream.read(20)
        if len(header) != 20:
            raise ValueError("truncated PCAP header")
        _, _, _, _, snaplen, link = struct.unpack(endian + "HHIIII", header)
        if not snaplen:
            raise ValueError("zero snaplen")
        while packet_header := stream.read(16):
            if len(packet_header) != 16:
                raise ValueError("truncated PCAP packet header")
            seconds, fraction, captured, original = struct.unpack(endian + "IIII", packet_header)
            if fraction >= (1 / resolution) or captured > original:
                raise ValueError("invalid PCAP packet timestamp or lengths")
            if captured > 16 * 1024 * 1024 or captured > snaplen:
                raise ValueError("invalid captured packet size")
            data = stream.read(captured)
            if len(data) != captured:
                raise ValueError("truncated PCAP packet")
            yield (seconds + fraction * resolution, captured, original, link, data, resolution, "0:0")


def _timestamp_text(value: Fraction | None) -> str | None:
    if value is None:
        return None
    with localcontext() as context:
        context.prec = 40
        return format(Decimal(value.numerator) / Decimal(value.denominator), "f")


def inspect_capture(path: Path, max_packets: int | None = 10000) -> dict[str, Any]:
    if max_packets is not None and max_packets < 1:
        raise ValueError("max_packets must be positive")
    counts: Counter[str] = Counter()
    links: Counter[int] = Counter()
    resolutions: Counter[str] = Counter()
    previous: Fraction | None = None
    first: Fraction | None = None
    last: Fraction | None = None
    error = None
    complete = False
    try:
        for ts, captured, original, link, data, resolution, _interface in _packets(path):
            counts["packets"] += 1
            links[link] += 1
            resolutions[_timestamp_text(resolution) or "unknown"] += 1
            if original > captured:
                counts["truncated_packets"] += 1
            if ts is not None:
                first = ts if first is None else min(first, ts)
                last = ts if last is None else max(last, ts)
                if previous is not None and ts < previous:
                    counts["timestamp_reversals"] += 1
                previous = ts
            else:
                counts["missing_timestamps"] += 1
            offset = 14 if link == 1 and len(data) >= 14 else 0
            if link == 1:
                ethertype = int.from_bytes(data[12:14], "big") if len(data) >= 14 else 0
                if ethertype == 0x8100 and len(data) >= 18:
                    offset, ethertype = 18, int.from_bytes(data[16:18], "big")
                if ethertype not in (0x0800, 0x86DD):
                    counts["non_ip_or_unknown_link"] += 1
                    if max_packets is not None and counts["packets"] >= max_packets:
                        break
                    continue
            elif link in (113, 276):
                offset = 16 if link == 113 else 20
                protocol = data[14:16] if link == 113 else data[:2]
                if len(data) < offset or protocol not in (b"\x08\x00", b"\x86\xdd"):
                    counts["non_ip_or_unknown_link"] += 1
                    if max_packets is not None and counts["packets"] >= max_packets:
                        break
                    continue
            elif link != 101:
                counts["non_ip_or_unknown_link"] += 1
                if max_packets is not None and counts["packets"] >= max_packets:
                    break
                continue
            if len(data) <= offset:
                counts["malformed_ip"] += 1
            elif data[offset] >> 4 == 4:
                counts["ipv4"] += 1
                if len(data) < offset + 20:
                    counts["malformed_ip"] += 1
                else:
                    ihl = (data[offset] & 15) * 4
                    total = int.from_bytes(data[offset + 2:offset + 4], "big")
                    if ihl < 20 or total < ihl or len(data) < offset + ihl:
                        counts["malformed_ip"] += 1
                    if int.from_bytes(data[offset + 6:offset + 8], "big") & 0x3FFF:
                        counts["ipv4_fragments"] += 1
            elif data[offset] >> 4 == 6:
                counts["ipv6"] += 1
                if len(data) < offset + 40:
                    counts["malformed_ip"] += 1
                elif data[offset + 6] == 44:
                    counts["ipv6_fragment_header"] += 1
            else:
                counts["malformed_ip"] += 1
            if max_packets is not None and counts["packets"] >= max_packets:
                break
        else:
            complete = True
    except (OSError, ValueError, struct.error) as exc:
        error = f"{type(exc).__name__}: {exc}"
    return {"path": str(path), "bytes": path.stat().st_size if path.is_file() else None,
            "format": "pcapng" if path.suffix.lower() == ".pcapng" else "pcap",
            "scope": "COMPLETE_FILE" if complete and error is None else "BOUNDED_SAMPLE" if error is None else "FAILED",
            "max_packets": max_packets, "counts": dict(sorted(counts.items())),
            "datalinks": {str(k): v for k, v in sorted(links.items())},
            "timestamp_resolution_seconds": dict(sorted(resolutions.items())),
            "first_timestamp_epoch": _timestamp_text(first),
            "last_timestamp_epoch": _timestamp_text(last), "error": error}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("inventory", "verify", "inspect"))
    parser.add_argument("--config", type=Path, default=Path("configs/research/datasets.json"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--hash-extracted", action="store_true", help="stream-compare extracted files to archive members")
    parser.add_argument("--full", action="store_true", help="inspect every packet in configured captures")
    parser.add_argument("--max-packets", type=int, default=10000)
    parser.add_argument("--capture", type=Path, action="append", help="specific capture; repeatable")
    parser.add_argument("--dataset", help="limit work to one configured dataset; use a distinct --output")
    parser.add_argument("--archive", help="limit verification to one archive basename; use a distinct --output")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    config = read_json(args.config)
    if args.dataset:
        config["datasets"] = [d for d in config["datasets"] if d["name"] == args.dataset]
        if not config["datasets"]:
            parser.error(f"unknown dataset: {args.dataset}")
    if args.archive and not any(Path(a["path"]).name == args.archive
                                for d in config["datasets"] for a in d.get("archives", [])):
        parser.error(f"unknown archive: {args.archive}")
    default = Path("research/manifests") / {"inventory": "dataset_inventory.json",
        "verify": "dataset_integrity.json", "inspect": "capture_inspection.json"}[args.command]
    output = args.output or default
    if args.command == "inventory":
        result = inventory(config)
    elif args.command == "verify":
        result = verify(config, read_json(output) if output.is_file() else None,
                        args.hash_extracted, args.archive,
                        (lambda state: write_json(output, state)) if args.hash_extracted else None)
    else:
        root = Path(config["dataset_root"])
        captures = args.capture or [root / ds["name"] / sample for ds in config["datasets"] for sample in ds.get("samples", [])]
        result = {"schema_version": 1, "checks": [inspect_capture(path, None if args.full else args.max_packets)
                                                 for path in captures]}
    write_json(output, result)
    LOG.info("wrote %s", output)
    if args.command == "inspect":
        return 2 if any(x["error"] for x in result["checks"]) else 0
    if args.command == "inventory":
        return 2 if any(not d["present"] for d in result["datasets"]) else 0
    return 2 if any(x["status"] in {"MISSING", "CORRUPTED"}
                    for group in ("files", "archives", "datasets") for x in result[group]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
