"""Offline native-v2 pilot replay with live export receipt collection."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from itertools import zip_longest
import json
import logging
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any

from intriqo_ml.flow_features_v2 import parse_flow_feature_record_v2
from intriqo_ml.flow_features import FlowFeatureError, parse_flow_feature_record

from .capture_conversion import convert_capture, verify_selected_sources
from .dataset_qualification import inspect_capture, read_json, stream_digest, write_json

LOG = logging.getLogger(__name__)


def _utc_ns() -> str:
    seconds, fraction = divmod(time.time_ns(), 1_000_000_000)
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}Z"


class ReceiptCollector:
    """Tail complete JSONL records while the engine writes its local file."""

    def __init__(self, source: Path, output: Path, *, run_id: str, capture: dict[str, Any],
                 max_identities: int = 100_000, schema: str = "v2") -> None:
        self.source = source
        self.output = output
        self.run_id = run_id
        self.capture = capture
        self.max_identities = max_identities
        if schema not in ("v1", "v2"):
            raise ValueError("unsupported receipt schema")
        self.schema = schema
        self.done = threading.Event()
        self.ready = threading.Event()
        self.counts: Counter[str] = Counter()
        self.error: str | None = None
        self.process: subprocess.Popen[str] | None = None
        self.thread = threading.Thread(target=self._collect, name="native-receipt-collector", daemon=True)

    def start(self) -> None:
        self.thread.start()
        if not self.ready.wait(5):
            raise RuntimeError("receipt collector did not start")

    def finish(self, timeout: float = 10) -> None:
        self.done.set()
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise RuntimeError("receipt collector did not stop")
        if self.error:
            raise RuntimeError(self.error)

    def _collect(self) -> None:
        position = 0
        ordinal = 0
        seen: set[tuple[str, str]] = set()
        temporary = self.output.with_name(self.output.name + ".partial")
        try:
            self.output.parent.mkdir(parents=True, exist_ok=True)
            with temporary.open("w", encoding="utf-8") as sink:
                self.ready.set()
                source_fd: int | None = None
                idle_after_done = 0
                try:
                    while True:
                        if source_fd is None and self.source.is_file():
                            source_fd = os.open(self.source, os.O_RDONLY)
                        data = os.pread(source_fd, 16 * 1024, position) if source_fd is not None else b""
                        newline = data.find(b"\n")
                        if newline >= 0:
                            candidate = data[:newline + 1]
                            # Re-read the same byte range before stamping. Some
                            # filesystems expose an in-progress append to a tailer.
                            stable = os.pread(source_fd, len(candidate), position)
                            if stable != candidate:
                                time.sleep(0.001)
                                continue
                            raw = candidate[:-1]
                            parsed = None
                            parse_error = None
                            try:
                                parsed = (parse_flow_feature_record(raw) if self.schema == "v1"
                                          else parse_flow_feature_record_v2(raw))
                            except FlowFeatureError as exc:
                                parse_error = exc
                                if not self.done.is_set():
                                    # A transient line read must not consume two
                                    # real records or assign a false receipt time.
                                    time.sleep(0.001)
                                    continue
                            idle_after_done = 0
                            position += len(candidate)
                            ordinal += 1
                            active = self.process is not None and self.process.poll() is None
                            receipt: dict[str, Any] = {
                                "schema_version": "intriqo.research.retired_observation.v1",
                                "collection_run_id": self.run_id,
                                "stream_epoch": self.capture["capture_id"],
                                "capture_id": self.capture["capture_id"],
                                "session_id": self.capture["capture_session_id"],
                                "parent_group": self.capture["parent_group"],
                                "line_number": ordinal,
                                "stream_position": position,
                                "record_sha256": hashlib.sha256(raw).hexdigest(),
                                "received_at_utc": _utc_ns(),
                                "received_monotonic_ns": time.monotonic_ns(),
                                "ingest_ordinal": ordinal,
                                "observed_while_engine_running": active,
                            }
                            if parsed is None:
                                receipt["validation_outcome"] = "INVALID"
                                receipt["validation_error"] = parse_error.code if parse_error else "unknown"
                                self.counts["invalid"] += 1
                            else:
                                identity = (parsed.metadata.engine_instance_id, parsed.metadata.flow_id)
                                if identity in seen:
                                    receipt["validation_outcome"] = "DUPLICATE"
                                    self.counts["duplicate"] += 1
                                else:
                                    if len(seen) >= self.max_identities:
                                        raise RuntimeError("receipt identity bound exceeded")
                                    seen.add(identity)
                                    receipt["validation_outcome"] = "VALID"
                                    self.counts["valid"] += 1
                                receipt["engine_instance_id"] = identity[0]
                                receipt["flow_id"] = identity[1]
                            if active:
                                self.counts["observed_while_running"] += 1
                            sink.write(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")
                        elif data and len(data) >= 8193:
                            raise ValueError("native record exceeds line bound")
                        elif self.done.is_set():
                            idle_after_done += 1
                            if idle_after_done >= 2:
                                if data:
                                    self.counts["trailing_incomplete_bytes"] = len(data)
                                break
                            time.sleep(0.002)
                        else:
                            time.sleep(0.001)
                finally:
                    if source_fd is not None:
                        os.close(source_fd)
                sink.flush()
            temporary.replace(self.output)
        except Exception as exc:
            self.error = f"receipt collection failed: {type(exc).__name__}: {exc}"
            self.ready.set()


def _shutdown_counters(stdout: str) -> dict[str, int | str]:
    shutdown = next((line for line in stdout.splitlines() if line.startswith("shutdown ")), "")
    result: dict[str, int | str] = {}
    for token in shutdown.split()[1:]:
        if "=" not in token:
            continue
        name, value = token.split("=", 1)
        try:
            result[name] = int(value)
        except ValueError:
            result[name] = value
    return result


def _audit_receipts(stream: Path, receipts: Path) -> dict[str, Any]:
    """Check the completed export without using it to invent receipt times."""
    if not stream.is_file() or not receipts.is_file():
        return {"status": "MISSING", "records_compared": 0, "first_mismatch": 1}
    count = 0
    position = 0
    mismatch = None
    sentinel = object()
    with stream.open("rb") as raw_file, receipts.open(encoding="utf-8") as receipt_file:
        for raw, receipt_line in zip_longest(raw_file, receipt_file, fillvalue=sentinel):
            count += 1
            if raw is sentinel or receipt_line is sentinel:
                mismatch = count
                break
            position += len(raw)
            try:
                receipt = json.loads(receipt_line)
                good = (hashlib.sha256(raw.rstrip(b"\n")).hexdigest() == receipt["record_sha256"]
                    and receipt["ingest_ordinal"] == count
                    and receipt["stream_position"] == position)
            except (ValueError, KeyError, TypeError):
                good = False
            if not good:
                mismatch = count
                break
    return {"status": "EXACT" if mismatch is None else "MISMATCH",
        "records_compared": count if mismatch is None else count - 1,
        "first_mismatch": mismatch}


def replay_capture(*, capture: dict[str, Any], pcap: Path, engine: Path,
                   output_dir: Path, run_id: str, timeout: int = 300,
                   feature_queue_capacity: int = 4096,
                   max_receipt_identities: int = 100_000,
                   schema: str = "v2", receipt_drain_timeout: float = 10) -> dict[str, Any]:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    output_dir.mkdir(parents=True)
    if schema not in ("v1", "v2"):
        raise ValueError("unsupported feature schema")
    stream = output_dir / f"native_features_{schema}.jsonl"
    receipts = output_dir / "observation_receipts.jsonl"
    stdout = output_dir / "engine_stdout.txt"
    stderr = output_dir / "engine_stderr.txt"
    events = output_dir / "events.jsonl"
    command = [str(engine.resolve()), "--pcap", str(pcap.resolve()),
        "--feature-schema", f"flow_features.{schema}", "--feature-output", str(stream.resolve()),
        "--feature-queue-capacity", str(feature_queue_capacity), "--sink", "file", "--output", str(events.resolve()),
        "--flow-idle-timeout", "60", "--max-active-flows", "100000", "--log-level", "error"]
    collector = ReceiptCollector(stream, receipts, run_id=run_id, capture=capture,
        max_identities=max_receipt_identities, schema=schema)
    collector.start()
    with stdout.open("w", encoding="utf-8") as out, stderr.open("w", encoding="utf-8") as err:
        process = subprocess.Popen(command, stdout=out, stderr=err, text=True)
        collector.process = process
        try:
            exit_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.terminate()
            exit_code = process.wait(timeout=10)
            LOG.error("engine timeout for %s", capture["capture_id"])
    collector.finish(receipt_drain_timeout)
    receipt_parity = _audit_receipts(stream, receipts)
    counters = _shutdown_counters(stdout.read_text(encoding="utf-8"))
    required_zero = ("feature_setup_failures", "feature_generation_failures",
        "feature_records_dropped", "feature_write_failures", "feature_validation_failures",
        "capture_errors", "feature_queue_overflows")
    status = "COMPLETE" if (exit_code == 0 and counters.get("status") == "complete"
        and all(counters.get(name) == 0 for name in required_zero)
        and counters.get("feature_records_written") == collector.counts["valid"]
        and collector.counts["invalid"] == 0 and collector.counts["duplicate"] == 0
        and collector.counts["trailing_incomplete_bytes"] == 0
        and receipt_parity["status"] == "EXACT"
        and collector.counts["observed_while_running"] > 0) else "BLOCKED"
    result = {"capture_id": capture["capture_id"], "status": status, "run_id": run_id,
        "engine_path": str(engine.resolve()), "engine_sha256": stream_digest(engine, "sha256"),
        "engine_build_mtime_ns": engine.stat().st_mtime_ns,
        "pcap_sha256": stream_digest(pcap, "sha256"), "command": command,
        "exit_code": exit_code, "counters": counters, "receipt_counts": dict(collector.counts),
        "receipt_parity": receipt_parity,
        "native_records_path": str(stream), "receipts_path": str(receipts),
        "replay_pacing": "unpaced_offline",
        "iat_policy": "capture_order_nondecreasing_population.v1" if schema == "v2" else None,
        "feature_schema": f"flow_features.{schema}",
        "configuration": {"idle_timeout_seconds": 60, "max_active_flows": 100000,
                          "receipt_drain_timeout_seconds": receipt_drain_timeout,
                          "feature_queue_capacity": feature_queue_capacity,
                          "max_receipt_identities": max_receipt_identities,
                          "event_sink": "local_file"}}
    write_json(output_dir / "replay_report.json", result)
    LOG.info("replayed %s: %s, %d receipts", capture["capture_id"], status,
             sum(collector.counts[x] for x in ("valid", "invalid", "duplicate")))
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("research/manifests/phase_02b_pilot_manifest.json"))
    parser.add_argument("--engine", type=Path, default=Path("../build/intriqo-runtime-release/engine/intriqo-engine"))
    parser.add_argument("--run-id", required=True, help="unique development pilot run identifier")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    pilot = read_json(args.manifest)
    root = Path(pilot["derived_root"])
    if (root / args.run_id).exists():
        parser.error("run ID already exists; choose a new ID")
    verification = verify_selected_sources(pilot)
    write_json(root / "selected_source_verification.json", verification)
    reports = []
    for capture in pilot["captures"]:
        converted = root / capture["capture_id"] / "capture.pcap"
        convert_capture(Path(capture["path"]), converted, capture_id=capture["capture_id"])
        inspection = inspect_capture(converted, None)
        write_json(root / capture["capture_id"] / "full_capture_inspection.json", inspection)
        if inspection["error"] or inspection["counts"].get("ipv4_fragments", 0):
            raise RuntimeError(f"capture requires parser or fragment repair: {capture['capture_id']}")
        reports.append(replay_capture(capture=capture, pcap=converted,
            engine=args.engine, output_dir=root / args.run_id / capture["capture_id"], run_id=args.run_id))
    write_json(root / args.run_id / "pilot_replay_summary.json", {"run_id": args.run_id, "reports": reports})
    return 0 if all(r["status"] == "COMPLETE" for r in reports) else 2


if __name__ == "__main__":
    raise SystemExit(main())
