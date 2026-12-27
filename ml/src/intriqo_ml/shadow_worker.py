"""Phase 7A local advisory mode for the existing file worker."""

import hashlib
import uuid
import json
from contextlib import nullcontext
import math
import os
import queue
import signal
import sys
import threading
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

import numpy as np

from . import ml_worker as worker
from .flow_features import (
    FlowFeatureRecord,
    UnsupportedSchemaVersionError,
    parse_flow_feature_record,
)
from .flow_features_v2 import parse_flow_feature_record_v2
from .native_projection import project_no_iat
from .research.temporal_sequences import F1_NO_IAT, SequenceBuilder
from .shadow_backend import Backend
from .shadow_bundle import FILES, MANIFEST, THRESHOLD

DETECTOR = "intriqo.shadow.05c.A.v1"


def adapt(raw):
    try:
        record = parse_flow_feature_record_v2(raw)
    except UnsupportedSchemaVersionError:
        record = parse_flow_feature_record(raw)
    else:
        record = FlowFeatureRecord(
            schema_version="flow_features.v1",
            metadata=record.metadata,
            features=record.measurements,
        )
    m = record.features
    first, last = record.metadata.first_seen_time, record.metadata.timestamp_time
    elapsed = (last.utc_second - first.utc_second).total_seconds()
    duration = (int(elapsed) * 10**9 + last.nanosecond - first.nanosecond) / 1e9
    for observed, expected in (
        (m.duration_seconds, duration),
        (m.packets_per_second, m.packet_count / duration if duration else 0),
        (m.bytes_per_second, m.byte_count / duration if duration else 0),
        (m.bytes_per_packet, m.byte_count / max(1, m.packet_count)),
    ):
        if not math.isclose(observed, expected, rel_tol=1e-12, abs_tol=1e-15):
            raise ValueError("inconsistent native rate")
    _, values = project_no_iat(record)
    with np.errstate(over="raise", invalid="raise"):
        vector = np.asarray(values, dtype=np.float32)
    if not np.isfinite(vector).all():
        raise ValueError("invalid conversion")
    return record.metadata, vector


class History:
    def __init__(self):
        self.builder = SequenceBuilder(length=16)
        self.epoch = 1

    def reset(self):
        self.builder.history.clear()
        self.epoch += 1

    def observe(self, meta, ordinal, vector):
        # The durable ledger handles replay across bounded in-memory ID epochs.
        if len(self.builder.seen) >= self.builder.max_observations:
            self.builder.seen.clear()
        pair = tuple(sorted((meta.network.src_ip, meta.network.dst_ip)))
        window, mask, _ = self.builder.push(
            observation_id=(meta.engine_instance_id, meta.flow_id),
            session=meta.engine_instance_id,
            epoch=self.epoch,
            partition="shadow",
            entity=pair,
            ordinal=ordinal,
            features=vector,
            schema=F1_NO_IAT,
            shutdown=meta.export_reason == "shutdown_flush",
        )
        length = int(mask.sum())
        right = np.zeros_like(window)
        right[:length] = window[mask]
        return right, length


class Shadow:
    def __init__(self, backend, ledger, status, stats):
        self.backend = backend
        self.ledger = ledger
        self.status = status
        self.stats = stats
        self.history = History()
        self.ready = False
        self.failure = "unavailable"
        self.retry_at = 0
        self.previous = 0
        self.run_id = uuid.uuid4().hex

    def gap(self):
        self.history.reset()
        self.stats["resets"] += 1

    def unavailable(self, reason):
        self.ready = False
        self.failure = reason
        self.retry_at = time.monotonic() + 5
        self.stats["backend_resets"] += 1
        self.gap()
        self.backend.close()
        worker._write_status(self.status, "UNAVAILABLE", "FAILED", reason)
        print(
            json.dumps({"state": "UNAVAILABLE", "reason": reason}),
            file=sys.stderr,
            flush=True,
        )

    def ensure_ready(self):
        if self.ready or time.monotonic() < self.retry_at:
            return
        try:
            self.backend.start()
        except TimeoutError:
            self.unavailable("startup_timeout")
        except Exception:
            self.unavailable("backend_unavailable")
        else:
            self.ready = True
            self.stats["starts"] += 1
            worker._write_status(self.status, "READY", "READY")

    def process(self, line):
        return self.process_many([(line, time.monotonic_ns())])[0]

    def process_many(self, entries):
        pending = []
        results = []
        for line, received in entries:
            result, item = self.prepare(line)
            result["queue_ms"] = (time.monotonic_ns() - received) / 1e6
            results.append(result)
            if item:
                pending.append((result, item))
        if pending:
            self.score(pending)
        for row in results:
            row["batch_size"] = len(pending)
            self.stats[row["reason"] or "scored"] += 1
        return results

    def prepare(self, line):
        item = None
        start = time.monotonic_ns()
        if line.line_number != self.previous + 1:
            self.gap()
        self.previous = line.line_number
        result = dict(
            schema="intriqo.shadow.v1",
            role="RESEARCH_ONLY",
            shadow=True,
            ordinal=line.line_number,
            observation_id=hashlib.sha256(
                f"{self.run_id}/{line.line_number}".encode()
            ).hexdigest(),
            run_id=self.run_id,
            feature_contract="F1-no-IAT.v1",
            inference_ms=None,
            context_epoch=self.history.epoch,
            manifest_sha256=MANIFEST,
            candidate="A",
            budget="0.001",
            threshold=THRESHOLD,
            backend="rf_cpu+xgb_cuda+lstm_l16_cuda",
            scores=None,
            combined=None,
            decision=None,
            length=None,
            cold_start=None,
            valid=False,
            reason=None,
        )
        try:
            if line.raw is None or line.drop_reason:
                raise ValueError
            meta, vector = adapt(line.raw)
        except (ValueError, OverflowError, FloatingPointError):
            self.gap()
            result["reason"] = line.drop_reason or "invalid_input"
        else:
            identity = (meta.engine_instance_id, meta.flow_id, DETECTOR, MANIFEST)
            oid = hashlib.sha256("/".join(identity).encode()).hexdigest()
            result["observation_id"] = oid
            reserved = self.ledger.reserve_identity(identity, oid, None)
            if reserved == worker.ReserveStatus.ALREADY_RESERVED:
                result["reason"] = "duplicate"
            elif reserved == worker.ReserveStatus.CAPACITY:
                result["reason"] = "ledger_capacity"
                self.gap()
            else:
                item = self.pack(result, meta, vector)
        result["processing_ms"] = (time.monotonic_ns() - start) / 1e6
        return result, item

    def pack(self, result, meta, vector):
        self.ensure_ready()
        if not self.ready:
            result["reason"] = self.failure
            return
        window, length = self.history.observe(meta, result["ordinal"], vector)
        result.update(
            length=length, cold_start=length < 16, context_epoch=self.history.epoch
        )
        return window, length

    def score(self, pending):
        rows, requests = zip(*pending)
        start = time.monotonic_ns()
        try:
            if len(requests) == 1:
                predictions = [self.backend.predict(*requests[0])]
            else:
                predictions = self.backend.predict_batch(requests)
        except Exception as error:
            reason = (
                "inference_timeout"
                if isinstance(error, TimeoutError)
                else "backend_failure"
            )
            self.unavailable(reason)
            for row in rows:
                row["reason"] = reason
        else:
            for row, prediction in zip(rows, predictions, strict=True):
                row.update(prediction, valid=True)
        elapsed = (time.monotonic_ns() - start) / 1e6
        for row in rows:
            row["inference_ms"] = elapsed
            row["processing_ms"] += elapsed


def pipeline(args, source, output, shadow, stop):
    """One reader, one ordered scorer, one writer. Every receipt has a terminal counter."""
    incoming = queue.Queue(args.queue_capacity)
    outgoing = queue.Queue(args.queue_capacity)
    done = threading.Event()
    drained = threading.Event()
    reads = Counter()
    writes = Counter()
    stats = shadow.stats

    def read():
        try:
            for line in worker.iter_bounded_jsonl(
                source, follow=args.follow, stop_event=stop
            ):
                reads["received"] += 1
                try:
                    incoming.put_nowait((line, time.monotonic_ns()))
                except queue.Full:
                    reads["input_overflow"] += 1
                    stats["input_overflow"] = reads["input_overflow"]
        except Exception:
            reads["read_failure"] += 1
        finally:
            done.set()

    def write():
        publisher = getattr(shadow, "delivery", None)
        diagnostic = output
        while not drained.is_set() or not outgoing.empty():
            try:
                if publisher:
                    publisher.pulse(shadow, writes)
                result = outgoing.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                if diagnostic is not None:
                    try:
                        diagnostic.write(json.dumps(result, allow_nan=False) + "\n")
                        diagnostic.flush()
                    except OSError:
                        if publisher is None:
                            raise
                        writes["diagnostic_failures"] += 1
                        diagnostic = None
                    else:
                        writes["diagnostic_rows"] += 1
                if publisher and result["reason"] == "duplicate":
                    writes["delivery_skipped_duplicate"] += 1
                elif publisher:
                    begin = time.monotonic_ns()
                    outcome = publisher.send(result)
                    writes["delivery_" + outcome.value] += 1
                    writes["delivery_total_ms"] += (time.monotonic_ns() - begin) / 1e6
                    if outcome.value == "failed":
                        continue
                writes["written"] += 1
            except Exception:
                writes["write_failure"] += 1
                stop.set()
                return

        if publisher:
            publisher.pulse(shadow, writes, finished=True)

    reader = threading.Thread(target=read, daemon=True)
    writer = threading.Thread(target=write, daemon=True)
    reader.start()
    writer.start()
    next_log = time.monotonic() + 10
    deadline = None
    try:
        while not done.is_set() or not incoming.empty():
            if time.monotonic() >= next_log:
                print(
                    json.dumps(dict(stats, **reads, **writes)),
                    file=sys.stderr,
                    flush=True,
                )
                if args.follow and shadow.ready and not stop.is_set():
                    try:
                        shadow.backend.heartbeat()
                    except Exception:
                        shadow.unavailable("heartbeat_failure")
                next_log = time.monotonic() + 10
            if stop.is_set() and deadline is None:
                deadline = time.monotonic() + args.shutdown_timeout
            if not writer.is_alive() or (deadline and time.monotonic() >= deadline):
                break
            try:
                line = incoming.get(timeout=0.1)
            except queue.Empty:
                if not shadow.ready and args.follow and not stop.is_set():
                    shadow.ensure_ready()
                if shadow.ready and shadow.backend.process.poll() is not None:
                    shadow.unavailable("backend_exit")
                continue
            if stop.is_set() and not shadow.ready:
                stats["shutdown"] += 1
                continue
            entries = [line]
            limit = getattr(args, "experimental_batch", 1)
            until = time.monotonic() + getattr(args, "batch_wait_ms", 0) / 1000
            while len(entries) < limit and not stop.is_set():
                wait = 0 if done.is_set() else max(0, until - time.monotonic())
                try:
                    entries.append(incoming.get(timeout=wait))
                except queue.Empty:
                    break
            for result in shadow.process_many(entries):
                try:
                    outgoing.put_nowait(result)
                except queue.Full:
                    stats["output_overflow"] += 1
    finally:
        stop.set()
        drained.set()
        drain_until = deadline or time.monotonic() + args.shutdown_timeout
        reader.join(max(0, drain_until - time.monotonic()))
        writer.join(max(0, drain_until - time.monotonic()))
        stats.update(reads)
        stats.update(writes)
        stats["evictions"] = shadow.history.builder.evictions
        stats["unwritten"] = stats["received"] - stats["written"]
        stats["shutdown_pending"] = incoming.qsize() + outgoing.qsize()
        if reader.is_alive() or writer.is_alive():
            stats["shutdown_timeout"] += 1


def run_shadow(args):
    started = False
    status = Path(args.status_file) if args.status_file else None
    stats = Counter(received=0, written=0, input_overflow=0, output_overflow=0)
    stop = threading.Event()
    try:
        if (
            not all((args.artifact_root, args.bundle, args.torch_python))
            or args.queue_capacity <= 0
            or not 1 <= args.experimental_batch <= min(args.queue_capacity, 512)
            or not 0 < args.batch_wait_ms <= 100
        ):
            raise ValueError("missing ensemble configuration")
        source, ledger = Path(args.input), Path(args.ledger)
        output = Path(args.output) if args.output else None
        if not output and not args.shadow_rest:
            raise ValueError("advisory sink required")
        report = Path(args.stats) if args.stats else None
        worker._assert_regular_input(source)
        if output:
            worker._assert_new_file(output, "shadow")
        worker._assert_ledger_path(ledger)
        if report:
            worker._assert_new_file(report, "stats")
        worker._assert_distinct(
            [p for p in (source, output, ledger, report, status) if p]
        )
        if status and status.is_symlink():
            raise ValueError("unsafe status")
        if not args.torch_python.is_absolute() or not os.access(
            args.torch_python, os.X_OK
        ):
            raise ValueError("trusted local Torch interpreter required")
        protected = [
            args.bundle / "manifest.json",
            *(args.artifact_root / name for name in FILES),
        ]
        worker._assert_write_locations(
            source, output, ledger, report, status, protected
        )
        worker._write_status(status, "STARTING", "LOADING")
        started = True
        backend = Backend(
            args.bundle, args.artifact_root, args.torch_python, args.backend_timeout
        )
        with ExitStack() as stack:
            stream = stack.enter_context(source.open("rb"))
            destination = stack.enter_context(
                output.open("x", encoding="utf-8") if output else nullcontext()
            )
            reservations = stack.enter_context(
                worker.DecisionLedger(ledger, worker.parse_dedup_limit())
            )
            shadow = Shadow(backend, reservations, status, stats)
            if args.shadow_rest:
                from .shadow_delivery import AdvisoryDelivery

                shadow.delivery = AdvisoryDelivery()
                stack.callback(shadow.delivery.close)
            stack.callback(backend.close)
            for sig in (signal.SIGTERM, signal.SIGINT):
                old = signal.getsignal(sig)
                stack.callback(signal.signal, sig, old)
            # Stop intake immediately. Let admitted work finish up to the shutdown deadline.
            backend.stop = threading.Event()
            timer = None

            def request_stop(*_):
                nonlocal timer
                stop.set()
                if timer is None:
                    timer = threading.Timer(args.shutdown_timeout, backend.stop.set)
                    timer.daemon = True
                    timer.start()

            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, request_stop)
            stack.callback(lambda: timer.cancel() if timer else None)
            shadow.ensure_ready()
            pipeline(args, stream, destination, shadow, stop)
        failed = bool(
            stats["unwritten"]
            or stats["delivery_failed"]
            or stats["status_failed"]
            or stats["read_failure"]
            or stats["write_failure"]
            or stats["diagnostic_failures"]
            or stats["shutdown_timeout"]
            or stats["shutdown"]
            or stats["input_partial"]
            or stats["shutdown_partial"]
            or stats["invalid_input"]
            or stats["ledger_capacity"]
            or stats["backend_resets"]
            or not shadow.ready
        )
        if report:
            worker._write_stats(report, stats)
        worker._write_status(status, "FAILED" if failed else "STOPPED", "STOPPED")
        print(json.dumps(dict(stats)), flush=True)
        return int(failed)
    except Exception as error:
        if started:
            try:
                worker._write_status(status, "FAILED", "FAILED", "worker_failure")
            except OSError:
                stats["status_failure"] += 1
        stats["failed"] = 1
        stats["unwritten"] = stats["received"] - stats["written"]
        print(json.dumps(dict(stats, failure=type(error).__name__)), file=sys.stderr)
        return 1
