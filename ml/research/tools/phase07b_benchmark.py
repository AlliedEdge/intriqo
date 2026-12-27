"""Warm, bounded synthetic staging to authenticated PostgreSQL receipt benchmark."""

import argparse
import io
import json
import subprocess
import threading
import time
import uuid
from collections import Counter
from pathlib import Path

import numpy as np
import psutil
from intriqo_ml.ml_worker import DecisionLedger
from intriqo_ml.shadow_backend import Backend
from intriqo_ml.shadow_delivery import AdvisoryDelivery
from intriqo_ml.shadow_worker import Shadow, pipeline


def sample(stop, points):
    worker = psutil.Process()
    while not stop.is_set():
        try:
            rss = sum(
                p.memory_info().rss for p in [worker, *worker.children(recursive=True)]
            )
            vram = int(
                subprocess.check_output(
                    [
                        "nvidia-smi",
                        "--query-gpu=memory.used",
                        "--format=csv,noheader,nounits",
                        "-i",
                        "0",
                    ],
                    timeout=3,
                )
            )
            points.append([rss / 2**20, vram])
        except (psutil.Error, subprocess.SubprocessError, ValueError):
            pass
        stop.wait(0.2)


def summary(array):
    return (
        dict(zip(("p50", "p95", "p99"), np.percentile(array, [50, 95, 99]).tolist()))
        if array
        else {}
    )


class Measured(AdvisoryDelivery):
    def __init__(self):
        super().__init__()
        self.markers = {}
        self.samples = []

    def send(self, row):
        before = time.monotonic_ns()
        status = super().send(row)
        ack = time.monotonic_ns()
        self.samples.append(
            dict(
                ordinal=row["ordinal"],
                batch=row["batch_size"],
                length=row["length"],
                total_ms=(ack - self.markers[row["ordinal"]]) / 1e6,
                queue_ms=row["queue_ms"],
                inference_ms=row["inference_ms"],
                request_ms=(ack - before) / 1e6,
                outcome=status.value,
            )
        )
        return status


class Source(io.BytesIO):
    def __init__(self, records, transport, rate):
        super().__init__(records)
        self.transport = transport
        self.rate = rate
        self.origin = None

    def readline(self, limit):
        raw = super().readline(limit)
        if raw:
            marks = self.transport.markers
            if self.rate:
                if self.origin is None:
                    self.origin = time.monotonic()
                time.sleep(
                    max(0, self.origin + len(marks) / self.rate - time.monotonic())
                )
            marks[len(marks) + 1] = time.monotonic_ns()
        return raw


def run(args):
    raw = [json.loads(line) for line in args.input.read_bytes().splitlines()]
    assert len(raw) == 5
    group = Backend(args.root / "phase_05c/verified", args.root, args.interpreter, 60)
    publisher = Measured()
    try:
        group.start()
        group.predict(np.zeros((16, 19), np.float32), 1)
        for width in args.widths:
            args.experimental_batch = width
            invocation = str(uuid.uuid4())
            stream = bytearray()
            for idx in range(args.count):
                item = raw[idx % len(raw)]
                item["metadata"].update(
                    engine_instance_id=invocation, flow_id=str(idx + 1)
                )
                stream.extend(json.dumps(item).encode() + b"\n")
            stats = Counter()
            publisher.markers.clear()
            publisher.samples.clear()
            with DecisionLedger(args.output / f"{width}.db", args.count + 5) as ledger:
                shadow = Shadow(group, ledger, None, stats)
                shadow.ready = True
                shadow.delivery = publisher
                process_stop = threading.Event()
                points = []
                monitor = threading.Thread(target=sample, args=(process_stop, points))
                monitor.start()
                try:
                    start = time.monotonic()
                    pipeline(
                        args,
                        Source(stream, publisher, args.pace),
                        None,
                        shadow,
                        threading.Event(),
                    )
                    elapsed = time.monotonic() - start
                finally:
                    process_stop.set()
                    monitor.join()
                assert shadow.ready
            measurements = publisher.samples
            (args.output / f"{width}.json").write_text(
                json.dumps(dict(resources=points, samples=measurements))
            )
            report = dict(
                batch=width,
                elapsed_s=elapsed,
                counts=stats,
                actual=Counter(r["batch"] for r in measurements),
                rate=stats["delivery_delivered"] / elapsed,
                rss_mib=max(r[0] for r in points),
                gpu_mib=max(r[1] for r in points),
            )
            for key in ("total_ms", "queue_ms", "inference_ms", "request_ms"):
                report[key] = summary([r[key] for r in measurements])
            print(json.dumps(report), flush=True)
    finally:
        group.close()
        publisher.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("interpreter", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, default=1024)
    parser.add_argument(
        "--pace",
        type=float,
        default=0,
        help="synthetic observations per second, 0 for burst",
    )
    parser.add_argument(
        "--widths", nargs="+", type=int, default=[1, 8, 32, 64, 128, 256, 512]
    )
    parser.set_defaults(
        queue_capacity=1024, follow=False, batch_wait_ms=5, shutdown_timeout=30
    )
    run(parser.parse_args())
