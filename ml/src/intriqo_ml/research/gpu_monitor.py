"""Sample device and process GPU telemetry for bounded research jobs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any


def sample_gpu(pid: int) -> dict[str, Any]:
    """Return one nvidia-smi sample; process memory and device load differ."""
    device = subprocess.run(["nvidia-smi",
        "--query-gpu=name,utilization.gpu,memory.used,temperature.gpu,power.draw",
        "--format=csv,noheader,nounits"], capture_output=True, text=True,
        check=True, timeout=3)
    fields = [field.strip() for field in device.stdout.splitlines()[0].split(",")]
    if len(fields) != 5:
        raise ValueError("unexpected nvidia-smi device sample")
    process = subprocess.run(["nvidia-smi",
        "--query-compute-apps=pid,used_gpu_memory",
        "--format=csv,noheader,nounits"], capture_output=True, text=True,
        check=True, timeout=3)
    process_memory = None
    for line in process.stdout.splitlines():
        values = [value.strip() for value in line.split(",")]
        if len(values) >= 2 and values[0] == str(pid):
            process_memory = int(values[1])
            break
    return {"wall_time_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns(),
        "device_name": fields[0], "pid": pid,
        "device_utilization_percent": int(fields[1]),
        "device_memory_used_mib": int(fields[2]),
        "temperature_c": int(fields[3]), "power_w": float(fields[4]),
        "process_gpu_memory_mib": process_memory}


class GpuMonitor:
    def __init__(self, output: Path, interval_seconds: float = .2,
                 pid: int | None = None) -> None:
        if not .1 <= interval_seconds <= .25:
            raise ValueError("sampling interval must be 100–250 ms")
        self.output = output
        self.interval_seconds = interval_seconds
        self.pid = os.getpid() if pid is None else pid
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[dict[str, Any]] = []
        self.errors: list[str] = []

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("monitor already started")
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.samples.append(sample_gpu(self.pid))
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self.errors.append(str(exc))
            self._stop.wait(self.interval_seconds)

    def stop(self) -> dict[str, Any]:
        if self._thread is None:
            raise RuntimeError("monitor not started")
        self._stop.set()
        self._thread.join(timeout=10)
        if self._thread.is_alive():
            raise RuntimeError("GPU monitor thread did not stop")
        self.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.output.with_suffix(self.output.suffix + ".partial")
        with temporary.open("w", encoding="utf-8") as stream:
            for sample in self.samples:
                stream.write(json.dumps(sample, sort_keys=True) + "\n")
        temporary.replace(self.output)
        return {"pid": self.pid, "sample_count": len(self.samples),
            "errors": self.errors, "interval_seconds": self.interval_seconds,
            "sampled_peak_device_utilization_percent":
                max((s["device_utilization_percent"] for s in self.samples), default=None),
            "sampled_peak_device_memory_used_mib":
                max((s["device_memory_used_mib"] for s in self.samples), default=None),
            "sampled_peak_process_gpu_memory_mib":
                max((s["process_gpu_memory_mib"] for s in self.samples
                     if s["process_gpu_memory_mib"] is not None), default=None),
            "sampled_peak_temperature_c":
                max((s["temperature_c"] for s in self.samples), default=None),
            "sampled_peak_power_w":
                max((s["power_w"] for s in self.samples), default=None)}
