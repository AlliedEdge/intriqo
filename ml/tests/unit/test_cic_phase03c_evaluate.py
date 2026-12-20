"""Frozen Friday evaluation mechanics on synthetic fixtures only."""

import time

import numpy as np
import pytest

from intriqo_ml.research.cic_phase03c_evaluate import evaluate_scores
from intriqo_ml.research.gpu_monitor import GpuMonitor


def test_frozen_threshold_boundary_and_budget_failure():
    y = np.array([0, 0, 1, 1], dtype=np.int8)
    score = np.array([.5, .1, .5, .9], dtype=np.float32)
    result = evaluate_scores(y, score, .5, .1)
    assert (result["tn"], result["fp"], result["fn"], result["tp"]) == (1, 1, 0, 2)
    assert result["friday_budget_met"] is False
    assert result["independent_tie_aware_average_precision"] == pytest.approx(5 / 6)
    assert result["false_alerts_per_10000_benign"] == 5000


def test_both_classes_and_probability_range_enforced():
    with pytest.raises(ValueError):
        evaluate_scores(np.array([0, 1]), np.array([-.1, .9]), .5, .01)
    with pytest.raises(ValueError):
        evaluate_scores(np.array([0, 1]), np.array([.1, np.nan]), .5, .01)


def test_gpu_monitor_sampling_contract(tmp_path, monkeypatch):
    import intriqo_ml.research.gpu_monitor as module
    sample = {"wall_time_ns": 1, "monotonic_ns": 1, "device_name": "test",
        "pid": 123, "device_utilization_percent": 40,
        "device_memory_used_mib": 512, "temperature_c": 50, "power_w": 30.,
        "process_gpu_memory_mib": 256}
    monkeypatch.setattr(module, "sample_gpu", lambda pid: {**sample, "pid": pid})
    monitor = GpuMonitor(tmp_path / "samples.jsonl", interval_seconds=.1, pid=123)
    monitor.start()
    deadline = time.monotonic() + 1
    while not monitor.samples and time.monotonic() < deadline:
        time.sleep(.001)
    result = monitor.stop()
    assert result["sample_count"] >= 1
    assert result["sampled_peak_device_memory_used_mib"] == 512
    assert result["sampled_peak_process_gpu_memory_mib"] == 256
