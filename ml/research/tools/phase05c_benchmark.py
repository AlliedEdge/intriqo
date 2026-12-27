"""Exercise the frozen native scorer on explicitly authorised benign observations."""

import json
import os
import resource
import time
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

from intriqo_ml.research.ensemble_runtime import NativeScorer
from intriqo_ml.research.gpu_monitor import GpuMonitor
from intriqo_ml.research.native_ensemble import F1_NO_IAT, SequenceBuilder, sha, verify

O = Path(os.environ["INTRIQO_PHASE05C_ROOT"])
DATA = Path(os.environ.get("INTRIQO_PHASE05C_DATA_ROOT", str(O.parent)))
if (O / "verification_manifest.json").exists():
    raise FileExistsError("use an unused output directory")
inputs = json.loads((O / "inputs.json").read_text())
features = np.load(O / "features.npy")
ids = np.load(O / "ids.npy").tolist()
positions = {k: i for i, k in enumerate(ids)}
source = "phase_04c/prefix31-isolated-v1/provenance.parquet"
provenance = pq.read_table(
    verify(DATA / source, inputs["artifacts"][source]),
    filters=[("observation_id", "in", ids)],
)
records = [None] * len(ids)
for row in provenance.to_pylist():
    i = positions[row["observation_id"]]
    records[i] = {
        "observation_id": ids[i],
        "session": row["parent"],
        "epoch": row["engine_instance_id"],
        "partition": "model_selection",
        "ordinal": row["ingest_ordinal"],
        "schema": F1_NO_IAT,
        "src_ip": row["src_ip"],
        "dst_ip": row["dst_ip"],
        "features": features[i],
        "shutdown": row["export_reason"] == "shutdown_flush",
    }
assert all(r is not None for r in records)
order = sorted(range(len(ids)), key=lambda i: records[i]["ordinal"])
frozen = np.load(O / "scores_A.npy")
B = DATA / "phase_05b"
windows = np.load(B / "model_selection_windows.npy")
lengths = np.load(B / "model_selection_lengths.npy")


def summarized(times, size):
    return {
        "calls": len(times),
        "mean_ms": 1000 * float(np.mean(times)),
        "p50_ms": 1000 * float(np.median(times)),
        "p95_ms": 1000 * float(np.quantile(times, 0.95)),
        "rows_per_second": size / float(np.mean(times)),
    }


monitor = GpuMonitor(O / "gpu_ensemble.jsonl")
with NativeScorer(O, sha(O / "manifest.json")) as scorer:
    monitor.start()
    r = scorer.ensemble
    for i in range(5):
        r.history = SequenceBuilder(length=16)
        scorer.score([records[k] for k in order[:512]])
    r.history = SequenceBuilder(length=16)
    values = np.empty_like(frozen)
    full_calls = []
    started = time.perf_counter()
    for offset in range(0, len(ids), 512):
        chunk = order[offset : offset + 512]
        now = time.perf_counter()
        result = scorer.score([records[k] for k in chunk])
        if len(chunk) == 512:
            full_calls.append(time.perf_counter() - now)
        values[chunk] = result["combined"]
    elapsed = time.perf_counter() - started
    assert np.array_equal(values, frozen), "native batch replay failed"
    point = r.config["points"]["A"]
    singles = []
    single_results = {}
    # Nearest scores at each threshold on both sides, plus genuine cold starts.
    chosen = set(np.flatnonzero(lengths == 1)[:12])
    for p in point.values():
        rank = np.argsort(np.abs(frozen.astype("d") - p["threshold"]), kind="stable")
        chosen.update(rank[:32])
    for i in sorted(chosen):
        r.history = SequenceBuilder(length=16)
        for history_index in windows[i, -int(lengths[i]) : -1]:
            r.observe(**records[order[history_index]])
        start = time.perf_counter()
        single_results[int(i)] = scorer.score([records[i]])["combined"][0]
        singles.append(time.perf_counter() - start)
    single_drift = {
        k: sum(
            bool(v >= np.float32(p["threshold"]))
            != bool(frozen[i] >= np.float32(p["threshold"]))
            for i, v in single_results.items()
        )
        for k, p in point.items()
    }
    isolation = {}
    for size in (1, 512):
        fixture = [records[k] for k in order[:size]]
        se, mo, agg = [], [], []
        for j in range(25):
            r.history = SequenceBuilder(length=16)
            t = time.perf_counter()
            prepared = [r.observe(**row) for row in fixture]
            lengths_sample = np.array([int(mask.sum()) for _, mask in prepared])
            target = np.stack([w[-1] for w, _ in prepared])
            padded = np.zeros((size, 16, 19), np.float32)
            for v, (w, mask) in enumerate(prepared):
                padded[v, : lengths_sample[v]] = w[mask]
            se.append(time.perf_counter() - t)
            t = time.perf_counter()
            individual = scorer.models.predict("A", target, padded, lengths_sample)
            mo.append(time.perf_counter() - t)
            t = time.perf_counter()
            r.decide("A", individual, "0.001")
            agg.append(time.perf_counter() - t)
        isolation[str(size)] = {
            k: summarized(v, size)
            for k, v in [
                ("sequence_and_pack", se),
                ("model_adapters", mo),
                ("aggregation_and_decision", agg),
            ]
        }
    gpu = monitor.stop()
result = {
    "complete_batch": summarized(full_calls, 512),
    "complete_single": summarized(singles, 1),
    "full_replay_seconds": elapsed,
    "rows": len(ids),
    "full_replay_exact": True,
    "stages": isolation,
    "single_decision_changes": single_drift,
    "single_n": len(chosen),
    "single_score_max_abs": max(
        abs(float(v) - float(frozen[i])) for i, v in single_results.items()
    ),
    "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    "worker_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    "gpu_parent": gpu,
}
(O / "benchmark.json").write_text(json.dumps(result, indent=2))
print(result)
