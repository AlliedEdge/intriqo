"""Score only the verified Phase 5C selection fixtures with reloaded constituents."""

import json, os, resource, time
from pathlib import Path
import numpy as np
from intriqo_ml.research.ensemble_runtime import Constituents
from intriqo_ml.research.gpu_monitor import GpuMonitor
from intriqo_ml.research.unsw_native_fit_v3 import scores

O = Path(os.environ["INTRIQO_PHASE05C_ROOT"])
DATA = Path(os.environ.get("INTRIQO_PHASE05C_DATA_ROOT", str(O.parent)))
B = DATA / "phase_05b"
if (O / "manifest.json").exists():
    raise FileExistsError("use an unused output directory")
audit = json.loads((O / "inputs.json").read_text())
x = np.load(O / "features.npy")
side = np.load(O / "side.npy")
context = np.load(B / "model_selection_context.npy")
windows = np.load(B / "model_selection_windows.npy")
lengths = np.load(B / "model_selection_lengths.npy")
rebuilt = np.load(O / "rebuild.npy")
valid = np.load(O / "valid.npy")
info = {}
for device in ("cuda", "cpu"):
    with Constituents(DATA, audit["artifacts"], device) as models:
        monitor = (
            GpuMonitor(O / "gpu_reload.jsonl", pid=models.worker.pid)
            if device == "cuda"
            else None
        )
        if monitor:
            monitor.start()
        times = {}

        def save(name, fn):
            start = time.perf_counter()
            a = fn()
            times[name] = time.perf_counter() - start
            np.save(O / f"{device}_{name}.npy", a)

        def recurrent(w, l, rows):
            batches = []
            for i in range(0, len(rows), 512):
                ids = rows[i : i + 512]
                padded = np.zeros((len(ids), 16, 19), np.float32)
                for j, k in enumerate(ids):
                    size = int(l[k])
                    padded[j, :size] = context[w[k, -size:]]
                batches.append(models.recurrent(padded, l[ids], 16))
            return np.concatenate(batches)

        def one():
            return np.concatenate(
                [
                    models.recurrent(
                        x[j : j + 512, None, :], np.ones(len(x[j : j + 512]), "i8"), 1
                    )
                    for j in range(0, len(x), 512)
                ]
            )

        save("rf", lambda: scores(models.rf, x))
        save("xgb", lambda: scores(models.xgb, x))
        save("l1", one)
        save("l16", lambda: recurrent(windows, lengths, np.arange(len(x))))
        if audit["audit"]["independent_reference"]:
            for name, tag in [("early", 1), ("late", 2)]:
                save(
                    name + "_l16",
                    lambda: recurrent(rebuilt, valid, np.flatnonzero(side == tag)),
                )
        info[device] = dict(
            environment=models.environment,
            seconds=times,
            parent_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            gpu=monitor.stop() if monitor else None,
        )
info["worker_peak_rss_kib"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
(O / "reload_resources.json").write_text(json.dumps(info, indent=2))
print(info)
