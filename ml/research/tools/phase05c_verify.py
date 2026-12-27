"""Seal the verification evidence while preserving the original model freeze."""

import json
import os
from pathlib import Path

import numpy as np
from intriqo_ml.research.native_ensemble import Ensemble, sha, verify

root = Path(os.environ["INTRIQO_PHASE05C_ROOT"])
freeze = root / "manifest.json"
config = Ensemble(root, sha(freeze)).config
manifest = json.loads(freeze.read_text())
for name, h in manifest["files"].items():
    verify(root / name, h)
benchmark = json.loads((root / "benchmark.json").read_text())
if benchmark["rows"] != 74058 or not benchmark["full_replay_exact"]:
    raise ValueError("missing exact integration replay")
line = (root / "tests.txt").read_text().splitlines()[-1]
if " passed in " not in line or "failed" in line or "skipped" in line:
    raise ValueError("targeted tests incomplete")
a = np.load(root / "cuda_l16.npy")
b = np.load(root / "cpu_l16.npy")
tiny = a <= np.float32(1e-13)
relative = np.abs(b[tiny].astype("d") - a[tiny]) / a[tiny]
size = {
    name: (root / name).stat().st_size
    for name in (
        "ensemble.json",
        "manifest.json",
        "reference_rf.npy",
        "reference_xgb.npy",
        "reference_l16.npy",
    )
}
result = {
    "freeze_sha256": sha(freeze),
    "verified_frozen_files": len(manifest["files"]),
    "tests": line,
    "full_replay_exact": benchmark["full_replay_exact"],
    "tiny_l16_cpu_cuda": {
        "rows": int(tiny.sum()),
        "max_relative_difference": float(relative.max()),
        "max_absolute_difference": float(np.max(np.abs(b[tiny] - a[tiny]))),
    },
    "artifact_bytes": size,
    "verification_files": {
        f: sha(root / f) for f in ("benchmark.json", "gpu_ensemble.jsonl", "tests.txt")
    },
    "verified_implementation": {
        str(p): sha(p)
        for p in sorted(
            [
                *Path("research/tools").glob("phase05c_*.py"),
                *Path("src/intriqo_ml/research").glob("ensemble_*.py"),
                Path("src/intriqo_ml/research/native_ensemble.py"),
                Path("tests/unit/test_native_ensemble.py"),
            ]
        )
    },
    "primary": config["primary"],
    "role": "RESEARCH_ONLY",
}
(root / "verification_manifest.json").open("x").write(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
