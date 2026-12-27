"""Run the predeclared fusion experiment and freeze the executable configuration."""

import json
import os
from collections import Counter
from itertools import combinations
from pathlib import Path

import numpy as np

from intriqo_ml.research.native_ensemble import (
    BUDGETS,
    CANDIDATES,
    Ensemble,
    F1_NO_IAT,
    fuse,
    percentile,
    sha,
    verify,
)
from intriqo_ml.research.unsw_benign_threshold import select_benign_thresholds

O = Path(os.environ["INTRIQO_PHASE05C_ROOT"])
DATA = Path(os.environ.get("INTRIQO_PHASE05C_DATA_ROOT", str(O.parent)))
B = DATA / "phase_05b"
protocol = json.loads((O / "protocol_v1_1.json").read_text())
verify("research/ENSEMBLE_PROTOCOL.md", protocol["protocol_sha256"])
if (O / "manifest.json").exists():
    raise FileExistsError("use an unused output directory")
inputs = json.loads((O / "inputs.json").read_text())
names = ("rf", "xgb", "l1", "l16")
historical = {
    "rf": np.load(O / "rf.npy"),
    "xgb": np.load(O / "xgb.npy"),
    "l1": np.load(B / "lstm_l1/selection_scores.npy"),
    "l16": np.load(B / "lstm_l16/selection_scores.npy"),
}
cuda = {name: np.load(O / f"cuda_{name}.npy") for name in names}
cpu = {name: np.load(O / f"cpu_{name}.npy") for name in names}


def compare(a, b, points):
    return {
        "exact": int((a == b).sum()),
        "max_abs": float(np.max(np.abs(a.astype("d") - b.astype("d")))),
        "decision_changes": {
            k: int(
                np.count_nonzero(
                    (a >= np.float32(p["threshold"]))
                    != (b >= np.float32(p["threshold"]))
                )
            )
            for k, p in points.items()
        },
        "compared": len(a),
    }


def distribution(a):
    unique, counts = np.unique(a, return_counts=True)
    return dict(
        unique=len(unique),
        zero=int((a == 0).sum()),
        one=int((a == 1).sum()),
        tied_rows=int(counts[counts > 1].sum()),
        max_tie=int(counts.max()),
        quantiles={
            str(q): float(v)
            for q, v in zip(
                (0, 0.5, 0.9, 0.99, 0.995, 0.999, 1),
                np.quantile(a, (0, 0.5, 0.9, 0.99, 0.995, 0.999, 1)),
            )
        },
    )


metrics = {"base": {}, "candidates": {}, "split": inputs["audit"]}
base_points = {}
for k in names:
    points = select_benign_thresholds(historical[k])
    base_points[k] = points
    metrics["base"][k] = {
        "distribution": distribution(historical[k]),
        "thresholds": points,
        "cuda_reload": compare(historical[k], cuda[k], points),
        "cpu_reload": compare(historical[k], cpu[k], points),
    }
    if metrics["base"][k]["cuda_reload"]["max_abs"] > 1e-6:
        raise ValueError(f"CUDA reload drift exceeds Phase 5B fixture tolerance: {k}")

# The original saved float32 arrays define raw-candidate thresholds.
side = np.load(O / "side.npy")
independent = inputs["audit"]["independent_reference"]
early = side == 1 if independent else np.ones_like(side, dtype=bool)
late = side == 2 if independent else np.ones_like(side, dtype=bool)
reference = {k: historical[k][early] for k in CANDIDATES["B"]}
if independent:
    reference["l16"] = np.load(O / "cuda_early_l16.npy")
references = {k: np.sort(v) for k, v in reference.items()}
for k, v in references.items():
    np.save(O / f"reference_{k}.npy", v)
selection = {k: historical[k][late] for k in names}
cuda_split = {k: cuda[k][late] for k in names}
cpu_split = {k: cpu[k][late] for k in names}
if independent:
    for data, device in [(selection, "cuda"), (cuda_split, "cuda"), (cpu_split, "cpu")]:
        data["l16"] = np.load(O / f"{device}_late_l16.npy")
    metrics["rebuilt_l16_cpu_reference_drift"] = compare(
        reference["l16"], np.load(O / "cpu_early_l16.npy"), {}
    )
metrics["percentiles_on_late"] = {
    k: distribution(percentile(v, selection[k]).astype("f"))
    for k, v in references.items()
}
metrics["matched_A_distribution"] = distribution(fuse("A", selection))
metrics["matched_A_thresholds"] = select_benign_thresholds(fuse("A", selection))
all_points = {}
for kind in CANDIDATES:
    sliced = kind in ("B", "E")
    v = fuse(kind, selection if sliced else historical, references)
    points = select_benign_thresholds(v)
    all_points[kind] = points
    np.save(O / f"scores_{kind}.npy", v)
    metrics["candidates"][kind] = {
        "distribution": distribution(v),
        "thresholds": points,
        "cuda_reload": compare(
            v, fuse(kind, cuda_split if sliced else cuda, references), points
        ),
        "cpu_reload": compare(
            v, fuse(kind, cpu_split if sliced else cpu, references), points
        ),
    }
    if any(metrics["candidates"][kind]["cuda_reload"]["decision_changes"].values()):
        raise ValueError(f"frozen CUDA decision parity failed {kind}")

overlap = {}
for k in BUDGETS:
    masks = {
        name: historical[name] >= np.float32(base_points[name][k]["threshold"])
        for name in names
    }
    overlap[k] = {
        "pairwise": {
            "+".join(pair): int((masks[pair[0]] & masks[pair[1]]).sum())
            for pair in combinations(names, 2)
        },
        "patterns": dict(
            Counter(
                "".join(str(int(v)) for v in row)
                for row in zip(*(masks[name] for name in names))
            )
        ),
    }
metrics["benign_overlap"] = overlap
(O / "fusion_metrics.json").write_text(json.dumps(metrics, indent=2))
config = {
    "role": "RESEARCH_ONLY",
    "primary": "A",
    "primary_budget": "0.001",
    "models": protocol["models"],
    "artifacts": inputs["artifacts"],
    "features": list(F1_NO_IAT),
    "candidates": {k: list(v) for k, v in CANDIDATES.items()},
    "points": all_points,
    "precision": "float32 inputs and outputs, float64 reduction, inclusive threshold",
    "sequence": {
        "schema": "F1-no-IAT",
        "clock": "receipt ordinal",
        "length": 16,
        "l1_length": 1,
        "entity": "unordered IPv4 addresses",
        "scope": ["session", "epoch", "partition"],
        "max_entities": 10000,
        "max_ids": 500000,
        "shutdown": "isolated",
    },
    "reference": "empirical midrank",
    "reference_status": "disjoint" if independent else "descriptive only",
    "weights": {
        "A": [1 / 3] * 3,
        "B": [1 / 3] * 3,
        "C": [0.5] * 2,
        "D": [1 / 3] * 3,
        "E": "maximum percentile",
    },
    "backend": "CPU RF, CUDA XGB with host input, CUDA LSTM batch <= 512",
}
(O / "ensemble.json").write_text(json.dumps(config, indent=2))
manifest = {
    "status": "PHASE_05C_FROZEN",
    "primary": "A",
    "primary_budget": "0.001",
    "corpus_admission": "BLOCKED",
    "grouped_attack_validation": "BLOCKED",
    "role": "RESEARCH_ONLY",
    "files": {
        p.name: sha(p) for p in O.iterdir() if p.is_file() and p.name != "manifest.json"
    },
    "implementation": {
        str(p): sha(p)
        for p in (
            Path("research/ENSEMBLE_PROTOCOL.md"),
            *Path("src/intriqo_ml/research").glob("ensemble_*.py"),
            Path("src/intriqo_ml/research/native_ensemble.py"),
            Path("src/intriqo_ml/research/lstm_fixed.py"),
            Path("src/intriqo_ml/research/temporal_sequences.py"),
            Path("src/intriqo_ml/research/unsw_benign_threshold.py"),
            Path("src/intriqo_ml/research/unsw_native_fit_v3.py"),
            *Path("research/tools").glob("phase05c_*.py"),
        )
    },
}
(O / "manifest.json").open("x").write(json.dumps(manifest, indent=2))
reloaded = Ensemble(O, sha(O / "manifest.json"))
for kind in CANDIDATES:
    expected = np.load(O / f"scores_{kind}.npy")
    for k in BUDGETS:
        d = reloaded.decide(kind, selection if kind in ("B", "E") else historical, k)
        assert np.array_equal(d["combined"], expected)
        assert int(d["advisory"].sum()) == all_points[kind][k]["false_positives"]
print("Frozen manifest:", sha(O / "manifest.json"))
