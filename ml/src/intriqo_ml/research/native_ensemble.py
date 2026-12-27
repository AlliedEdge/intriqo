"""Research-only fixed fusion of retired native observations."""

import hashlib
import os
import json
from pathlib import Path
import numpy as np
from .temporal_sequences import F1_NO_IAT, SequenceBuilder

CANDIDATES = {
    "A": ("rf", "xgb", "l16"),
    "B": ("rf", "xgb", "l16"),
    "C": ("rf", "xgb"),
    "D": ("rf", "xgb", "l1"),
    "E": ("rf", "xgb", "l16"),
}
BUDGETS = ("0.001", "0.005", "0.01")


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path, expected):
    if sha(path) != expected:
        raise ValueError(f"fingerprint mismatch {path}")
    return Path(path)


def aligned(ids, other, values):
    if (
        len(set(ids)) != len(ids)
        or len(set(other)) != len(other)
        or set(ids) != set(other)
        or len(values) != len(ids)
    ):
        raise ValueError("observation identity mismatch")
    index = {k: i for i, k in enumerate(other)}
    return values[[index[k] for k in ids]]


def checked(scores):
    x = np.asarray(scores)
    if (
        x.dtype != np.float32
        or x.ndim != 1
        or not x.size
        or not np.isfinite(x).all()
        or (x < 0).any()
        or (x > 1).any()
    ):
        raise ValueError("expected finite float32 scores in [0,1]")
    return x


def percentile(reference, scores):
    x = checked(scores)
    return (
        np.searchsorted(reference, x, "left").astype("d")
        + np.searchsorted(reference, x, "right")
    ) / (2 * len(reference))


def fuse(kind, scores, references=None):
    if kind not in CANDIDATES or any(k not in scores for k in CANDIDATES[kind]):
        raise ValueError("missing constituent")
    columns = [checked(scores[k]) for k in CANDIDATES[kind]]
    if kind in ("B", "E"):
        if references is None or set(references) != set(CANDIDATES[kind]):
            raise ValueError("missing reference")
        columns = [
            percentile(references[k], v) for k, v in zip(CANDIDATES[kind], columns)
        ]
    matrix = np.stack(columns)
    return (matrix.max(0) if kind == "E" else matrix.mean(0, dtype="d")).astype("f")


class Ensemble:
    def __init__(self, directory, expected_hash):
        self.root = Path(directory)
        self.data_root = Path(
            os.environ.get("INTRIQO_PHASE05C_DATA_ROOT", str(self.root.parent))
        )
        manifest = json.loads(
            verify(self.root / "manifest.json", expected_hash).read_text()
        )
        self.config_hash = manifest["files"]["ensemble.json"]
        self.config = json.loads(
            verify(self.root / "ensemble.json", self.config_hash).read_text()
        )
        if (
            self.config["features"] != list(F1_NO_IAT)
            or self.config["role"] != "RESEARCH_ONLY"
        ):
            raise ValueError("incompatible ensemble")
        for path, h in self.config["artifacts"].items():
            verify(self.data_root / path, h)
        self.reference = {}
        for k in CANDIDATES["B"]:
            name = f"reference_{k}.npy"
            x = checked(np.load(verify(self.root / name, manifest["files"][name])))
            if (np.diff(x) < 0).any():
                raise ValueError("unsorted reference")
            self.reference[k] = x
        self.history = SequenceBuilder(length=16)

    def observe(self, *, src_ip, dst_ip, **row):
        from ipaddress import IPv4Address

        entity = tuple(sorted((str(IPv4Address(src_ip)), str(IPv4Address(dst_ip)))))
        if any(
            not row.get(k)
            for k in ("session", "epoch", "partition", "observation_id", "ordinal")
        ):
            raise ValueError("missing identity")
        if not isinstance(row["ordinal"], int) or "schema" not in row:
            raise ValueError("explicit ordinal and schema required")
        x = np.asarray(row["features"])
        if x.dtype != np.float32 or (x < 0).any():
            raise ValueError("invalid native input")
        return self.history.push(entity=entity, **row)[:2]

    def decide(self, kind, inputs, budget):
        if budget not in BUDGETS or kind not in CANDIDATES:
            raise ValueError("unknown point")
        point = self.config["points"][kind][budget]
        threshold = np.float32(point["threshold"])
        if not np.isfinite(threshold) or float(threshold) != point["threshold"]:
            raise ValueError("corrupt threshold")
        value = fuse(kind, inputs, self.reference)
        return dict(
            scores={k: inputs[k] for k in CANDIDATES[kind]},
            combined=value,
            advisory=value >= threshold,
            threshold=threshold,
            config_sha256=self.config_hash,
            models=self.config["models"],
            candidate=kind,
            budget=budget,
        )
