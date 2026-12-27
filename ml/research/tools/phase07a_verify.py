"""Development fixtures only. Compare frozen CUDA A vs live grouping."""

import argparse
import json
from pathlib import Path

import numpy as np

from intriqo_ml.research.native_ensemble import verify as checked_path
from intriqo_ml.shadow_backend import load_models, predict
from intriqo_ml.shadow_bundle import MANIFEST, THRESHOLD, verified_bytes


def verify(root, interpreter):
    directory = root / "phase_05c/verified"
    manifest = json.loads(verified_bytes(directory, "manifest.json", MANIFEST))
    config = json.loads(
        verified_bytes(directory, "ensemble.json", manifest["files"]["ensemble.json"])
    )

    def fixture(name):
        path = name + ".npy"
        return np.load(
            checked_path(directory / path, manifest["files"][path]),
            mmap_mode="r",
            allow_pickle=False,
        )

    def selection(name):
        path = f"phase_05b/model_selection_{name}.npy"
        return np.load(
            checked_path(root / path, config["artifacts"][path]),
            mmap_mode="r",
            allow_pickle=False,
        )

    context, windows, lengths = map(selection, ("context", "windows", "lengths"))
    size = 512
    padded = np.zeros((size, 16, 19), dtype=np.float32)
    for i, length in enumerate(lengths[:size]):
        padded[i, :length] = context[windows[i, -int(length) :]]
    assert np.array_equal(
        padded[np.arange(size), lengths[:size] - 1], fixture("features")[:size]
    )
    saved = {name: fixture("cuda_" + name)[:size] for name in ("rf", "xgb", "l16")}
    saved["combined"] = fixture("scores_A")[:size]

    def differences(rows, reference):
        result = {}
        for name, values in reference.items():
            column = np.array(
                [r.get("scores", {}).get(name, r["combined"]) for r in rows], np.float32
            )
            if name != "combined":
                assert all(name in r["scores"] for r in rows)
            result[name] = dict(
                changed=int((column != values).sum()),
                max_abs=float(np.max(np.abs(column - values))),
            )
        result["flips"] = int(
            np.count_nonzero(
                np.array([r["decision"] for r in rows])
                != (reference["combined"] >= np.float32(THRESHOLD))
            )
        )
        return result

    with load_models(directory, root, interpreter) as models:
        batch = predict(models, padded, lengths[:size])
        ids = np.unique(
            np.r_[
                np.arange(12),
                np.argmin(abs(saved["combined"] - THRESHOLD)),
                np.argmax(lengths[:size]),
            ]
        )
        singles = [
            predict(models, padded[i : i + 1], lengths[i : i + 1])[0] for i in ids
        ]
        parity = differences(batch, saved)
        print(
            json.dumps(
                dict(
                    batch=size,
                    single=len(ids),
                    threshold=THRESHOLD,
                    batch_vs_saved=parity,
                    single_vs_saved=differences(
                        singles, {k: v[ids] for k, v in saved.items()}
                    ),
                ),
                sort_keys=True,
            )
        )
        assert not parity["flips"] and all(not parity[k]["changed"] for k in saved)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("interpreter", type=Path)
    args = parser.parse_args()
    verify(args.root, args.interpreter)
