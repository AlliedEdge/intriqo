"""Phase 5C alignment, precision, and verified reload tests."""

import os
from pathlib import Path

import numpy as np
import pytest

from intriqo_ml.research.native_ensemble import (
    F1_NO_IAT,
    Ensemble,
    aligned,
    fuse,
    percentile,
    sha,
)
from intriqo_ml.research.unsw_benign_threshold import select_benign_thresholds


def f32(*values):
    return np.array(values, dtype=np.float32)


def test_identity_join_never_uses_row_order():
    np.testing.assert_array_equal(
        aligned(["a", "b"], ["b", "a"], f32(0.1, 0.9)), f32(0.9, 0.1)
    )
    for bad in (["a", "a"], ["a", "c"], ["a"]):
        with pytest.raises(ValueError):
            aligned(["a", "b"], bad, f32(0.1, 0.9))


def test_midrank_ties_and_saturation():
    ref = f32(0.1, 0.25, 0.25, 0.9)
    assert np.array_equal(
        percentile(ref, f32(0, 0.1, 0.25, 0.9, 1)), [0, 0.125, 0.5, 0.875, 1]
    )


def test_raw_aggregation_preserves_tiny_values_and_requires_every_score():
    tiny = np.nextafter(np.float32(0), np.float32(1))
    inputs = dict(l16=f32(tiny, 1), rf=f32(tiny, 0), xgb=f32(tiny, 0))
    out = fuse("A", inputs)
    assert np.array_equal(out, f32(tiny, 1 / 3))
    assert np.array_equal(out, fuse("A", dict(reversed(list(inputs.items())))))
    for bad in (
        {"rf": inputs["rf"]},
        dict(inputs, l16=f32(np.nan, 1)),
        dict(inputs, l16=np.array([0.0, 1.0])),
    ):
        with pytest.raises(ValueError):
            fuse("A", bad)


def test_float32_threshold_never_splits_saturated_ties():
    scores = f32(*([0] * 998 + [1, 1]))
    p = select_benign_thresholds(scores)["0.001"]
    assert p["threshold"] > 1 and p["false_positives"] == 0
    assert not np.any(scores >= np.float32(p["threshold"]))


@pytest.fixture
def freeze():
    directory = os.environ.get("INTRIQO_PHASE05C_ROOT")
    if not directory:
        pytest.skip("set INTRIQO_PHASE05C_ROOT for frozen-artifact tests")
    path = Path(directory)
    return Ensemble(path, sha(path / "manifest.json"))


def test_artifact_reload_matches_saved_serving_decisions(freeze):
    p = freeze.root
    raw = {k: np.load(p / f"cuda_{k}.npy") for k in ("rf", "xgb", "l1", "l16")}
    side = np.load(p / "side.npy") == 2
    split = dict(
        {k: v[side] for k, v in raw.items()}, l16=np.load(p / "cuda_late_l16.npy")
    )
    for k in freeze.config["points"]:
        expected = np.load(p / f"scores_{k}.npy")
        for budget, point in freeze.config["points"][k].items():
            got = freeze.decide(k, split if k in ("B", "E") else raw, budget)
            assert np.array_equal(got["combined"], expected)
            assert got["advisory"].sum() == point["false_positives"]
    with pytest.raises(ValueError, match="fingerprint"):
        Ensemble(p, "0" * 64)


def test_cold_start_reset_and_missing_schema(freeze):
    row = dict(
        observation_id="1",
        session="a",
        epoch="e",
        partition="p",
        ordinal=1,
        src_ip="192.0.2.1",
        dst_ip="192.0.2.2",
        features=f32(*range(19)),
    )
    with pytest.raises(ValueError):
        freeze.observe(**row)
    row["schema"] = F1_NO_IAT
    window, mask = freeze.observe(**row)
    assert mask.sum() == 1 and np.array_equal(window[-1], row["features"])
    next_row = dict(
        row, observation_id="2", ordinal=2, src_ip=row["dst_ip"], dst_ip=row["src_ip"]
    )
    assert freeze.observe(**next_row)[1].sum() == 2
    assert (
        freeze.observe(**dict(row, observation_id="3", partition="other"))[1].sum() == 1
    )
