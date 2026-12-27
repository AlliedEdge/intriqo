from pathlib import Path
import importlib.util

import numpy as np
import pyarrow as pa
import pytest

from intriqo_ml.research.unsw_post_evaluation import (
    block_ns,
    distance,
    grouped_prefix,
    verify,
)

spec = importlib.util.spec_from_file_location(
    "phase06c_audit",
    Path(__file__).resolve().parents[2] / "research/tools/phase06c_audit.py",
)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def test_complete_prefix_stops_at_infeasible_tie():
    y = np.array([1, 0, 1, 0, 1, 0], dtype="i1")
    scores = np.array([1, 0.9, 0.9, 0.9, 0.8, 0.7], dtype="f")
    a, b, c = grouped_prefix(y, scores, [0, 1, 2])
    assert a[0].tolist() == [True, False, False, False, False, False]
    assert a[1]["tp"] == 1
    assert b[1]["unused"] == 1 and b[1]["next_group_benign"] == 2
    assert c[1]["tp"] == 3 and c[1]["fp"] == 2


def test_saturated_ceiling_includes_no_alert_sentinel():
    hit, result = next(grouped_prefix(np.array([1, 0]), np.ones(2, "f"), [0]))
    assert not hit.any() and result["next_group_benign"] == 1


def test_invalid_inputs_and_tied_cdf():
    with pytest.raises(ValueError):
        list(grouped_prefix(np.array([0, 1]), np.array([np.nan, 1]), [0]))
    with pytest.raises(ValueError):
        list(grouped_prefix(np.array([0, 0]), np.ones(2), [0]))
    obs = distance(np.array([0.0, 0.0]), np.array([0.0, 1.0]))
    assert obs["ks"] == 0.5 and obs["wasserstein"] == 0.5


def test_time_bucket_edges():
    hour = 3_600_000_000_000
    assert block_ns(np.array([0, hour - 1, hour, 3 * hour])).tolist() == [
        0,
        0,
        hour,
        3 * hour,
    ]


def test_verified_id_reorder_and_rejected_duplicates():
    t = pa.table({"observation_id": ["a", "b", "c"], "v": [4, 5, 6]})
    assert audit.align(t, pa.array(["c", "a"]))["v"].to_pylist() == [6, 4]
    with pytest.raises(ValueError):
        audit.align(t, pa.array(["c", "c"]))
    with pytest.raises(ValueError):
        audit.align(t, pa.array(["missing"]))


def test_scope_padding_and_causal_order():
    scope = np.array([0, 1, 0, 2, 2])
    win = np.full((5, 16), -1)
    win[:, -1] = np.arange(5)
    win[2, -2] = 0
    win[4, -2] = 3
    valid = np.array([1, 1, 2, 1, 2])
    assert audit.check_history(scope, win, valid).tolist() == [-1, -1, 0, -1, 3]
    win[3, -2] = 4
    with pytest.raises(ValueError):
        audit.check_history(scope, win, valid)


def test_vector_fingerprints_preserve_order_and_bits():
    x = np.array([[0.0, 1.0], [1.0, 0.0], [0.0, 1.0], [-0.0, 1.0]], dtype="f")
    v = audit.vectors(x)
    assert v[0] == v[2]
    assert len(np.unique(v)) == 3


def test_digest_rejects_changed_file(tmp_path):
    p = tmp_path / "receipt"
    p.write_text("changed")
    with pytest.raises(ValueError, match="digest mismatch"):
        verify(p, "0" * 64)


def test_group_counts_follow_outcome_codes():
    import pandas as pd

    d = pd.DataFrame({"cohort": ["x", "x", "y", "x", "y"], "outcome": [3, 2, 1, 0, 3]})
    t = audit.grouped(d, ["cohort"])
    assert t.loc["x", ["tp", "fp", "tn", "fn"]].tolist() == [1, 0, 1, 1]
    assert t.loc["y", ["tp", "fp", "tn", "fn"]].tolist() == [1, 1, 0, 0]
