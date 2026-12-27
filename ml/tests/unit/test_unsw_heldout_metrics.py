"""Targeted Phase 6B tests use fixtures only."""

import numpy as np
import pytest

from intriqo_ml.research.benchmark_operating import independent_ranking
from intriqo_ml.research.unsw_heldout_metrics import independent_check, pair_counts
from intriqo_ml.research.unsw_heldout_score import packed


@pytest.mark.parametrize(
    "values",
    ([0, 0, 1, 1, 1, 1], [1e-16, 1e-16, 1, 0, 1, 0], [0.3] * 6, [0, 0, 0, 0, 1, 1]),
)
def test_group_count_check_matches_independent_ranking_even_at_ties(values):
    y = np.array([0, 1, 0, 0, 1, 1], dtype=np.int8)
    scores = np.array(values, dtype=np.float32)
    expected = independent_ranking(y, scores)
    assert independent_check(y, scores) == pytest.approx(
        (expected["roc_auc"], expected["average_precision"]), abs=1e-14
    )


def test_causal_pack_never_gathers_padding_and_target_is_last_valid():
    x = np.arange(4 * 19, dtype=np.float32).reshape(4, 19)
    x[-1] += 1000
    indices = np.array(
        [[-1, -1, 0], [-1, 0, 1], [-1, -1, 2], [0, 1, 3]], dtype=np.int32
    )
    data, lengths = packed(x, indices)
    assert lengths.tolist() == [1, 2, 1, 3]
    assert np.array_equal(data[1, :2], x[:2])
    assert np.array_equal(data[np.arange(4), lengths - 1], x)
    assert not data[0, 1:].any()
    assert not data[2, 1:].any()


def test_paired_counts_distinguish_both_kinds_of_disagreement():
    y = np.array([1, 1, 1, 1, 0, 0, 0, 0])
    a = np.array([1, 1, 0, 0, 1, 1, 0, 0], dtype=bool)
    b = np.array([1, 0, 1, 0, 0, 0, 1, 0], dtype=bool)
    got = pair_counts(y, a, b)
    assert got == dict(
        additional_detections=1,
        additional_misses=1,
        additional_false_positives=2,
        avoided_false_positives=1,
        disagreements=5,
        both_detected=1,
        both_false_positive=0,
        net_tp=0,
        net_fp=1,
    )
