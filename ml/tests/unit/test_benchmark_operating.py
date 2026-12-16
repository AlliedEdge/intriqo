"""Independent Phase 3B metric and operating-point fixtures."""

import numpy as np
import pytest
import pyarrow.parquet as pq
from sklearn.metrics import (average_precision_score, brier_score_loss,
    confusion_matrix, f1_score, matthews_corrcoef, precision_score,
    recall_score, roc_auc_score)

from intriqo_ml.research.benchmark_operating import (
    Counts, confusion_at, independent_ranking, measures, operating_points, save_curve)
from intriqo_ml.research.cic_train import _average_precision


@pytest.mark.parametrize("truth,score", [
    ([0, 0, 1, 1], [.1, .2, .8, .9]),
    ([0, 0, 1, 1], [.9, .8, .2, .1]),
    ([0, 0, 1, 1], [.5, .5, .5, .5]),
    ([1, 0, 1, 0, 1], [.1, .4, .4, .9, .9]),
    ([0] * 999 + [1], [0.1] * 999 + [0.9]),
])
def test_independent_rankings(truth, score):
    y, s = np.asarray(truth), np.asarray(score)
    actual = independent_ranking(y, s)
    assert actual["roc_auc"] == pytest.approx(roc_auc_score(y, s))
    assert actual["average_precision"] == pytest.approx(average_precision_score(y, s))


def test_threshold_boundary_and_reference_metrics():
    y, s = np.array([0, 1, 0, 1, 1]), np.array([.5, .5, .4, .6, .4])
    c = confusion_at(y, s, .5)
    assert c == Counts(tp=2, fp=1, fn=1, tn=1)
    result = measures(c)
    pred = (s >= .5).astype(int)
    assert [c.tn, c.fp, c.fn, c.tp] == confusion_matrix(y, pred, labels=[0, 1]).ravel().tolist()
    assert result["precision"] == pytest.approx(precision_score(y, pred))
    assert result["recall"] == pytest.approx(recall_score(y, pred))
    assert result["f1"] == pytest.approx(f1_score(y, pred))
    assert result["macro_f1"] == pytest.approx(f1_score(y, pred, average="macro"))
    assert result["mcc"] == pytest.approx(matthews_corrcoef(y, pred))
    assert result["fpr"] == pytest.approx(1 / 2)
    assert result["fnr"] == pytest.approx(1 / 3)
    assert brier_score_loss(y, s) == pytest.approx(np.mean((y - s) ** 2))


def test_budget_never_violated_with_ties():
    y = np.array([0] * 1000 + [1] * 10)
    s = np.r_[np.full(3, .9), np.full(997, .1), np.full(8, .9), np.full(2, .1)]
    points, _ = operating_points(y, s)
    for budget in (.001, .005, .01, .02):
        point = points[f"fpr_at_most_{budget:g}"]
        assert point["fp"] <= int(budget * 1000)
        assert point["fpr"] <= budget
        assert confusion_at(y, s, point["threshold"]).fp == point["fp"]


def test_undefined_class_metrics_and_input_validation():
    assert independent_ranking(np.array([0, 0]), np.array([.1, .2])) == {
        "roc_auc": None, "average_precision": None}
    assert measures(Counts(0, 0, 0, 2))["recall"] is None
    with pytest.raises(ValueError):
        operating_points(np.array([0, 0]), np.array([.1, .2]))
    with pytest.raises(ValueError):
        confusion_at(np.array([0, 1]), np.array([.1, np.nan]), .5)


def test_large_unique_score_sklearn_19_regression_receipt():
    # The independent implementation remains valid if the installed sklearn
    # version has the >=32768-distinct-score precision_recall_curve regression.
    y = np.arange(32768) % 2
    s = np.linspace(.001, .999, len(y), dtype=np.float32)
    result = independent_ranking(y, s)
    assert result["average_precision"] == pytest.approx(.5, abs=.001)
    assert result["roc_auc"] == pytest.approx(.5, abs=.001)


def test_full_threshold_curve_roundtrip(tmp_path):
    y, s = np.array([0, 0, 1, 1]), np.array([.2, .8, .2, .9])
    points, curve = operating_points(y, s, budgets=(.5,))
    path = tmp_path / "curve.parquet"
    save_curve(str(path), curve)
    table = pq.read_table(path)
    assert {"threshold", "tp", "fp", "fn", "tn", "precision", "recall", "fpr", "f1", "mcc"}.issubset(table.column_names)
    selected = points["fpr_at_most_0.5"]
    assert selected["fpr"] <= .5
    assert selected["threshold"] in table["threshold"].to_pylist()


def test_random_tied_fixture_reference_agreement():
    rng = np.random.default_rng(71)
    for count in (17, 83, 1001):
        y = rng.binomial(1, .08, count)
        y[0], y[1] = 0, 1
        s = rng.integers(0, 11, count) / 10
        ranking = independent_ranking(y, s)
        assert ranking["roc_auc"] == pytest.approx(roc_auc_score(y, s))
        assert ranking["average_precision"] == pytest.approx(average_precision_score(y, s))
        for threshold in (0, .2, .5, 1):
            c = confusion_at(y, s, threshold)
            pred = (s >= threshold).astype(int)
            assert [c.tn, c.fp, c.fn, c.tp] == confusion_matrix(y, pred, labels=[0, 1]).ravel().tolist()


def test_large_confusion_retains_false_positives():
    y = np.r_[np.zeros(40000, dtype=np.int8), np.ones(10000, dtype=np.int8)]
    s = np.r_[np.full(3000, .9), np.full(37000, .1),
        np.full(7000, .9), np.full(3000, .1)]
    assert confusion_at(y, s, .5) == Counts(tp=7000, fp=3000, fn=3000, tn=37000)


def test_score_audits_preserve_input_buffer():
    y = np.arange(40000) % 2
    score = np.linspace(.001, .999, len(y), dtype=np.float32)
    original = score.copy()
    _average_precision(y, score)
    independent_ranking(y, score)
    operating_points(y, score)
    assert np.array_equal(score, original)
