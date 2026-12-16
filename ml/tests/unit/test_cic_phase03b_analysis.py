"""Phase 3B decision and calibration isolation tests."""

import numpy as np
import json
from pathlib import Path
import joblib
from sklearn.ensemble import RandomForestClassifier

from intriqo_ml.research.cic_benchmark import feature_columns
from intriqo_ml.research.benchmark_operating import confusion_at, operating_points
from intriqo_ml.research.cic_phase03b_analysis import (
    calibration_fit_diagnostic, calibration_partition_feasibility,
    disagreement, score_profile, select_model)


def test_calibration_requires_group_and_class_support():
    result = calibration_partition_feasibility({
        "monday": {"0": 10, "1": 0},
        "tuesday": {"0": 10, "1": 3},
        "wednesday": {"0": 10, "1": 4}})
    assert result["grouped_oof_supported_for_independent_calibration"] is False
    assert result["folds"][0]["held_out_has_both_classes"] is False
    assert result["folds"][1]["fit_attack_days"] == 1


def test_model_selection_primary_then_frozen_ties():
    def row(recall, ap, mcc, strict, size):
        return {"operating_points": {"fpr_at_most_0.01": {"recall": recall, "mcc": mcc},
                "fpr_at_most_0.001": {"recall": strict}},
            "metric_audit": {"independent": {"average_precision": ap}},
            "model_bytes": size}
    rows = {"a": row(.8, .9, .5, .3, 100),
        "b": row(.9, .4, .1, .1, 1000),
        "c": row(.9, .5, .1, .1, 1000),
        "d": row(.9, .5, .1, .1, 500)}
    assert select_model(rows) == "d"


def test_score_profile_and_disagreement_counts():
    y = np.array([0, 0, 1, 1])
    a = np.array([.1, .9, .9, .1])
    b = np.array([.1, .1, .9, .9])
    p = score_profile(y, a)
    assert p["brier"] == np.mean((a - y) ** 2)
    assert sum(bin_["count"] for bin_ in p["reliability_bins"]) == 4
    d = disagreement(y, a, b, .5, .5)
    assert d["joint_false_negatives"] == 0
    assert d["attacks_b_only"] == 1
    assert d["benign_a_only_false_positive"] == 1


def test_large_disagreement_cell_counts():
    y = np.r_[np.zeros(40000, dtype=np.int8), np.ones(10000, dtype=np.int8)]
    a = np.r_[np.ones(3000), np.zeros(37000), np.ones(7000), np.zeros(3000)]
    b = np.r_[np.zeros(2000), np.ones(1000), np.zeros(37000),
        np.ones(6000), np.zeros(1000), np.ones(2000), np.zeros(1000)]
    d = disagreement(y, a, b, .5, .5)
    assert d["joint_false_positives"] == 1000
    assert d["joint_false_negatives"] == 1000
    assert d["attacks_a_only"] == 1000
    assert d["attacks_b_only"] == 2000


def test_frozen_b0_b1_feature_schema_compatibility():
    root = Path(__file__).resolve().parents[2]
    contract = json.loads((root / "configs/research/cic_benchmark_v1.json").read_text())
    b0, b1 = feature_columns(contract, "B0"), feature_columns(contract, "B1")
    assert len(b0) == 18 and len(b1) == 43
    assert b1[:18] == b0
    assert len(set(b1)) == len(b1)
    assert not any(token in name.casefold() for name in b1
        for token in ("ip address", "source port", "destination port", "timestamp", "label"))


def test_model_and_operating_point_reload_parity(tmp_path):
    x = np.array([[0.], [1.], [2.], [3.], [4.], [5.]])
    y = np.array([0, 0, 0, 1, 1, 1])
    model = RandomForestClassifier(n_estimators=3, random_state=71).fit(x, y)
    score = model.predict_proba(x)[:, 1]
    point = operating_points(y, score, budgets=(.01,))[0]["fpr_at_most_0.01"]
    artifact = tmp_path / "model.joblib"
    config = tmp_path / "operating.json"
    joblib.dump(model, artifact)
    config.write_text(json.dumps({"threshold": point["threshold"],
        "equality_predicts_attack": True}))
    fresh = joblib.load(artifact).predict_proba(x)[:, 1]
    loaded = json.loads(config.read_text())
    assert np.array_equal(score, fresh)
    assert loaded["equality_predicts_attack"] is True
    assert confusion_at(y, fresh, loaded["threshold"]).tp == point["tp"]


def test_diagnostic_calibration_is_explicitly_in_sample_and_finite():
    y = np.array([0, 0, 0, 1, 1, 1], dtype=np.int8)
    score = np.array([.1, .1, .2, .7, .7, .8], dtype=np.float32)
    original = score.copy()
    result = calibration_fit_diagnostic(y, score)
    assert result["independent_calibration_evidence"] is False
    assert np.isfinite(result["results"]["isotonic_development_fit"]["brier"])
    assert np.array_equal(score, original)
