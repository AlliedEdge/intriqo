"""Phase 4D benign selection and diagnostic access contracts."""

import json
from pathlib import Path

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from intriqo_ml.research.unsw_benign_threshold import select_benign_thresholds
from intriqo_ml.research.unsw_native_evaluate_v3 import diagnostic_measures
from intriqo_ml.research.unsw_native_fit import _load
from intriqo_ml.research.unsw_native_fit_v3 import fit, load_model, model_for, scores
from intriqo_ml.research.dataset_qualification import stream_digest


def test_tied_scores_never_split_and_exact_cap():
    values = np.array([.9]*2 + [.8]*4 + [.7]*994, dtype=np.float32)
    result = select_benign_thresholds(values, (.001, .005, .01))
    assert [result[k]["false_positives"] for k in ("0.001", "0.005", "0.01")] == [0, 2, 6]
    for point in result.values():
        threshold = np.float32(point["threshold"])
        assert np.count_nonzero(values >= threshold) == point["false_positives"]
        assert point["false_positives"] <= point["maximum_false_positives"]
        assert threshold == np.nextafter(np.float32(point["excluded_boundary_score"]), np.float32(np.inf))
    assert result["0.001"]["no_positive_sentinel"]


def test_zero_positive_diagnostic_marks_attack_metrics_undefined():
    result = diagnostic_measures(np.zeros(3, dtype=np.int32),
        np.array([.1, .5, .9], dtype=np.float32), float(np.float32(.5)))
    assert result["fp"] == 2 and result["tn"] == 1
    assert result["fpr"] == 2/3
    assert result["recall"] is None and result["f1"] is None
    assert result["precision"] is None and result["balanced_accuracy"] is None
    assert result["brier_score"] > 0


def test_training_path_isolated_from_diagnostic_and_phase04c_gate_immutable(tmp_path: Path):
    source = Path(fit.__code__.co_filename).read_text()
    assert "development_diagnostic" not in source and "diagnostic.parquet" not in source
    gate = Path("/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04c/class_support_gate.json")
    protocol = json.loads(Path("research/manifests/phase_04d_native_protocol_v3.json").read_text())
    assert protocol["historical_phase04c_decision"].startswith("BLOCKED_")
    assert protocol["formal_corpus_admission"] == "BLOCKED"
    assert protocol["phase04c_gate_sha256"] == "cd01a4b4a35ae7c87e42bc0336fa16dd482a1b219fa2f7cf633191888f4a0d6f"
    if gate.exists():
        assert stream_digest(gate, "sha256") == protocol["phase04c_gate_sha256"]


def test_feature_shape_and_score_dtype_enforced():
    class BadModel:
        def predict_proba(self, x): return np.ones((len(x), 1), dtype=np.float32)
    with pytest.raises(ValueError, match="shape"):
        scores(BadModel(), np.ones((2, 19), dtype=np.float32))
    with pytest.raises(ValueError, match="float32"):
        select_benign_thresholds(np.array([.1], dtype=np.float64))


def test_ordered_feature_schema_enforced(tmp_path: Path):
    table = pa.table({"observation_id": ["a"], "b": [1.0], "a": [2.0],
        "binary_target": [0], "attack_family": [None]})
    path = tmp_path / "matrix.parquet"
    pq.write_table(table, path)
    with pytest.raises(ValueError, match="feature order"):
        _load(path, ("a", "b"))


def test_saved_estimator_and_threshold_receipt_round_trip(tmp_path: Path):
    import joblib
    x = np.array([[0, 1], [1, 0], [2, 1], [3, 0], [4, 1], [5, 0]], dtype=np.float32)
    y = np.array([0, 0, 0, 1, 1, 1], dtype=np.int32)
    config = {"C": 1.0, "class_weight": "balanced", "solver": "lbfgs",
        "max_iter": 500, "random_state": 41}
    model = model_for("lr_cpu", config)
    model.fit(x, y)
    before = scores(model, x)
    artifact = tmp_path / "model.joblib"
    joblib.dump(model, artifact)
    after = scores(load_model("lr_cpu", artifact), x)
    assert np.array_equal(before, after)
    selection = np.array([.1, .2, .2, .9], dtype=np.float32)
    point = select_benign_thresholds(selection, (.25,))["0.25"]
    receipt = tmp_path / "threshold.json"
    receipt.write_text(json.dumps(point))
    pq.write_table(pa.table({"score": selection}), tmp_path / "scores.parquet")
    reloaded = pq.read_table(tmp_path / "scores.parquet")["score"].to_numpy()
    restored = json.loads(receipt.read_text())
    assert reloaded.dtype == np.float32
    assert np.count_nonzero(reloaded >= np.float32(restored["threshold"])) == restored["false_positives"] == 1
