"""Targeted corrected-CIC benchmark contract and artifact tests."""

from __future__ import annotations

import json
import csv
import hashlib
from zipfile import ZipFile
from pathlib import Path

import joblib
import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from intriqo_ml.research.cic_benchmark import _fingerprint, feature_columns, prepare, target
from intriqo_ml.research.cic_train import _average_precision, metrics


CONFIG = Path(__file__).parents[2] / "configs/research/cic_benchmark_v1.json"


def _config():
    return json.loads(CONFIG.read_text())


def test_feature_allowlist_excludes_identity_and_label_fields() -> None:
    config = _config()
    assert len(feature_columns(config)) == 18
    assert len(feature_columns(config, "B1")) == 43
    config["B0"].append("Src IP")
    with pytest.raises(ValueError, match="leakage"):
        feature_columns(config)


def test_explicit_binary_and_attempted_label_policy() -> None:
    config = _config()
    assert target("BENIGN", "-1", config) == (0, "ELIGIBLE")
    assert target("FTP-Patator", "-1", config) == (1, "ELIGIBLE")
    assert target("FTP-Patator - Attempted", "2", config) == (None, "ATTEMPTED_EXCLUDED")
    with pytest.raises(ValueError, match="unexpected"):
        target("new attack", "-1", config)
    with pytest.raises(ValueError, match="lacks category"):
        target("FTP-Patator - Attempted", "-1", config)


def test_label_blind_duplicate_fingerprint() -> None:
    row = ["flow", "time", "BENIGN"]
    other = ["flow", "time", "ATTACK"]
    assert _fingerprint(row, (0, 1)) == _fingerprint(other, (0, 1))
    assert _fingerprint(row, (0, 1)) != _fingerprint(["flow", "later", "BENIGN"], (0, 1))


def test_frozen_split_is_group_disjoint_and_test_sealed() -> None:
    groups = _config()["partitions"]
    assert set(groups["train"]).isdisjoint(groups["validation"])
    assert set(groups["sealed_test"]).isdisjoint([*groups["train"], *groups["validation"]])


def test_train_only_scaler_and_reload_predictions(tmp_path: Path) -> None:
    X_train = np.array([[0, 1], [1, 2], [2, 0], [3, 4]], dtype=np.float32)
    y_train = np.array([0, 0, 1, 1])
    X_val = np.array([[100, 100]], dtype=np.float32)
    estimator = make_pipeline(StandardScaler(), LogisticRegression()).fit(X_train, y_train)
    assert estimator[0].mean_.tolist() == pytest.approx(X_train.mean(axis=0).tolist())
    saved = tmp_path / "model.joblib"
    joblib.dump(estimator, saved)
    np.testing.assert_allclose(joblib.load(saved).predict_proba(X_val), estimator.predict_proba(X_val))


def test_metric_confusion_and_undefined_auc() -> None:
    result = metrics(np.array([0, 0, 1, 1]), np.array([0.1, 0.8, 0.2, 0.9]))
    assert result["confusion_matrix_tn_fp_fn_tp"] == [1, 1, 1, 1]
    assert result["roc_auc"] == pytest.approx(0.75)
    assert metrics(np.array([0, 0]), np.array([0.1, 0.2]))["roc_auc"] is None
    assert _average_precision(np.array([1, 0, 1, 0]),
        np.array([0.9, 0.8, 0.7, 0.1])) == pytest.approx((1 + 2 / 3) / 2)


def test_prepare_quarantines_cross_day_identity_and_invalid_value(tmp_path: Path) -> None:
    config = _config()
    config["partitions"] = {"train": ["monday"], "validation": ["thursday"],
        "sealed_test": ["friday"]}
    source = tmp_path / "source"
    source.mkdir()
    config["source_root"] = str(source)
    selected = ["id", "Flow ID", "Timestamp", *feature_columns(config, "B1"),
        "Label", "Attempted Category"]
    header = [*selected, *(f"unused_{i}" for i in range(91 - len(selected)))]
    config["source_header_sha256"] = hashlib.sha256(json.dumps(header,
        separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    def row(ident: str, time: str, label: str, *, bad: bool = False):
        value = {name: "1" for name in header}
        value.update({"id": ident, "Flow ID": ident, "Timestamp": time,
            "Label": label, "Attempted Category": "-1"})
        if bad:
            value[config["B0"][0]] = "inf"
        return [value[name] for name in header]
    # Exact duplicate across days differs only by source id and label.
    duplicate_train = row("shared", "same", "BENIGN")
    duplicate_val = row("shared", "same", "FTP-Patator")
    duplicate_val[0] = "different-source-row-id"
    datasets = {"monday": [duplicate_train, row("good-train", "earlier", "BENIGN"),
        row("bad", "bad", "BENIGN", bad=True)],
        "thursday": [duplicate_val, row("good-val", "later", "FTP-Patator")]}
    members = []
    archive = tmp_path / "source.zip"
    config["archive"] = str(archive)
    for day, rows in datasets.items():
        path = source / f"{day}.csv"
        with path.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(header)
            writer.writerows(rows)
        members.append({"day": day, "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    with ZipFile(archive, "w") as packed:
        for day in datasets:
            packed.write(source / f"{day}.csv", arcname=f"{day}.csv")
    verification = tmp_path / "verification.json"
    verification.write_text(json.dumps({"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "members": members}))
    config["source_verification"] = str(verification)
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config))
    result = prepare(config_path, tmp_path / "prepared")
    assert result["duplicate_scan"]["cross_day_identity_groups"] == 1
    assert result["days"]["monday"]["eligible_rows"] == 1
    assert result["days"]["thursday"]["eligible_rows"] == 1
    assert result["days"]["monday"]["exclusions"] == {
        "CONFLICTING_LABEL_DUPLICATE": 1, "NONFINITE_OR_FLOAT32_OVERFLOW": 1}
    quarantine = [json.loads(line) for line in (tmp_path / "prepared/monday/quarantine.jsonl").read_text().splitlines()]
    assert {row["source_label"] for row in quarantine} == {"BENIGN"}
    assert {row["attempted_category"] for row in quarantine} == {"-1"}
    config["source_header_sha256"] = "0" * 64
    config_path.write_text(json.dumps(config))
    with pytest.raises(ValueError, match="frozen schema"):
        prepare(config_path, tmp_path / "rejected_schema")
