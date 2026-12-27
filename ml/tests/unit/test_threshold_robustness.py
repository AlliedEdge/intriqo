import json

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from intriqo_ml.research import threshold_robustness as h
from research.tools.phase06d_fixture import build


@pytest.fixture
def fixture(tmp_path):
    return build(tmp_path / "fixture")


def read(path):
    return json.loads(path.read_text())


def replace(path, value):
    path.unlink()
    h.publish(path, value)


def args_for(root, role):
    plan, lock, bundle = (root / f"{k}.json" for k in ("plan", "model", role))
    base = [
        "--plan",
        str(plan),
        "--plan-sha256",
        h.digest(plan),
        "--model-lock",
        str(lock),
        "--model-sha256",
        h.digest(lock),
        "--artifact-root",
        str(root),
        "--scores",
        str(bundle),
        "--scores-sha256",
        h.digest(bundle),
    ]
    return base


def receipt_path(root, name):
    return root / "receipts" / h.digest(root / "plan.json") / f"{name}.json"


def test_exact_budget_respects_tie_and_sentinel():
    x = np.r_[np.ones(11), np.zeros(1989)].astype(np.float32)
    low = h.tied_thresholds(x)[50]
    higher = h.tied_thresholds(x)[100]
    assert low["cap"] == 10 and low["fp"] == 0 and low["unused"] == 10
    assert low["threshold"] > 1 and low["cutoff_above_score_ceiling"]
    assert higher["fp"] == 11 and higher["cap"] == 20
    assert (
        h.counts_at(
            np.array([0, 1]),
            np.array([low["threshold"], 1], dtype="f"),
            low["threshold"],
        )["fp"]
        == 1
    )
    assert h.slot_cap(19_999, 1) == 1


def test_tied_roc_partial_interpolation_and_ap():
    y = np.r_[np.zeros(199), np.ones(1)].astype(np.int8)
    s = np.ones(200, dtype=np.float32)
    r = h.ranking(y, s)
    assert r["average_precision"] == pytest.approx(0.005)
    assert r["partial_roc_auc"]["10"]["status"] == "INSUFFICIENT_BENIGN_RESOLUTION"
    assert r["partial_roc_auc"]["100"]["mean_tpr"] == pytest.approx(0.005)
    perfect = h.ranking(y, y.astype(np.float32))
    assert perfect["partial_roc_auc"]["100"]["mean_tpr"] == pytest.approx(1)
    assert h.ranking(y[:2], s[:2])["average_precision"] is None
    assert h.counts_at(np.array([1]), np.array([0.5]), 0.7)["fpr"] is None


def test_bootstrap_whole_independent_sites_and_rare_events():
    pairs = [(k, 40 + 3 * k) for k in range(8)]
    a = h.percentile_interval(pairs)
    assert a == h.percentile_interval(pairs)
    assert a["sites"] == 8 and a["interval"][0] < a["interval"][1]
    assert h.percentile_interval(pairs[:7])["interval"] is None
    assert (
        h.percentile_interval([(0, 100)] * 8)["status"]
        == "INSUFFICIENT_SITE_EVENT_VARIATION"
    )


@pytest.mark.parametrize(
    "key, expected",
    [
        ("site", "Shared population identity"),
        ("source_sha256", "source lineage"),
        ("lineage", "Shared population identity"),
        ("capture_interval_utc_ns", "Overlapping capture intervals"),
    ],
)
def test_rejects_cross_role_or_confounded_identity(fixture, key, expected):
    path = fixture / "plan.json"
    plan = read(path)
    dev, cal_a, cal_b = plan["groups"][:3]
    cal_b[key] = (cal_a if key == "capture_interval_utc_ns" else dev)[key]
    replace(path, plan)
    with pytest.raises(ValueError, match=expected):
        h.verify_plan(path, h.digest(path), h.digest(fixture / "model.json"))


def test_rejects_review_without_label_provenance(fixture):
    path = fixture / "plan.json"
    plan = read(path)
    row = plan["groups"][1]
    gate = fixture / row["admission"]["file"]
    receipt = read(gate)
    receipt["checks"]["label_provenance"] = False
    replace(gate, receipt)
    row["admission"]["sha256"] = h.digest(gate)
    replace(path, plan)
    with pytest.raises(ValueError, match="Unqualified acquisition"):
        h.verify_plan(path, h.digest(path), h.digest(fixture / "model.json"))


def test_duplicate_ledger_ids_are_rejected_even_with_new_hashes(fixture):
    p = fixture / "plan.json"
    plan = read(p)
    row = plan["groups"][0]
    ledger = fixture / row["ledger"]["file"]
    t = pq.read_table(ledger)
    ids = t[0].to_pylist()
    ids[1] = ids[0]
    pq.write_table(
        t.set_column(0, "observation_id", pa.array(ids, type=pa.string())), ledger
    )
    row["ledger"]["sha256"] = h.digest(ledger)
    gate = fixture / row["admission"]["file"]
    admission = read(gate)
    admission["ledger_sha256"] = row["ledger"]["sha256"]
    replace(gate, admission)
    row["admission"]["sha256"] = h.digest(gate)
    replace(p, plan)
    with pytest.raises(ValueError, match="Duplicate observation ID"):
        h.verify_plan(p, h.digest(p), h.digest(fixture / "model.json"))


def test_fit_never_opens_final_scores_and_calibration_candidates_diverge(fixture):
    missing = fixture / "final-a-labels.parquet"
    missing.unlink()
    h.main(["fit", *args_for(fixture, "calibration")])
    receipt = read(receipt_path(fixture, "policy"))
    a = receipt["points"]["A"]
    assert a["1"]["original"]["status"] == "UNAVAILABLE_ORIGINAL_BUDGET"
    assert a["1"]["pooled_benign"]["status"] == "INSUFFICIENT_SUPPORT"
    assert a["10"]["pooled_benign"]["status"] == "AVAILABLE"
    assert a["10"]["maximum_acquisition"]["status"] == "INSUFFICIENT_SUPPORT"
    c = a["50"]["maximum_acquisition"]
    assert c["threshold"] == max(v["threshold"] for v in c["local"].values())
    assert all(v["fp"] <= v["cap"] for v in c["calibration"].values())
    assert not receipt_path(fixture, "final_claim").exists()
    with pytest.raises(FileExistsError):
        h.main(["fit", *args_for(fixture, "calibration")])


def test_fit_rejects_final_manifest_as_calibration(fixture):
    with pytest.raises(ValueError, match="Invalid score manifest for calibration"):
        h.main(["fit", *args_for(fixture, "final")])


def test_fails_on_final_score_artifact_change_and_preserves_claim(fixture):
    h.main(["fit", *args_for(fixture, "calibration")])
    run = [
        "evaluate",
        *args_for(fixture, "final"),
        "--policy-sha256",
        h.digest(receipt_path(fixture, "policy")),
    ]
    p = fixture / "final-a-scores.parquet"
    p.write_bytes(p.read_bytes() + b"tampering")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        h.main(run)
    assert receipt_path(fixture, "final_claim").is_file()
    assert not receipt_path(fixture, "evaluation").exists()
    with pytest.raises(FileExistsError):
        h.main(run)


def test_evaluate_rejects_policy_hash_mismatch_before_final_claim(fixture):
    h.main(["fit", *args_for(fixture, "calibration")])
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        h.main(["evaluate", *args_for(fixture, "final"), "--policy-sha256", "9" * 64])
    assert not receipt_path(fixture, "final_claim").exists()


def test_valid_registered_evaluation_and_episode_coverage(fixture):
    h.main(["fit", *args_for(fixture, "calibration")])
    run = [
        "evaluate",
        *args_for(fixture, "final"),
        "--policy-sha256",
        h.digest(receipt_path(fixture, "policy")),
    ]
    h.main(run)
    report = read(receipt_path(fixture, "evaluation"))
    a = report["metrics"]["A"]
    assert report["mode"] == "synthetic" and len(a["decisions"]) == 5
    fp = a["decisions"]["50"]["original"]
    assert fp["counts"]["attacks"] == 57 and fp["counts"]["benign"] == 3743
    assert fp["counts"]["fp"] == sum(g["fp"] for g in fp["acquisitions"])
    assert (
        fp["episodes"]["registered"] == 6
        and fp["episodes"]["with_native_positives"] == 4
    )
    assert fp["episodes"]["attack_rows_without_episode"] == 4
    assert fp["group_uncertainty"]["fpr"]["status"] == "INSUFFICIENT_INDEPENDENT_SITES"
    assert a["decisions"]["1"]["original"]["counts"] is None
    with pytest.raises(FileExistsError):
        h.main(run)


@pytest.mark.parametrize(
    "change, error",
    [
        ("positive", "Calibration requires explicit benign targets"),
        ("reorder", "exactly follow"),
        ("fusion", "Primary fusion mismatch"),
    ],
)
def test_rejects_tampered_score_or_label_semantics_even_with_rehashed_bundle(
    fixture, change, error
):
    bundle_path = fixture / "calibration.json"
    bundle = read(bundle_path)
    e = bundle["acquisitions"][0]
    key = "scores" if change == "fusion" else "labels"
    path = fixture / e[key]["file"]
    t = pq.read_table(path)
    if change == "positive":
        y = t["target"].to_numpy().copy()
        y[0] = 1
        t = t.set_column(1, "target", pa.array(y, type=pa.int8()))
    elif change == "reorder":
        t = t.take(pa.array(np.arange(len(t) - 1, -1, -1)))
    else:
        score = t["A"].to_numpy().copy()
        score[0] = 0
        t = t.set_column(4, "A", pa.array(score, type=pa.float32()))
    pq.write_table(t, path)
    e[key]["sha256"] = h.digest(path)
    replace(bundle_path, bundle)
    with pytest.raises(ValueError, match=error):
        h.main(["fit", *args_for(fixture, "calibration")])
