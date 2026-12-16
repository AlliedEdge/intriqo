"""Reproduce Phase 3B development diagnostics from immutable fitted artifacts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pyarrow.parquet as pq
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, precision_recall_curve, roc_auc_score
import sklearn
from scipy.stats import spearmanr

from .benchmark_operating import confusion_at, independent_ranking, measures, operating_points, save_curve
from .cic_train import _load_day, metrics
from .dataset_qualification import read_json, stream_digest, write_json


def score_profile(y: np.ndarray, score: np.ndarray) -> dict[str, Any]:
    """Fixed-width reliability bins, empirical CDF and score summaries."""
    score = np.asarray(score, dtype=np.float64)
    y = np.asarray(y, dtype=np.int8)
    edges = np.linspace(0, 1, 16)
    bins = np.minimum(np.searchsorted(edges, score, side="right") - 1, 14)
    records = []
    ece = 0.0
    prevalence = float(np.mean(y))
    reliability = 0.0
    resolution = 0.0
    for index in range(15):
        selected = bins == index
        count = int(np.sum(selected))
        mean_score = float(np.mean(score[selected])) if count else None
        attack_rate = float(np.mean(y[selected])) if count else None
        records.append({"low_inclusive": float(edges[index]),
            "high_exclusive_except_last": float(edges[index + 1]),
            "count": count, "mean_score": mean_score, "attack_rate": attack_rate})
        if count:
            weight = count / len(y)
            ece += weight * abs(mean_score - attack_rate)
            reliability += weight * (mean_score - attack_rate) ** 2
            resolution += weight * (attack_rate - prevalence) ** 2
    groups = {}
    for label, mask in (("benign", y == 0), ("attack", y == 1)):
        values = score[mask]
        groups[label] = {"count": len(values),
            "quantiles_p0_p1_p5_p25_p50_p75_p95_p99_p100":
                np.quantile(values, [0, .01, .05, .25, .5, .75, .95, .99, 1]).tolist() if len(values) else None,
            "histogram_15_equal_width": np.histogram(values, bins=edges)[0].tolist(),
            "ecdf_at_0_001_0_01_0_05_0_1_0_2_0_5_0_8_0_9_0_99":
                [float(np.mean(values <= q)) for q in (.001, .01, .05, .1, .2, .5, .8, .9, .99)] if len(values) else None}
    brier = float(np.mean((score - y) ** 2))
    return {"count": len(y), "prevalence": prevalence,
        "positive_fraction_at_0_5": float(np.mean(score >= .5)),
        "brier": brier, "ece_15_equal_width": ece,
        "reliability_bins": records, "groups": groups,
        "brier_binned_decomposition": {"reliability": reliability,
            "resolution": resolution, "uncertainty": prevalence * (1 - prevalence),
            "reconstructed": reliability - resolution + prevalence * (1 - prevalence),
            "residual_due_to_within_bin_variation": brier - (reliability - resolution + prevalence * (1 - prevalence))}}


def calibration_fit_diagnostic(y: np.ndarray, score: np.ndarray) -> dict[str, Any]:
    """Thursday-fitted calibrators: descriptive fit only, no independent validation."""
    eps = 1e-8
    clipped = np.clip(score.astype(float), eps, 1 - eps)
    logit = np.log(clipped / (1 - clipped))
    sigmoid = LogisticRegression(C=1e6, max_iter=300, solver="lbfgs")
    sigmoid.fit(logit.reshape(-1, 1), y)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1)
    # scipy interpolation in this environment produces NaNs for float32
    # isotonic thresholds; use float64 for both fit and prediction.
    iso.fit(score.astype(np.float64), y)
    results = {"raw": score_profile(y, score),
        "sigmoid_development_fit": score_profile(y, sigmoid.predict_proba(logit.reshape(-1, 1))[:, 1]),
        "isotonic_development_fit": score_profile(y, iso.predict(score.astype(np.float64)))}
    return {"status": "DEVELOPMENT_FITTED_SAME_ROWS_ONLY",
        "independent_calibration_evidence": False,
        "sigmoid_intercept": float(sigmoid.intercept_[0]),
        "sigmoid_slope": float(sigmoid.coef_[0, 0]),
        "results": {name: {"brier": data["brier"],
            "ece_15_equal_width": data["ece_15_equal_width"]} for name, data in results.items()}}


def metric_audit(y: np.ndarray, score: np.ndarray, recorded: dict[str, Any]) -> dict[str, Any]:
    reference = metrics(y, score)
    independent = independent_ranking(y, score)
    counts = measures(confusion_at(y, score, .5))
    checked = {"roc_auc": (reference["roc_auc"], independent["roc_auc"]),
        "average_precision": (reference["average_precision"], independent["average_precision"]),
        "precision": (reference["precision"], counts["precision"]),
        "recall": (reference["recall"], counts["recall"]),
        "binary_f1": (reference["binary_f1"], counts["f1"]),
        "macro_f1": (reference["macro_f1"], counts["macro_f1"]),
        "mcc": (reference["mcc"], counts["mcc"]),
        "fpr": (reference["false_positive_rate"], counts["fpr"]),
        "fnr": (reference["false_negative_rate"], counts["fnr"]),
        "brier": (reference["brier_score"], float(np.mean((score.astype(np.float64) - y) ** 2)))}
    discrepancies = {key: [a, b] for key, (a, b) in checked.items()
        if a is not None and b is not None and abs(a - b) > (1e-7 if key == "brier" else 1e-10)}
    if discrepancies:
        raise ValueError(f"metric reference mismatch: {discrepancies}")
    return {"reference": reference, "independent": independent,
        "confusion_tn_fp_fn_tp": [counts[x] for x in ("tn", "fp", "fn", "tp")],
        "recorded_ap_delta_float32_vs_original":
            independent["average_precision"] - recorded["average_precision"],
        "sklearn_ap_installed": float(average_precision_score(y, score)),
        "sklearn_roc_auc": float(roc_auc_score(y, score)),
        "status": "PASS"}


def select_model(details: dict[str, Any]) -> str:
    """Use the predeclared primary and deterministic secondary selection order."""
    def key(model_id: str) -> tuple[Any, ...]:
        d = details[model_id]
        p = d["operating_points"]["fpr_at_most_0.01"]
        strict = d["operating_points"]["fpr_at_most_0.001"]
        return (-p["recall"], -d["metric_audit"]["independent"]["average_precision"],
            -p["mcc"], -strict["recall"], d["model_bytes"], model_id)
    return min(details, key=key)


def disagreement(y: np.ndarray, a: np.ndarray, b: np.ndarray,
                 a_threshold: float, b_threshold: float) -> dict[str, Any]:
    pa, pb = a >= a_threshold, b >= b_threshold
    state = pa.astype(np.uint8) * 2 + pb.astype(np.uint8)
    cell = np.bincount(state.astype(np.int64) * 2 + y.astype(np.int64), minlength=8)
    return {"pearson_score_correlation": float(np.corrcoef(a, b)[0, 1]),
        "spearman_score_correlation": float(spearmanr(a, b).statistic),
        "prediction_disagreement_count": int(cell[2] + cell[3] + cell[4] + cell[5]),
        "joint_false_positives": int(cell[6]),
        "joint_false_negatives": int(cell[1]),
        "attacks_a_only": int(cell[5]),
        "attacks_b_only": int(cell[3]),
        "benign_a_only_false_positive": int(cell[4]),
        "benign_b_only_false_positive": int(cell[2])}


def calibration_partition_feasibility(class_counts: dict[str, dict[str, int]]) -> dict[str, Any]:
    """Require two-class support in every held-out day and two attack fit days."""
    days = tuple(class_counts)
    folds = []
    for held_out in days:
        training = [day for day in days if day != held_out]
        valid_two_class = all(class_counts[held_out][str(label)] > 0 for label in (0, 1))
        fit_attack_days = sum(class_counts[day]["1"] > 0 for day in training)
        folds.append({"held_out": held_out, "fit_days": training,
            "held_out_has_both_classes": valid_two_class,
            "fit_attack_days": fit_attack_days,
            "suitable": valid_two_class and fit_attack_days >= 2})
    return {"day_class_counts": class_counts, "folds": folds,
        "grouped_oof_supported_for_independent_calibration": all(f["suitable"] for f in folds)}


def library_ap_regression_receipt() -> dict[str, Any]:
    fixtures = []
    for count in (32767, 32768, 32769):
        truth = np.arange(count, dtype=np.int64) % 2
        score32 = np.linspace(.001, .999, count, dtype=np.float32)
        score64 = score32.astype(np.float64)
        precision, recall, thresholds = precision_recall_curve(truth, score32)
        at_half = int(np.searchsorted(thresholds, .5, side="left"))
        fixtures.append({"rows": count, "distinct_scores": int(len(np.unique(score32))),
            "float32_sklearn_ap": float(average_precision_score(truth, score32)),
            "float64_sklearn_ap": float(average_precision_score(truth, score64)),
            "float32_independent_ap": independent_ranking(truth, score32)["average_precision"],
            "equal_weight_sklearn_ap": float(average_precision_score(truth, score32,
                sample_weight=np.ones(count))),
            "reversed_order_sklearn_ap": float(average_precision_score(truth[::-1], score32[::-1])),
            "sklearn_curve_precision_near_0_5": float(precision[at_half]),
            "direct_precision_near_0_5": measures(confusion_at(truth, score32,
                float(thresholds[at_half])))["precision"]})
    return {"sklearn_version": sklearn.__version__, "synthetic_fixtures": fixtures,
        "interpretation": "installed precision-recall/AP changes at 32768 distinct scores; independent tie-aware AP remains stable"}


def _predictions(path: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    table = pq.read_table(path, columns=["observation_id", "truth", "raw_attack_probability", "prediction_at_0_5"])
    truth = table["truth"].to_numpy(zero_copy_only=False).astype(np.int8)
    score = table["raw_attack_probability"].to_numpy(zero_copy_only=False).astype(np.float32)
    predicted = table["prediction_at_0_5"].to_numpy(zero_copy_only=False)
    if not np.array_equal(predicted, (score >= .5).astype(np.int8)):
        raise ValueError("stored 0.5 prediction disagrees with stored score")
    return truth, score, table["observation_id"].to_pylist()


def run(prepared: Path, baselines: Path, candidates: Path, output: Path) -> dict[str, Any]:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    model_dirs = {"baseline_" + key: baselines / key for key in ("logistic", "random_forest", "xgboost")}
    model_dirs.update({p.name: p for p in candidates.iterdir() if (p / "candidate_manifest.json").exists()})
    if len(model_dirs) != 9:
        raise ValueError(f"expected three baselines and six candidates, got {list(model_dirs)}")
    labels = pq.read_table(prepared / "thursday" / "labels.parquet",
        columns=["observation_id", "binary_target", "source_label", "attempted_category"])
    label_ids = labels["observation_id"].to_pylist()
    truth = labels["binary_target"].to_numpy(zero_copy_only=False).astype(np.int8)
    subtypes = np.asarray(labels["source_label"].to_pylist())
    categories = np.asarray(labels["attempted_category"].to_pylist())
    families = np.asarray([str(label).split(" - ", 1)[0] for label in subtypes])
    day_counts = {}
    train_subtypes: set[str] = set()
    for day in ("monday", "tuesday", "wednesday"):
        day_table = pq.read_table(prepared / day / "labels.parquet",
            columns=["binary_target", "source_label"])
        day_labels = day_table["binary_target"].to_numpy(zero_copy_only=False)
        train_subtypes.update(day_table["source_label"].unique().to_pylist())
        day_counts[day] = {str(label): int(np.count_nonzero(day_labels == label)) for label in (0, 1)}
    report: dict[str, Any] = {"status": "RESEARCH_BENCHMARK_ONLY",
        "validation_day": "thursday", "models": {},
        "calibration_fold_feasibility": calibration_partition_feasibility(day_counts),
        "library_ap_regression_receipt": library_ap_regression_receipt()}
    scores = {}
    for model_id, directory in model_dirs.items():
        manifest = read_json(directory / ("artifact_manifest.json" if model_id.startswith("baseline_") else "candidate_manifest.json"))
        y, score, ids = _predictions(directory / "validation_predictions.parquet")
        if np.min(score) < 0 or np.max(score) > 1 or not np.isfinite(score).all():
            raise ValueError(f"invalid saved score: {model_id}, {np.min(score)}, {np.max(score)}")
        if ids != label_ids or not np.array_equal(y, truth):
            raise ValueError(f"identity or truth mismatch: {model_id}")
        scores[model_id] = score.copy()
        recorded = manifest["validation_metrics"] if model_id.startswith("baseline_") else manifest["validation_metrics_at_0_5"]
        try:
            audit = metric_audit(y, score, recorded)
        except Exception as exc:
            raise ValueError(f"audit failed for {model_id}; score range {np.min(score)}..{np.max(score)}") from exc
        points, curve = operating_points(y, score)
        model_output = output / model_id
        model_output.mkdir()
        save_curve(str(model_output / "threshold_curve.parquet"), curve)
        details = {"manifest_sha256": stream_digest(directory / ("artifact_manifest.json" if model_id.startswith("baseline_") else "candidate_manifest.json"), "sha256"),
            "model_sha256": manifest["artifact_sha256"],
            "model_bytes": manifest.get("model_bytes", manifest.get("artifact_bytes")),
            "feature_family": "B0" if model_id.startswith("baseline_") else manifest["feature_family"],
            "metric_audit": audit, "operating_points": points,
            "validation_score_profile": score_profile(y, score),
            "subtypes": {}, "attack_families": {}, "attack_categories": {},
            "curve_sha256": stream_digest(model_output / "threshold_curve.parquet", "sha256")}
        if not model_id.startswith("baseline_"):
            original_points = manifest["development_operating_points"]
            details["candidate_manifest_point_correction"] = {}
            for point_name, actual in points.items():
                previous = original_points[point_name]
                deltas = {name: {"original": previous[name], "corrected": actual[name]}
                    for name in ("tp", "fp", "fn", "tn", "precision", "recall", "fpr", "f1", "mcc")
                    if previous.get(name) != actual.get(name)}
                if deltas:
                    details["candidate_manifest_point_correction"][point_name] = deltas
        for category_name, source in (("subtypes", subtypes),
                                      ("attack_families", families),
                                      ("attack_categories", categories)):
            for label in np.unique(source):
                mask = source == label
                if not np.any(mask):
                    continue
                if len(score[mask]) != int(np.sum(mask)):
                    raise RuntimeError(f"mask changed: {model_id}, {category_name}, {label}, {np.sum(mask)}, {len(score[mask])}")
                at_point = points["fpr_at_most_0.01"]["threshold"]
                score_median = float(np.quantile(score[mask], .5))
                attack_mask = np.logical_and(mask, y == 1)
                details[category_name][str(label)] = {"rows": int(np.sum(mask)),
                    "attacks": int(np.sum(y[mask])),
                    "subtype_seen_in_training": str(label) in train_subtypes if category_name == "subtypes" else None,
                    "recall_at_0_5": float(np.mean(score[attack_mask] >= .5)) if np.any(attack_mask) else None,
                    "recall_at_selected_1pct_fpr_threshold":
                        float(np.mean(score[attack_mask] >= at_point)) if np.any(attack_mask) else None,
                    "score_median": score_median}
        if model_id in ("baseline_random_forest", "baseline_xgboost", "baseline_logistic"):
            details["calibration_diagnostic"] = calibration_fit_diagnostic(y, score)
        write_json(model_output / "diagnostic.json", details)
        report["models"][model_id] = details
    # Existing baseline models only: per-day train scores are in-sample, while
    # Thursday was used for model development and XGBoost early stopping.
    for model_id in ("baseline_logistic", "baseline_random_forest", "baseline_xgboost"):
        if len(np.unique(scores[model_id])) < 10:
            raise ValueError(f"stored score mutated before reload: {model_id}")
    for model_id in ("baseline_logistic", "baseline_random_forest", "baseline_xgboost"):
        directory = model_dirs[model_id]
        manifest = read_json(directory / "artifact_manifest.json")
        model = joblib.load(directory / "model.joblib")
        features = tuple(manifest["feature_names"])
        x_val, y_val, ids = _load_day(prepared / "thursday", features, None)
        if ids != label_ids or not np.array_equal(y_val, truth):
            raise ValueError("fresh validation identity mismatch")
        fresh = model.predict_proba(x_val)[:, 1].astype(np.float32)
        equal = bool(np.array_equal(fresh, scores[model_id]))
        delta = np.subtract(fresh, scores[model_id], out=np.empty_like(fresh))
        maximum_delta = float(np.max(np.abs(delta)))
        fresh_rank = independent_ranking(y_val, fresh)
        if not equal:
            raise ValueError(f"fresh baseline scores differ: {model_id}; max delta {maximum_delta}")
        if abs(fresh_rank["average_precision"] - report["models"][model_id]["metric_audit"]["independent"]["average_precision"]) > 1e-10:
            raise ValueError(f"fresh baseline rank differs: {model_id}: {fresh_rank}, expected {report['models'][model_id]['metric_audit']['independent']}, unique={len(np.unique(fresh))}, quantiles={np.quantile(fresh,[0,.5,1])}, y={np.unique(y_val,return_counts=True)}")
        report["models"][model_id]["fresh_validation_comparison"] = {
            "max_absolute_score_delta": maximum_delta,
            "equal_float32_scores": equal,
            "fresh_independent_ranking": fresh_rank}
        del x_val
        per_day = {}
        for day in ("monday", "tuesday", "wednesday"):
            x_day, y_day, _ = _load_day(prepared / day, features, None)
            s_day = model.predict_proba(x_day)[:, 1].astype(np.float32)
            per_day[day] = {"status": "IN_SAMPLE_TRAINING_PREDICTIONS",
                "profile": score_profile(y_day, s_day),
                "ranking": independent_ranking(y_day, s_day)}
            del x_day, y_day, s_day
        report["models"][model_id]["training_day_score_profiles"] = per_day
        write_json(output / model_id / "diagnostic.json", report["models"][model_id])
        del model
    pairs = (("baseline_random_forest", "baseline_xgboost"),
        ("rf200_b0", "xgb300_b0"), ("rf200_b1", "xgb300_b1"))
    pairs = (*pairs, ("rf200_b0", "xgb300_b1"))
    report["ensemble_disagreement"] = {}
    for a_id, b_id in pairs:
        by_budget = {}
        for budget in (.001, .005, .01, .02):
            name = f"fpr_at_most_{budget:g}"
            a_threshold = report["models"][a_id]["operating_points"][name]["threshold"]
            b_threshold = report["models"][b_id]["operating_points"][name]["threshold"]
            by_budget[name] = disagreement(truth, scores[a_id], scores[b_id],
                a_threshold, b_threshold)
        report["ensemble_disagreement"][f"{a_id}__{b_id}"] = by_budget
    winner = select_model(report["models"])
    chosen = report["models"][winner]["operating_points"]["fpr_at_most_0.01"]
    winning_dir = model_dirs[winner]
    winning_manifest = read_json(winning_dir / ("artifact_manifest.json" if winner.startswith("baseline_") else "candidate_manifest.json"))
    x_win, y_win, ids_win = _load_day(prepared / "thursday", tuple(winning_manifest["feature_names"]), None)
    reloaded = joblib.load(winning_dir / "model.joblib")
    reloaded_score = reloaded.predict_proba(x_win)[:, 1].astype(np.float32)
    saved_score = scores[winner]
    if ids_win != label_ids or not np.array_equal(y_win, truth) or not np.array_equal(reloaded_score, saved_score):
        raise ValueError("selected fitted model full validation reload parity failed")
    if measures(confusion_at(y_win, reloaded_score, chosen["threshold"]))["tp"] != chosen["tp"]:
        raise ValueError("selected operating point reload parity failed")
    selection = {"status": "DEVELOPMENT_SELECTED_RESEARCH_BENCHMARK_ONLY",
        "model_id": winner, "model_artifact": str(winning_dir / "model.joblib"),
        "artifact_sha256": winning_manifest["artifact_sha256"],
        "frozen_candidate_sha256": (winning_manifest.get("frozen_candidate_sha256")
            if not winner.startswith("baseline_") else None),
        "feature_contract": winning_manifest["feature_contract"],
        "feature_names": winning_manifest["feature_names"],
        "label_mapping": winning_manifest["label_mapping"],
        "threshold": chosen["threshold"], "equality_predicts_attack": True,
        "development_operating_metrics": chosen,
        "reload_full_validation_prediction_parity": "PASS",
        "sealed_test_evaluation": "NOT_ACCESSED"}
    write_json(output / "selected_model_and_threshold.json", selection)
    report["selection"] = selection
    write_json(output / "analysis.json", report)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", required=True, type=Path)
    parser.add_argument("--baselines", required=True, type=Path)
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    run(args.prepared, args.baselines, args.candidates, args.output)


if __name__ == "__main__":
    main()
