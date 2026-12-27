"""Verify the consumed analysis using signed score shards and separate class counts."""

import argparse
import math
from pathlib import Path
from collections import Counter
import numpy as np
import pyarrow.compute as pc

from intriqo_ml.research.unsw_heldout_metrics import (
    read_aligned,
    read,
    verify,
    sha,
    ROOT,
    MODELS,
)
from intriqo_ml.research.dataset_qualification import write_json


def check(root):
    out = root / "phase_06b"
    audit = out / "checked_metrics"
    receipt = read(out / "consumption.json")
    verify(out / "predictions_manifest.json", receipt["predictions_manifest_sha256"])
    verify(out / "analysis/summary.json", receipt["analysis_sha256"])
    summary = read(audit / "summary.json")
    frozen, manifest, ids, truth, families, values = read_aligned(root, out)
    if manifest["attempts"] != 1 or pc.count_distinct(ids).as_py() != len(ids):
        raise ValueError("One-pass identity assertion failed")
    operating = {
        (row["model"], row["budget"]): row for row in summary["operating_points"]
    }
    ranking = {row["model"]: row for row in summary["rankings"]}
    counts = Counter()
    for name in MODELS:
        rank = ranking[name]
        v = values[name]
        if not 0 <= rank["roc_auc"] <= 1 or not 0 <= rank["average_precision"] <= 1:
            raise ValueError("Invalid ranking")
        if rank["brier"] is not None:
            damp = math.fsum(
                (score - label) ** 2
                for score, label in zip(v.tolist(), truth.tolist(), strict=True)
            ) / len(v)
            if not math.isclose(damp, rank["brier"], abs_tol=1e-12):
                raise ValueError(f"Brier mismatch for {name}")
            rows = [r for r in summary["reliability"] if r["model"] == name and r["n"]]
            if sum(r["n"] for r in rows) != len(v):
                raise ValueError("Incorrect reliability totals")
            for row in rows:
                if not row["low"] <= row["mean_score"] <= row["high"]:
                    raise ValueError("Incorrect reliability mean")
            if (
                round(sum(r["n"] * r["observed_attack_fraction"] for r in rows))
                != 51927
            ):
                raise ValueError("Incorrect reliability attack totals")
            counts["reliability_and_brier"] += 1
        for key, point in frozen["thresholds"][name].items():
            entry = operating[name, float(key)]
            if entry["threshold"] != point["threshold"]:
                raise ValueError("Threshold changed")
            benign = np.sort(v[truth == 0])
            attacks = np.sort(v[truth == 1])
            tn, fn = [
                int(np.searchsorted(x, np.float32(point["threshold"]), side="left"))
                for x in (benign, attacks)
            ]
            fp, tp = len(benign) - tn, len(attacks) - fn
            expected = {"tp": tp, "fp": fp, "tn": tn, "fn": fn}
            if any(entry[k] != n for k, n in expected.items()):
                raise ValueError(f"Thresholded support mismatch {name} {key}")
            counts["frozen_counts"] += 1
            if bool(entry["budget_transferred"]) != (
                fp <= math.floor(float(key) * len(benign))
            ):
                raise ValueError("Budget status mismatch")
            family_rows = [
                r
                for r in summary["family_recall"]
                if r["model"] == name and r["budget"] == float(key)
            ]
            if (
                sum(row["detected"] for row in family_rows) != tp
                or sum(row["missed"] for row in family_rows) != fn
            ):
                raise ValueError("Attack supports do not reconcile")
            counts["family_totals"] += 1
    for row in summary["paired_comparisons"]:
        lhs = operating[row["left"], row["budget"]]
        rhs = operating[row["right"], row["budget"]]
        if (
            row["both_detected"] + row["additional_detections"] != lhs["tp"]
            or row["both_detected"] + row["additional_misses"] != rhs["tp"]
            or row["both_false_positive"] + row["additional_false_positives"]
            != lhs["fp"]
            or row["both_false_positive"] + row["avoided_false_positives"] != rhs["fp"]
            or sum(
                row[k]
                for k in (
                    "additional_detections",
                    "additional_misses",
                    "additional_false_positives",
                    "avoided_false_positives",
                )
            )
            != row["disagreements"]
        ):
            raise ValueError("Paired observation groups conflict")
        counts["paired_margins"] += 1
    if counts != dict(
        frozen_counts=33, paired_margins=24, reliability_and_brier=6, family_totals=33
    ):
        raise ValueError("Incomplete supplemental audit")
    write_json(
        out / "consumption_addendum.json",
        {
            "status": "CONSUMED_SAVED_SCORE_ANALYSIS_VERIFIED",
            "consumption_sha256": sha(out / "consumption.json"),
            "technical_history": [
                "The first auxiliary ranking audit failed. Direct tied positive-score ranks against sorted benign scores replaced that cross-check.",
                "An inconsistency in preliminary pair counts and reliability intervals required a saved-score analysis correction. Published values use the verified joint class and decision counts and scalar bin means.",
            ],
            "scoring_passes": manifest["attempts"],
            "sealed_ids": len(ids),
            "prediction_manifest_sha256": sha(out / "predictions_manifest.json"),
            "authoritative_metrics": "checked_metrics",
            "verified_summary_sha256": sha(audit / "summary.json"),
            "validations": dict(counts),
            "performance_driven_retries": 0,
            "model_configuration_changes": 0,
            "historical_deviations": read(root / "phase_06a/evaluation_manifest.json")[
                "deviations"
            ],
            "chunk27": "excluded for truncated packet body",
            "admission": "LIMITED_EVALUATION_ONLY",
            "independent_network_admission": "BLOCKED",
        },
    )
    print(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    check(parser.parse_args().root)
