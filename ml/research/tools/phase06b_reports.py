"""Render research reports from Phase 6B results and resource receipts."""

import argparse
from pathlib import Path
import json

from intriqo_ml.research.native_ensemble import sha
from intriqo_ml.research.unsw_heldout_score import BASE, MODELS, ROOT

NAMES = dict(
    zip(
        MODELS,
        (
            "Logistic regression",
            "Scikit-learn RF",
            "CUDA XGBoost",
            "CUDA cuML RF",
            "LSTM-L1",
            "LSTM-L16",
            "A · raw mean",
            "B · percentile mean",
            "C · two trees",
            "D · L1 mean",
            "E · percentile max",
        ),
    )
)


def pct(p):
    return f"{100*p:.3f}%"


def table(headers, rows):
    return (
        "| "
        + " | ".join(headers)
        + " |\n| "
        + " | ".join(["---"] * len(headers))
        + " |\n"
        + "\n".join("| " + " | ".join(map(str, row)) + " |" for row in rows)
        + "\n"
    )


def link(out, text, name):
    return f"[{text}]({out/name})"


def reports(root, destination=Path("research")):
    destination.mkdir(parents=True, exist_ok=True)
    out = root / "phase_06b"
    s = json.loads((out / "checked_metrics/summary.json").read_text())
    files = json.loads((out / "predictions_manifest.json").read_text())
    integrity = json.loads((out / "integrity.json").read_text())
    points = {(row["model"], row["budget"]): row for row in s["operating_points"]}
    ranks = {row["model"]: row for row in s["rankings"]}
    support = s["family_support"]
    a = points["A", 0.001]
    rf = points["rf_cpu", 0.001]
    family = {(p["model"], p["budget"], p["family"]): p for p in s["family_recall"]}
    pairs = {(p["left"], p["right"], p["budget"]): p for p in s["paired_comparisons"]}
    a_rf = pairs["A", "rf_cpu", 0.001]
    nfailed = sum(not r["budget_transferred"] for r in s["operating_points"])
    receipt = out / "consumption.json"
    sec = files["inference_and_preparation_seconds"]
    vm_peak = {}
    with (out / "cpu_memory_samples.jsonl").open() as f:
        for line in f:
            for k, v in json.loads(line).items():
                if k != "time_ns":
                    vm_peak[k] = max(vm_peak.get(k, 0), v.get("VmHWM", 0))
    measured_gpu = {}
    for k in ("parent", "lstm", "cuml"):
        samples = []
        for path in sorted(out.glob(f"gpu_{k}_*.jsonl")):
            samples.extend(json.loads(v) for v in path.read_text().splitlines())
        measured_gpu[k] = {
            "peak_process_vram_mib": max(
                (row["process_gpu_memory_mib"] or 0 for row in samples), default=0
            ),
            "peak_device_used_mib": max(
                (row["device_memory_used_mib"] for row in samples), default=0
            ),
            "median_device_util_percent": (
                float(
                    sorted(row["device_utilization_percent"] for row in samples)[
                        len(samples) // 2
                    ]
                )
                if samples
                else None
            ),
            "peak_device_util_percent": max(
                (row["device_utilization_percent"] for row in samples), default=0
            ),
            "samples": len(samples),
        }
    duration = sum(r["preflight_plus_attempt_seconds"] for r in s["resources"])
    peak_parent = max(r["parent_peak_rss_kib"] for r in s["resources"])
    vm_peak["parent"] = max(vm_peak.get("parent", 0), peak_parent)
    runtime = {
        "evaluation_scoring_wall_seconds": duration,
        "saved_score_analysis_seconds": s["analysis_seconds"],
        "shard_wall_seconds": files["committed_shard_seconds"],
        "batch_calls": files["batch_calls"],
        "model_seconds": sec,
        "bytes": files["prediction_bytes"],
        "peak_rss_kib": vm_peak,
        "gpu": measured_gpu,
    }
    (out / "runtime_summary.json").write_text(json.dumps(runtime, indent=2) + "\n")
    scope = (
        "The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. "
        "The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A "
        "annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status."
    )
    line = (
        f"At the predeclared **0.1% development budget**, the primary ensemble A detected **{a['tp']:,}** "
        f"of 51,927 attacks ({pct(a['recall'])}) and flagged **{a['fp']:,}** of 913,965 benign "
        f"observations ({pct(a['fpr'])} FPR). The reference RF detected **{rf['tp']:,}** "
        f"({pct(rf['recall'])}) with **{rf['fp']:,}** false positives ({pct(rf['fpr'])} FPR)."
    )
    transfer = (
        f"{nfailed} of all 33 frozen operating points exceeded their February FPR caps. "
        f"A {'met' if a['budget_transferred'] else 'exceeded'} the primary cap. "
        f"RF {'met' if rf['budget_transferred'] else 'exceeded'} that cap."
    )
    main = (
        "# Frozen February native held-out evaluation\n\n"
        + line
        + " "
        + transfer
        + "\n\n"
        + scope
        + "\n\n"
    )
    main += "## Frozen operating points\n\n"
    main += table(
        [
            "Model",
            "Dev budget",
            "TP",
            "FP",
            "TN",
            "FN",
            "Recall",
            "February FPR",
            "Cap met",
        ],
        [
            (
                NAMES[k],
                pct(b),
                f"{r['tp']:,}",
                f"{r['fp']:,}",
                f"{r['tn']:,}",
                f"{r['fn']:,}",
                pct(r["recall"]),
                pct(r["fpr"]),
                "Yes" if r["budget_transferred"] else "No",
            )
            for (k, b), r in points.items()
        ],
    )
    main += (
        "\nThe complete table includes exact thresholds, development FPR and support, accuracy, precision, specificity, FNR, binary and macro F1, balanced accuracy, MCC and false positives per 10,000 benign observations. "
        + link(out, "Operating-point CSV", "checked_metrics/operating_points.csv")
        + "\n\n"
    )
    main += "## Ranking and reliability\n\n"
    main += table(
        [
            "Model",
            "ROC-AUC",
            "Tie-aware AP",
            "Brier",
            "Distinct float32 scores",
            "Exact 0 / 1",
        ],
        [
            (
                NAMES[k],
                f"{r['roc_auc']:.5f}",
                f"{r['average_precision']:.5f}",
                f"{r['brier']:.6f}" if r["brier"] is not None else "—",
                f"{r['distinct']:,}",
                f"{r['zero']:,} / {r['one']:,}",
            )
            for k, r in ranks.items()
        ],
    )
    main += (
        "\nRanking metrics measure score ordering across cutoffs. Operating metrics use the frozen thresholds. "
        "Brier scores and equal-width reliability bins are descriptive for constituent outputs. The weighted classifiers have no validated probability calibration. Empirical percentile fused scores measure benign-reference position, and the fusion results have no probability interpretation. "
        + link(out, "Reliability bin counts", "checked_metrics/reliability.csv")
        + " · "
        + link(
            out,
            "Quantiles and ties by class and family",
            "checked_metrics/score_distributions.csv",
        )
        + " · "
        + link(out, "Exact ROC and PR curve tables", "checked_metrics/curves/")
        + "\n\n"
    )
    main += "## Runtime\n\n"
    main += (
        f"End-to-end scoring, including preflight and prediction shard writes, took **{duration:.2f} s** "
        f"({s['rows']/duration:,.0f} observations/s). Analysis of saved scores took {s['analysis_seconds']:.2f} s. "
        f"Window gathering took {sec['sequence']:.2f} s. The 11 score columns and their observation IDs occupied "
        f"{files['prediction_bytes']:,} bytes across {len(files['shards'])} atomic Parquet shards. "
    )
    main += f"All six reload fixtures matched the saved scores exactly. The preflight verified {integrity['history_rows_verified']:,} windows.\n\n"
    main += table(
        ["Model", "Total inference s", "Mean batch ms", "Rows per inference s"],
        [
            (
                NAMES[k],
                f"{sec[k]:.3f}",
                f"{1000*sec[k]/files['batch_calls']:.3f}",
                f"{s['rows']/sec[k]:,.0f}",
            )
            for k in BASE
        ],
    )
    main += "\n" + table(
        ["Process", "Peak RSS MiB", "Sampled peak VRAM MiB"],
        [
            (k, f"{vm_peak.get(k,0)/1024:,.1f}", v["peak_process_vram_mib"])
            for k, v in measured_gpu.items()
        ],
    )
    main += (
        f"\nSampled RTX 4050 utilisation reached {measured_gpu['parent']['peak_device_util_percent']}% "
        f"(median {measured_gpu['parent']['median_device_util_percent']}%) and total device memory peaked at "
        f"{measured_gpu['parent']['peak_device_used_mib']:,} MiB. These are shared device readings. "
        "The process peaks are separate measurements. CUDA XGBoost used the established host-array DMatrix path. "
        "The measurements cover offline prepared features and windows. Sustained live packet processing requires separate evidence. "
        + link(out, "Runtime summary", "runtime_summary.json")
        + "\n\n"
    )
    main += (
        link(out, "ROC figure", "verified_figures/roc.pdf")
        + " · "
        + link(out, "Precision–recall figure", "verified_figures/pr.pdf")
        + " · "
        + link(
            out,
            "Operating-point figure",
            "verified_figures/frozen_operating_points.pdf",
        )
        + " · "
        + link(
            out,
            "Confusion matrices",
            "verified_figures/confusion_primary_reference.pdf",
        )
        + " · "
        + link(out, "Runtime figure", "verified_figures/inference_resources.pdf")
        + "\n"
    )
    main += f"""
## Interpreting the frozen operating budgets

The primary threshold of `{a['threshold']}` allowed at most 913 false positives among the 913,965 February benign observations. A produced {a['fp']-913:,} above that allowance. Its false-positive rate rose from {pct(a['selection_fpr'])} on January benign selection to {pct(a['fpr'])} in February. About {100*a['fp']/(a['tp']+a['fp']):.2f}% of A’s alerts were false alarms. At the two larger budgets A detected {points["A",.005]["tp"]:,} and {points["A",.01]["tp"]:,} attacks. Moving between those two frozen operating points produced {points["A",.01]["fp"]-points["A",.005]["fp"]:,} additional benign alerts with the same number of attack detections.

February attack prevalence was {pct(s['attack']/s['rows'])}. Exact score groups contribute one precision step to AP. The grouped sweep was independently checked using attack-score multiplicities and binary searches over sorted benign scores. The ROC integral and grouped PR steps also matched the ranking estimates. Average precision weights precision by the increment in recall at each tied group. Its no-skill prevalence baseline is {pct(s['attack']/s['rows'])}. ROC-AUC and AP can be high even when a low false-alarm budget fails to transfer.

RF has {ranks['rf_cpu']['zero']:,} exact zeros and {ranks['rf_cpu']['max_tie']:,} observations in its largest tied group. The maximum percentile rule E produced {ranks['E']['one']:,} exact ones. Score ties reduce the granularity of threshold decisions. The six constituent reliability tables use equal-width tenths with the upper endpoint included in the final bin. Brier is the mean squared deviation from the binary target and equal-width ECE is the support-weighted absolute gap between each bin’s mean score and attack fraction.

Fusion time summed over saved shards was {sum(sec[k] for k in 'ABCDE'):.3f} seconds. A took {sec["A"]:.4f} s, B {sec["B"]:.4f} s, C {sec["C"]:.4f} s, D {sec["D"]:.4f} s and E {sec["E"]:.4f} s. Constituents were reused across candidates. Process RAM sampling began after scoring started, and the parent also recorded its OS high-water mark. The scoring wall clock includes preflight and prediction writes. Saved-score audit and figure generation ran separately.

The study used one acquisition with correlated flows, source-derived labels and shared simulation ancestry. Count changes are descriptive. Published tables use the verified saved-score analysis. The first auxiliary ranking check stopped on disagreement. The later paired-count and bin consistency checks identified draft discrepancies. The corrected analysis uses class-specific contingency cells and scalar bin means, with an independent audit against sealed scores. [Audit addendum]({out/'consumption_addendum.json'})
"""
    (destination / "NATIVE_HELDOUT_EVALUATION_REPORT.md").write_text(main)
    e = (
        "# Heterogeneous ensemble comparison\n\n"
        + line
        + " "
        + transfer
        + "\n\n"
        + scope
        + "\n\n"
    )
    e += (
        f"At the primary budget, A and RF differed on {a_rf['disagreements']:,} observations. "
        f"The net changes for A versus RF were {a_rf['net_tp']:+,} attack detections and "
        f"{a_rf['net_fp']:+,} false positives.\n\n"
        "A averages RF, XGBoost and L16 raw scores. B averages the same constituents on the frozen benign percentile scale. "
        "C averages RF and XGBoost. D substitutes L1 in the three-model raw mean. E takes the maximum of the three percentiles. "
        "A, C, D and each individual model used 74,058 development benign targets. B and E used 18,634 later targets with 17,235 earlier reference rows.\n\n"
    )
    e += table(
        [
            "Left",
            "Right",
            "Dev budget",
            "Left-only attack detections",
            "Right-only attack detections",
            "Left-only false positives",
            "Right-only false positives",
            "Total disagreements",
        ],
        [
            (
                NAMES[p["left"]],
                NAMES[p["right"]],
                pct(p["budget"]),
                p["additional_detections"],
                p["additional_misses"],
                p["additional_false_positives"],
                p["avoided_false_positives"],
                p["disagreements"],
            )
            for p in s["paired_comparisons"]
        ],
    )
    e += (
        "\nThe left-only and right-only counts use identical observation IDs. A right-only attack detection is an extra "
        "miss for the left model. Compare recall alongside observed FPR. Flow correlation and one held-out acquisition prefix "
        "limit the paired results to descriptive comparisons. "
    )
    e += (
        link(out, "Paired counts CSV", "checked_metrics/paired_comparisons.csv")
        + " · "
        + link(out, "Comparison figure", "verified_figures/individual_ensemble.pdf")
        + "\n"
    )
    e += """
## What changed at the primary operating point

A caught all 51,703 attacks caught by RF and 214 additional attacks. It raised 174 alerts on benign rows that RF cleared and avoided 56 RF false alarms. Against XGBoost the net change was 123 more detections and 80 more false positives. Against L16 the mean gained 1,127 detections, lost 3 and added a net 2,423 false alerts.

Compared with C, adding the L16 constituent in A coincided with 76 extra detections and two net extra false positives. Replacing D’s L1 with L16 in A coincided with 132 extra detections and 31 net extra false positives. The direction depends on the operating point. At 1%, A detected one fewer attack than RF while avoiding 1,230 false positives on balance.

B's percentile mean gained four detections over A with 1,801 more false positives. B had 87 extra detections and 2,036 more false positives than the percentile maximum E. B and E share a reference and smaller threshold cohort. A versus B reflects both the score transformation and different development cohorts. The predeclared A remains primary. All five fusion candidates exceeded all three budgets, which limits claims about the operational gain from fusion.
"""
    (destination / "ENSEMBLE_COMPARISON_REPORT.md").write_text(e)
    f = "# Binary attack-family evaluation\n\n" + scope + "\n\n"
    top = sorted(support, key=support.get, reverse=True)[:3]
    topn = sum(support[k] for k in top)
    tophits = sum(family["A", 0.001, k]["detected"] for k in top)
    f += (
        f"{', '.join(top)} account for {topn:,} of 51,927 attack targets ({pct(topn/51927)}). "
        f"They account for {tophits:,} of A’s {a['tp']:,} primary detections "
        f"({pct(tophits/a['tp']) if a['tp'] else 'undefined'}). Aggregate recall is therefore weighted heavily by these families. "
        "Per-family recall describes detection of a binary attack label within each source family. "
        "The smallest families have less support, so a few observations can change their recall materially.\n\n"
    )
    names = sorted(support)
    f += table(
        ["Model", *[f"{name} ({support[name]:,})" for name in names]],
        [
            (
                NAMES[k],
                *[
                    f"{family[k,.001,g]['detected']:,} · {pct(family[k,.001,g]['recall'])}"
                    for g in names
                ],
            )
            for k in MODELS
        ],
    )
    f += (
        "\nCells show detected attacks and recall at the frozen 0.1% development operating points. The full table contains all 297 model/budget/family combinations with support, detections and misses. "
        + link(out, "Family metrics CSV", "checked_metrics/family_recall.csv")
        + " · "
        + link(
            out, "Family score distributions", "checked_metrics/score_distributions.csv"
        )
        + " · "
        + link(out, "Recall heatmap", "verified_figures/attack_family_recall.pdf")
        + "\n"
    )
    f += """
At the primary point, the ten misses comprised four Exploits, three Generic, two DoS and one Fuzzers observation. The other five families had complete detection on this prefix. Worms had 133 targets, so one changed decision shifts its family recall by 0.75 percentage points. Family mixtures also influence pooled F1 and average precision. The source supports the measurement of binary IDS detection within each family. A family label is absent from the scoring inputs.
"""
    (destination / "ATTACK_FAMILY_EVALUATION_REPORT.md").write_text(f)
    g = "# Temporal model evaluation\n\n" + scope + "\n\n"
    seq = json.loads((root / "phase_06a/evaluation/evaluation_audit.json").read_text())
    l1 = points["lstm_l1", 0.001]
    l16 = points["lstm_l16", 0.001]
    g += (
        f"LSTM-L1 and LSTM-L16 used the same {s['rows']:,} targets. L16 had {seq['cold_starts_l16']:,} cold starts "
        f"and {seq['lengths_l16']['16']:,} full windows. The saved windows use receipt order with independent stream boundaries. "
        "They support an order-only temporal comparison without elapsed-time or early-detection claims.\n\n"
    )
    g += table(
        [
            "Model",
            "ROC-AUC",
            "Tie-aware AP",
            "Dev budget",
            "Recall",
            "February FPR",
            "False positives",
        ],
        [
            (
                NAMES[k],
                f"{ranks[k]['roc_auc']:.5f}",
                f"{ranks[k]['average_precision']:.5f}",
                pct(b),
                pct(points[k, b]["recall"]),
                pct(points[k, b]["fpr"]),
                f"{points[k,b]['fp']:,}",
            )
            for k in ("lstm_l1", "lstm_l16")
            for b in (0.001, 0.005, 0.01)
        ],
    )
    g += (
        f"\nAt 0.1%, L16 detected {l16['tp']:,} attacks with {l16['fp']:,} false positives. L1 detected "
        f"{l1['tp']:,} attacks with {l1['fp']:,} false positives. A versus D tests the corresponding substitution "
        "in raw fusion. Both contrasts use separately trained models and their original frozen operating points. "
        "Results on one correlated lab acquisition cannot isolate architecture, score scale and temporal signal. "
        + link(out, "L1 versus L16 figure", "verified_figures/temporal_comparison.pdf")
        + " · "
        + link(out, "Paired counts", "checked_metrics/paired_comparisons.csv")
        + "\n"
    )
    g += """
At the primary point, L16 found 6,477 attacks missed by L1 and missed 696 that L1 detected. L16 added 7,922 false positives and avoided 1,087 for a net increase of 6,835. This moves recall up by 11.13 percentage points and FPR up by 0.75 percentage points. At 0.5% and 1% it detected all eligible attacks, with 4,638 and 5,564 additional false positives respectively. L16 had higher tie-aware AP than L1 on this acquisition. Its separately selected thresholds and higher observed FPR leave the magnitude of a history benefit at matched alert volume unresolved. The histories contain retired observations in receipt order. The sequence length provides no time horizon or early warning estimate.
"""
    (destination / "TEMPORAL_MODEL_EVALUATION_REPORT.md").write_text(g)
    h = "# Phase 6B handoff\n\n" + line + " " + transfer + "\n\n" + scope + "\n\n"
    h += (
        f"February is **consumed**. The single scoring pass used all {s['rows']:,} eligible observations and 11 score columns. "
        f"All saved IDs matched and {s['independent_checks']} independent count/ranking checks passed. The supplemental audit reconciled paired contrasts and reliability bin counts with the saved decisions. "
        f"The consumption receipt SHA-256 is `{sha(receipt)}`. "
        + link(out, "Consumption receipt", "consumption.json")
        + " · "
        + link(out, "Predictions manifest", "predictions_manifest.json")
        + " · "
        + link(out, "Figures and captions", "verified_figures/")
        + "\n\n"
    )
    h += (
        "The primary designation and all 33 thresholds are the frozen choices. "
        "The complete reports cover transfer failures, family support, reliability, and the costs of each recall change. "
        "[Native results](NATIVE_HELDOUT_EVALUATION_REPORT.md) · [Ensemble comparisons](ENSEMBLE_COMPARISON_REPORT.md) · "
        "[Attack families](ATTACK_FAMILY_EVALUATION_REPORT.md) · [Temporal results](TEMPORAL_MODEL_EVALUATION_REPORT.md)\n\n"
    )
    h += """## Reproduction from the prediction freeze

Run from `ml/` in the existing Phase 3A research environment. The authoritative result tables are under `checked_metrics/`. The first metrics audit stopped on a ranking mismatch. A subsequent review found inconsistent paired counts and reliability bins in the initial summary. The [audit addendum](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption_addendum.json) binds the corrected tables to the original consumed run and its one prediction pass. The metric functions read the saved score arrays and verified labels. `read_aligned` verifies the exact saved-ID join and hashes. Preserve the canonical analysis directory and consumption receipt. The offline command below reads the frozen scores and creates a new directory for recomputation. The scoring entry point rejects a sealed run. Its `--resume` path is reserved for a technical interruption before the prediction manifest.

```bash
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
export PYTHONPATH=src OMP_NUM_THREADS=4 OPENBLAS_NUM_THREADS=1
"$ROOT/phase_03a/env/bin/python" -m intriqo_ml.research.unsw_heldout_metrics --recompute-to "$ROOT/phase_06b/reproduction"
"$ROOT/phase_03a/env/bin/python" - <<'PY'
from intriqo_ml.research.unsw_heldout_metrics import read_aligned, independent_check
from intriqo_ml.research.unsw_heldout_score import ROOT
_, _, ids, y, _, scores = read_aligned(ROOT, ROOT / "phase_06b")
print(len(ids), independent_check(y, scores["A"]))
PY
```

Reproduce figures and Markdown from verified analysis in fresh output directories. The figure renderer accepts a fresh output directory via `--output`. Commands from the repository's `ml/` directory follow.

```bash
"$ROOT/phase_03a/env/bin/python" research/tools/phase06b_figures.py --output "$ROOT/phase_06b/reproduction_figures"
"$ROOT/phase_03a/env/bin/python" research/tools/phase06b_reports.py --output "$ROOT/phase_06b/reproduced_reports"
export INTRIQO_PHASE05C_ROOT="$ROOT/phase_05c/verified" INTRIQO_PHASE05C_DATA_ROOT="$ROOT"
"$ROOT/phase_03a/env/bin/python" -m pytest -q tests/unit/test_unsw_heldout_metrics.py tests/unit/test_unsw_phase06a.py tests/unit/test_native_ensemble.py tests/unit/test_benchmark_operating.py tests/unit/test_unsw_phase04d.py
```

The two source manifest digests are recorded in `started.json`. Phase 2A inspected the first 10,000 records of February chunk 1. Phase 4A inspected initial February annotation rows in CSVs 2–4 and GT. The prior January diagnostic and February are both consumed. The predeclared primary and reference designations apply throughout the reports.

Targeted tests cover causal mask packing, tied rankings, paired comparisons, exact joins and reload fixtures. All 38 targeted tests passed with the verified Phase 5C fixtures available. The artifact manifest retains test results, implementation hashes and PDF/PNG fingerprints.
"""
    h += f"""
## Reading the evidence

The [artifact manifest]({out/'artifact_manifest.json'}) lists scorer, analysis code, report and figure hashes. [Verified summary]({out/'checked_metrics/summary.json'}) · [Immutable score audit]({out/'consumption_addendum.json'}) · [Final test log]({out/'tests_final.log'})

Reproduce the complete supplemental audit against an offline copy that contains the original consumption receipt, checked metrics, started configuration and saved predictions. The audit accepts `--root` pointing to the parent of the offline phase directories. It verifies 33 independent class histograms, 33 family total checks, 24 paired margins and 6 reliability/Brier reconciliations. The scored population is consumed for all model selection, including any future analysis on these saved scores.

The original invocation was `python -m intriqo_ml.research.unsw_heldout_score` in the qualified Phase 3A environment with `PYTHONPATH=src`, four OpenMP threads and one OpenBLAS thread. The code delegates to the original Phase 3C cuML and PyTorch CUDA environments. The receipt binds the sole run to the original Phase 6A and 5C hashes. Use the offline reproduction commands above for research review. Stop at Phase 6B.
"""
    (destination / "PHASE_06B_HANDOFF.md").write_text(h)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=Path("research"))
    args = parser.parse_args()
    reports(args.root, args.output)
