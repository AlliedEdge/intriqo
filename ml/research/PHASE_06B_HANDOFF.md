# Phase 6B handoff

At the predeclared **0.1% development budget**, the primary ensemble A detected **51,917** of 51,927 attacks (99.981%) and flagged **24,167** of 913,965 benign observations (2.644% FPR). The reference RF detected **51,703** (99.569%) with **24,049** false positives (2.631% FPR). 33 of all 33 frozen operating points exceeded their February FPR caps. A exceeded the primary cap. RF exceeded that cap.

The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status.

February is **consumed**. The single scoring pass used all 965,892 eligible observations and 11 score columns. All saved IDs matched and 55 independent count/ranking checks passed. The supplemental audit reconciled paired contrasts and reliability bin counts with the saved decisions. The consumption receipt SHA-256 is `dde534f77d69fddc6e8d33826558693c9f22770a8a0772fd890acd1167fe9f04`. [Consumption receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption.json) · [Predictions manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/predictions_manifest.json) · [Figures and captions](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures)

The primary designation and all 33 thresholds are the frozen choices. The complete reports cover transfer failures, family support, reliability, and the costs of each recall change. [Native results](NATIVE_HELDOUT_EVALUATION_REPORT.md) · [Ensemble comparisons](ENSEMBLE_COMPARISON_REPORT.md) · [Attack families](ATTACK_FAMILY_EVALUATION_REPORT.md) · [Temporal results](TEMPORAL_MODEL_EVALUATION_REPORT.md)

## Reproduction from the prediction freeze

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

## Reading the evidence

The [artifact manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/artifact_manifest.json) lists scorer, analysis code, report and figure hashes. [Verified summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/summary.json) · [Immutable score audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption_addendum.json) · [Final test log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/tests_final.log)

Reproduce the complete supplemental audit against an offline copy that contains the original consumption receipt, checked metrics, started configuration and saved predictions. The audit accepts `--root` pointing to the parent of the offline phase directories. It verifies 33 independent class histograms, 33 family total checks, 24 paired margins and 6 reliability/Brier reconciliations. The scored population is consumed for all model selection, including any future analysis on these saved scores.

The original invocation was `python -m intriqo_ml.research.unsw_heldout_score` in the qualified Phase 3A environment with `PYTHONPATH=src`, four OpenMP threads and one OpenBLAS thread. The code delegates to the original Phase 3C cuML and PyTorch CUDA environments. The receipt binds the sole run to the original Phase 6A and 5C hashes. Use the offline reproduction commands above for research review. Stop at Phase 6B.
