# Phase 6C handoff

Phase 6C reuses the one sealed February scoring pass and the corrected Phase 6B `checked_metrics`. The February consumption receipt SHA-256 is `dde534f77d69fddc6e8d33826558693c9f22770a8a0772fd890acd1167fe9f04`. The saved predictions cover 965,892 observations across eleven models. A and RF retain their frozen designations. Phase 6C ran offline with saved scores and existing feature, sequence, provenance and alignment artefacts. [Receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption.json) · [Consumption addendum](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption_addendum.json) · [Integrity record](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/ranking/integrity.json)

| Report | Scope |
| --- | --- |
| [Distribution shift](DISTRIBUTION_SHIFT_REPORT.md) | Native predictors, score tails, ties, repeated vectors, chronological traffic, sequence lengths |
| [False positives](FALSE_POSITIVE_ANALYSIS.md) | Fixed A decisions, exposure by cohort, endpoint and source concentration, source-evidence cases |
| [Leakage and dependence](LEAKAGE_AND_DEPENDENCE_AUDIT.md) | Exact schema, preprocessing, conditional histories, overlap, native segmentation and dependence |
| [Matched FPR](MATCHED_FPR_COMPARISON.md) | Whole tied groups at six shared empirical FP caps using the consumed scores |
| [Scientific conclusions](SCIENTIFIC_CONCLUSIONS.md) | Detection gain and alert cost, operational transfer limits and the prospective validation plan |

## Admission and deviations

February remains **CONSUMED** and eligibility remains **LIMITED_EVALUATION_ONLY** for UNSW-NB15 chunks 1–26. Chunk 27 was excluded for its truncated packet body. Phase 2A inspected the first 10,000 packets of February chunk 1. Phase 4A accessed initial February rows from original CSVs 2–4 and GT while delimiting January. Phase 6A recovered a v2 receipt collection timeout with a longer drain and reused the prepared capture and accepted v1 evidence. Phase 6B's first auxiliary ranking audit failed. Preliminary paired margins and reliability bins required correction from saved scores, and the addendum binds the corrected authoritative metrics to the same prediction freeze. [Phase 6A handoff](PHASE_06A_HANDOFF.md) · [Phase 6B handoff](PHASE_06B_HANDOFF.md)

The January diagnostic remains consumed. The January grouped attack-bearing fold and formal independent-network admission gates remain **BLOCKED**. Phase 5B's earlier invalid L1 run overlapped sequence input regeneration and was discarded before the accepted fixed run on sealed arrays. Phase 5C's chronological percentile comparison uses independently reset reference and selection histories after the original overlap gate yielded no later rows. These deviations and restrictions apply to interpretation of the Phase 6C results. [Phase 5B handoff](PHASE_05B_HANDOFF.md) · [Phase 5C handoff](PHASE_05C_HANDOFF.md)

The Phase 6C design selected one-hour UTC first-packet buckets with half-open endpoints and kept partial edge hours and gaps. It defined unordered acquisition/engine-scoped endpoint pairs, prelisted packet count bins, and deterministic case selection. The first Phase 6C matched table and unreconciled draft group counts were discarded during verification. Published tables reconcile matched caps against the archived curves and the fixed group and block totals against Phase 6B. This work neither adds a scoring pass nor uses February for model or threshold selection. [Analysis design](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/design.json) · [Matched verification table](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/ranking_cross_check.csv)

## Reproduction from the repository's `ml/` directory

Run these commands in the existing research environment, with a new output directory. They join by sealed observation IDs and read the February prediction shards, qualified native tables and relevant January artifacts. The archived curves are used only to reconcile counts and rank summaries. The reproduction does not load models.

```bash
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PY="$ROOT/phase_03a/env/bin/python"
OUT="$ROOT/phase_06c_reproduction"
export PYTHONPATH=src OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=4 MPLBACKEND=Agg
mkdir "$OUT"
cp "$ROOT/phase_06c/design.json" "$OUT/design.json"
"$PY" -m intriqo_ml.research.unsw_post_evaluation --root "$ROOT" --out "$OUT"
"$PY" research/tools/phase06c_audit.py --root "$ROOT" --out "$OUT"
"$PY" research/tools/phase06c_figures.py --out "$OUT"
"$PY" -m pytest -q tests/unit/test_unsw_post_evaluation.py tests/unit/test_temporal_sequences.py tests/unit/test_unsw_heldout_metrics.py tests/unit/test_phase05b_sequences.py
```

The manifest lists SHA-256 and sizes for the analysis code, six reports, output tables, PDF and PNG figures, and the test log. Verify published output digests from `ml/` with `"$PY" research/tools/phase06c_verify.py --out "$ROOT/phase_06c"`. The verifier reconciles group and UTC block totals, family coverage, matched counts and tie budgets. Phase 6C stops at scientific analysis. The independent-validation plan remains prospective. [Artifact manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/artifact_manifest.json) · [Targeted tests](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/tests.txt)

