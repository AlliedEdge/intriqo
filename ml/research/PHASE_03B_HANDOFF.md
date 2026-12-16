# Phase 3B handoff

**State:** RESEARCH_BENCHMARK_ONLY. Phase 3B is complete. Native Intriqo corpus admission remains **BLOCKED**. There was no production inference change, deployment, commit, push, new dataset download, Friday access, or CSECICIDS2018 evaluation.

## Frozen experiment

- Prepared data: `/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-v1`.
- Unchanged Phase 3A baselines: `/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1`.
- Phase 3B outputs: `/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03b/`.
- Candidate plan: `configs/research/cic_phase03b_candidates.json`, SHA-256 `3fec8ff8b8b8bf6a9827b9b08e2b51eb20c5d95a43addd15c503410b1094bcd5`. Six predeclared full fits and two small resource smoke fits ran. All full fits use Monday–Wednesday training and Thursday development validation. Thursday was also used for XGBoost early stopping. Earlier partial analysis runs `analysis-v1` to `analysis-v14` are superseded; **`analysis-v15` is authoritative**. `artifact_index_v1.json` indexes 45 artifact files with SHA-256 and source hashes.

## Audited result

The independent metric audit and fresh baseline reloads passed. scikit-learn 1.9.0's AP/precision-recall calculation gives an erroneous 1.0 at 32,768 distinct scores in a reproducible synthetic fixture, versus independent AP near 0.5. The Phase 3A tie-aware AP correction is retained. A separate early Phase 3B direct-confusion helper produced incorrect 0.5 summaries in five candidate manifests; authoritative corrections are in `analysis-v15` under `candidate_manifest_point_correction`. Saved model probabilities and constrained threshold curves were unaffected. Do not use the original candidate manifests' 0.5 confusion values.

On Thursday, the Phase 3A RF baseline has zero attack recall at 0.5 but 97.34% recall at empirical FPR ≤1% when its threshold is selected on Thursday. The new **RF200 B0** achieves the highest predeclared primary score: **97.73% recall** at a **0.98796%** empirical FPR, threshold **0.008225029334425926**, with TP 70,276, FP 2,847, FN 1,631 and TN 285,324. Its selected file is `analysis-v15/selected_model_and_threshold.json`; model SHA-256 is `2b844af0b36c3968b0d81b07d2d8527e0f35b5c03a97c397119cde9248163a20`. Full Thursday reloaded prediction and threshold parity passed. It was **not refitted on Thursday**.

XGB300 B1 reaches 95.34% recall at the stricter 0.1% cap, but RF200 B0 leads at the frozen primary 1% cap. RF B1 degrades strongly versus matched B0; XGBoost B1 improves strongly versus B0. RF300 B0 performs worse despite a 392 second fit. XGBoost's 400-round B0 candidate stops at best iteration 0. Complete ranking, FPR, recall, precision, F1, Brier, ECE, resource and model-size comparisons are in [MODEL_OPTIMISATION_REPORT.md](MODEL_OPTIMISATION_REPORT.md); all 36 constrained points are in [OPERATING_POINT_REPORT.md](OPERATING_POINT_REPORT.md).

Thursday contains 71,767 `Infiltration - Portscan` rows among 71,907 attacks; all Thursday attack labels were absent from training. RF200 B0 detects 70,221 of that dominant subtype at its selected point but only 1/73 web brute-force rows. Aggregate recall must not be described as broad unknown-attack coverage. The Phase 3A RF and XGBoost attack scores on Thursday sit well below 0.5, while their in-sample Tuesday/Wednesday attack medians are much higher. Probability scale and day/subtype shift dominate the default-cutoff failure. Thursday-selected thresholds do not establish performance on a new day.

Grouped out-of-fold calibration is infeasible with Monday's benign-only capture and just two heterogeneous attack training days. Thursday-fitted sigmoid and isotonic diagnostics are explicitly same-row fits, with no independent reliability evidence; the selected model remains uncalibrated. At the leading RF/XGBoost pair's individual 1% points, XGBoost rescues only 51 RF misses while a naive OR would exceed 1% FPR. Learned fusion is deferred; see [ENSEMBLE_FEASIBILITY.md](ENSEMBLE_FEASIBILITY.md).

## Reproduction

From the repository root, use the existing research environment and `PYTHONPATH=src`:

```bash
export PYTHONPATH=src
PY=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python
PREP=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-v1
OUT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03b
$PY -m pytest -q tests/unit/test_benchmark_operating.py tests/unit/test_cic_phase03b_analysis.py tests/unit/test_cic_benchmark.py
$PY -m intriqo_ml.research.cic_phase03b_train --prepared "$PREP" --candidate-id rf200_b0 --output "$OUT/reproduction-rf200-b0"
$PY -m intriqo_ml.research.cic_phase03b_analysis --prepared "$PREP" --baselines /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1 --candidates "$OUT/full-v1" --output "$OUT/reproduction-analysis"
```

The training command is an **additional full fit** and should be used only for a deliberate reproduction; the six completed fits remain at `full-v1`. Every output path must be new because run directories are immutable. The analysis command only reloads already fitted models and Monday–Thursday prepared data. It must not be pointed at Friday or CSECICIDS2018. Targeted tests: **27 passed, 1 expected single-label scikit-learn warning** in 1.00 seconds.

## Remaining blockers

Thursday is a reused development population, its attacks are dominated by one subtype, and calibration lacks independent grouped support. An untouched predeclared day-level test is needed to assess the frozen model/threshold. Native admission is still BLOCKED. No ensemble training, LSTM, or production action is authorised by this phase.
