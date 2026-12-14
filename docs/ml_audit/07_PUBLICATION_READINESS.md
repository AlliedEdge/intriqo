# Publication readiness assessment

Audit date: 2026-12-14. Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`.

## Overall assessment: NOT READY

The requested research system has not been implemented or validated. Architectural breadth does not establish novelty, causal validity or generalisation. Existing IF experiments are useful diagnostic/integration baselines; they do not validate a heterogeneous supervised ensemble.

| Area | Rating | Evidence and consequence |
|---|---|---|
| Dataset quality | NOT READY | Native corpus six benign train rows; only one benign per evaluation split; CIC representation very limited |
| Provenance | PARTIAL | Hash manifests/capture IDs/source receipts exist; not all external raw data/label chains independently verified |
| Reproducibility | PARTIAL | Fixed seeds/parameters/hash receipts and matching baseline copies; local artifacts untracked; environment not fully locked/reproduced |
| Experimental validity | NOT READY | Tiny native test; no independent deployment evaluation; poor public baseline threshold recall |
| Leakage prevention | PARTIAL | Capture-group/parent/hash/label checks and train-only preprocessing; no proven general temporal/host/session separation |
| Temporal partitioning | PARTIAL | CIC Monday/Tuesday/Wednesday grouping; no genuine sequence contract; controlled grouping not chronological proof |
| Model architecture | NOT READY | RF/XGBoost/LSTM absent; IF only |
| Ensemble justification | NOT READY | No heterogeneous ensemble or comparative ablations |
| Class imbalance | PARTIAL | Benign-only IF is deliberate; no supervised strategy/evaluation; controlled benign coverage inadequate |
| Probability calibration | NOT READY | Anomaly score and categorical confidence are not probabilities; no reliability/Brier/ECE evidence |
| Generalisation | NOT READY | No cross-dataset deployment-compatible trained comparison |
| Explainability | PARTIAL | Native measurements/model hashes and heuristic post-classification; no validated attribution/stability study |
| Ablations | NOT READY | No model/feature/sequence/fusion ablation study |
| Statistical analysis | NOT READY | No repeated seeds, confidence intervals or significance tests; correlated lab flows |
| Real-time feasibility | PARTIAL | Bounded queues, isolated worker and timing instrumentation; retirement delay and drops not an SLA |
| Deployment compatibility | PARTIAL | Native nine-feature path verified statically; strict pinning disallows new packages; loader path default defect |
| Artifact versioning | PARTIAL | Hashes/schema/version receipts; no general model promotion registry or tracked complete bundle |
| Experiment tracking | PARTIAL | Local JSON manifests; no systematic general experiment registry/search/promotion |
| Research documentation | PARTIAL | Detailed diagnostic docs exist; “test untouched” stronger than verifier path supports |
| Current full-system test health | NOT VERIFIABLE | Saved receipts present; current checkout not executed |
| Novelty | NOT VERIFIABLE | No literature-grounded hypothesis or comparative novelty demonstrated by source inspection |

## Findings that could invalidate a paper

Do not report lab perfect scores as a production detection result, compare non-equivalent public/native byte features, train on final-flow statistics for earlier prediction times, split overlapping sequences randomly, tune calibration/thresholds on test, or convert anomaly scores into probability claims. The controlled verifier reads test rows before fit; distinguish integrity validation from model-selection access in receipts. Correlated ports/scenarios and repeated feature vectors do not constitute independent samples. Report the independent unit (capture/session/host/day), not only row count.

Do not conflate raw anomaly detector performance with unvalidated heuristic attack-family labels. Do not report binary F1 as macro F1, average precision as a different PR integration measure, pipeline microbenchmark as NIC throughput, process peak RSS as model footprint, or saved run metadata as current benchmark execution.

## Required scientific gates

1. Define hypothesis, deployment target, prediction horizon, label meaning and acceptable error costs before selecting models.
2. Qualify a corpus with independent truth and native-compatible observations; preregister grouped chronological splits and freeze holdout access.
3. Establish reproducible supervised RF/XGB baselines and independent benign-trained IF with separate thresholds.
4. Add causal LSTM only after train/live sequence parity is demonstrated.
5. Compare against simple baselines; justify ensemble using out-of-fold or separate validation predictions, label alignment, missing-model policy and calibrated probabilities.
6. Evaluate temporal and cross-dataset generalisation, per-class and operational error rates, ablations, uncertainty and explainability stability.
7. Benchmark the packaged inference worker with capture/export delays, backpressure and delivery failures included.

These are recommendations; no research implementation or dataset acquisition was performed.
