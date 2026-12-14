# Future ML development requirements

Audit date: 2026-12-14. Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`.

## Architectural constraint

Keep offline data preparation/training independent from production inference. Preserve the C++ capture/rule engine, regular-file feature boundary, isolated worker, authenticated event ingestion, analyst/agent evidence workflow and fail-closed policy. New models require scoped versioned adapters; the present pinned loader cannot accept them unchanged. Do not silently broaden action capability or automatic ML incident admission.

## Reuse, refactor, build

| Reuse | Refactor in a future implementation | Build from scratch |
|---|---|---|
| Native C++ parser/flow/extraction tests and v1/v2 contracts | Qualify parsing coverage and observation-time lifecycle against chosen data | RF and XGBoost supervised training/inference |
| Strict bounded Python feature validators | Experiment-specific 26-row corpus verification into configurable immutable qualification | Genuine temporal LSTM and causal sequence state |
| Capture alignment status and provenance manifests | Label alignment policy for independently labelled traffic; quantify partial/unmatched coverage | Heterogeneous calibrated ensemble/fallback/disagreement |
| Train-only transform and grouped split concepts | Immutable split registry with temporal/host/session checks and sealed test access | HPO/nested or grouped validation methodology |
| IF baseline, threshold-selection and score convention | Versioned package loader/promotion/rollback instead of one hardcoded hash | Calibration/uncertainty/explainability evaluations |
| Worker bounds, state metrics and HTTP verification | Durable decision delivery/cursor/retention requirements, availability timestamps | Cross-dataset and statistical research harness |
| Event details, finding evidence and audit | Typed ML explanation/version semantics and clear UI confidence labels | Research-grade experiment tracking and publication materials |

## Ordered development and acceptance requirements

1. **Observation contract first.** Choose retired-flow classification or bounded causal temporal windows. Specify entity grouping, timestamp vs availability time, tie/late handling, partial flows, inactivity/eviction/reset and privacy exclusions. No final-flow feature may leak into earlier windows.
2. **Data qualification.** Record original source/licence/version/content hashes and conversion chain; audit capture losses, parser exclusions, duplicate policies, mixed-label flows and unmatched labels. Freeze capture/session/day/host split assignments before feature learning; embargo overlapping temporal windows. Never infer benign from unknown.
3. **Standalone training package.** Pin dependencies, seeds, split manifests, class label ordering and feature schema. RF/XGB train on identical observation targets; fit scalers/imputers only on training; document class weighting/resampling without crossing partitions. Validate labels/classes missing from splits.
4. **Independent IF.** Train benign population representative of deployment; threshold from validation normal traffic/error budget, keep score convention explicit, distinguish novelty from attack class. Preserve independent ML_ANOMALY event semantics.
5. **Temporal LSTM.** Record tensor convention `(batch,time,features)`, sequence length/stride/grouping, target at decision time, hidden dimensions/layers/dropout/loss/optimiser, padding/mask and cold-start policy. Split before window construction. Do not treat CSV adjacency as time. Demonstrate identical online/offline sequence outputs for a timestamped fixture including late arrivals and resets.
6. **Ensemble.** Establish same observation and class space across participants. Choose weighted soft voting or stacking through validation evidence, not arbitrary weights. Stacking needs out-of-fold training predictions. Calibrate on held-out training/validation protocol; specify conflict, abstention, unavailable-model and disagreement handling. Never include IF score as supervised class probability without a separately justified fusion experiment.
7. **Evaluation.** Accuracy, macro/weighted F1, per-class precision/recall, balanced accuracy, MCC, FPR/FNR, ROC/AP, confusion matrices and calibration. Freeze thresholds before test. Include temporal/cross-dataset tests, multiple seeds, grouped bootstrap confidence intervals, ablations and simple comparators. Explain limitations and negative results.
8. **Artifact package.** Trusted serialization, hashes, feature schema/order, dtypes, preprocessing, label maps, sequence spec, calibrated threshold/ensemble versions, training receipt, dependency lock and measured resources. Loader verifies before admission; rejected package does not interrupt rule detection. Use explicit contract path and version migration.
9. **Serving qualification.** Include flow-retirement delay, queue/drop rates, sustained CPU/RAM, p50/p95/p99 latency, maximum thread/runtime costs, restart/duplicate/delivery behavior and model rollback. Benchmarks must state hardware/input distribution and separate offline batch from streaming latency.
10. **Evidence integration.** Persist observation timestamps and model metadata, optional explanations and disagreement within details bounds. Update typed agent interpretation/UI without assigning action authority to a model. Explicitly retain analyst promotion or obtain a separately reviewed future policy decision for any admission change.

## Unresolved decisions

Prediction unit/horizon; acceptable detection delay and false-alert budget; supported protocols/link types; available independently labelled PCAPs and licences; required multiclass taxonomy; temporal grouping key/privacy rules; target CPU/RAM/rate; whether worker delivery must be durable; artifact distribution source; permitted model upgrades and target environment. These decisions are requirements for later development, not reasons to change source during this audit.
