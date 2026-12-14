# Testing and evaluation evidence

Audit date: 2026-12-14. Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`.

## Verification performed

Read source/tests/reports, enumerated artifact files, hashed three models and v2 contract/threshold, and checked 19 v2 artifact-manifest entries: all matched local bytes. No imports/deserialisation of model artifacts, training, inference, pytest, CTest, frontend test/build, network probe or DB test was run. Historical test receipts describe their own runs; their current-commit provenance is not established. No current test pass is claimed.

## Saved model evaluation

| Experiment / split | TP | TN | FP | FN | Precision | Recall | F1 | FPR | Balanced accuracy | ROC-AUC | AP (“PR-AUC”) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CIC v1 validation | 2 | 410586 | 1874 | 9148 | .0010660981 | .0002185792 | .0003627789 | .0045434709 | .4978375542 | .7648450670 | .0470994503 |
| CIC v1 test | 20 | 414723 | 1992 | 193736 | .0099403579 | .0001032226 | .0002043235 | .0047802455 | .4976614886 | .8390730169 | .6209959514 |
| Controlled v2 validation | 9 | 1 | 0 | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 1 |
| Controlled v2 test | 9 | 1 | 0 | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 1 |

Sources: `ml/artifacts/models/cicids2017/isolation-forest-baseline/{validation_metrics,test_metrics}.json` and `ml/artifacts/models/controlled-v2/isolation-forest-v2/{validation_metrics,test_metrics}.json`. These JSON values were read, not recomputed by model inference. Baseline reproduction file hashes match original model. Methods: fixed 300-tree benign-only IF; v1 three-feature capture-day split and validation FPR cap; v2 nine-feature controlled capture split, zero-FP validation selection. See report 03. `confusion_metrics` at `ml/src/intriqo_ml/models/isolation_forest.py:235–291` computes precision, recall, binary F1, specificity, balanced accuracy, FPR, ROC-AUC and sklearn average precision. “PR-AUC” means average precision, not trapezoidal area. Binary F1 is not macro/weighted multiclass F1.

Not established in the inspected experiment reports: calibrated accuracy interpretation, macro/weighted F1, MCC, calibration error/Brier, cross-dataset trained evaluation, ablations, repeated seeds, statistical significance or confidence intervals. FNR/accuracy could be derived from confusion counts, but are not reported here as independently measured outputs. Single-benign zero-FP evidence cannot establish a low production false-positive rate.

## Saved performance evidence

Controlled v2 metadata: training_seconds=0.8479068909982743; validation_scoring_seconds=0.025606948001950514; test_scoring_seconds=0.0244340569988708 for ten test flows; model size 409037 bytes; peak RSS=747712512 bytes. This is experiment-process peak RSS, not serving-model incremental RAM. Batch scoring does not establish per-record end-to-end latency.

`docs/evaluation/phase8/measurements.json` records two output-only ML inferences with mean 0.020728855999550433 s and max 0.02165364599932218 s; no HTTP delivery. Too few samples for a latency SLA. `docs/evaluation/phase7-performance.json` records five parsed-packet pipeline microbenchmarks, roughly 2.67–3.97 million packets/s, and policy median .1795435 ms / p95 .910405 ms over 1000 samples. Its stated scope excludes live capture/network/DB/LLM; it is not full-system throughput. Scenario-stage times are separate measurements and must not be merged into that microbenchmark claim.

Benchmark capabilities: engine runtime/pipeline benchmark executables, state soak, `scripts/benchmark/runtime_benchmark.py`, `flow_feature_benchmark.py`, `syn_flood_benchmark.py`, reliability and sink-stall probes. Live NIC loss, representative mixed load, resource contention, feature drop rates, process restarts, p95/p99 availability-to-event latency, CPU/RAM and sustained ML throughput remain required on target deployment hardware.

## Test taxonomy

| Category | Existing evidence | Limit |
|---|---|---|
| Unit | C++ parser/flow/features/detectors/transport; Python schemas/auth/policy/agents; frontend utility/client/workflow tests | Assertions inspected, not run |
| Integration | C++ capture/lifecycle/queued delivery; CP PostgreSQL workflows/migrations; native v2 corpus/replay/model experiments | Some require external binary/dataset/disposable DB |
| End-to-end | tests/e2e runtime stack, vertical slice, ML integration, capture, token refresh, demo topology | May start services or traffic; not run |
| Security | CP privilege escalation/RBAC/production/renewal/migration tests; agent evidence scope; parser bounds/hash guards | Not a penetration test or formal proof |
| ML training | Isolation Forest fit/evaluate fixtures | No RF/XGB/LSTM training coverage |
| Data validation/leakage | dataset mapping, train-only preprocessing, capture/group/hash split tests, ambiguous alignment tests | Does not prove population representativeness |
| Feature extraction | C++ v1/v2 lifecycle and Python cross-boundary fixtures | No general packet-level equivalence to public extractor |
| Inference/serialization | locked artifact gates, worker/ledger/transport tests; joblib experiment round trips | New model family/version acceptance absent |
| Performance | explicit benchmark scripts and saved measurements | Not CI performance regression gates |
| Regression | test suites across services, migrations and contracts | Current checkout execution unverified |

## CI weaknesses from source

`.github/workflows/frontend.yml` masks typecheck/lint/test failures with `|| true` (build is separate); `ci.yml` also masks frontend lint/tests. Security dependency audits mask failures and Python audit input is generated from human-readable pip dry-run output rather than a reliable resolved requirements file. `python.yml`/`ci.yml` invoke ruff/mypy for agents although agents dev extras list pytest/coverage only; clean job tool availability is not guaranteed. CI ML boundary job installs only pytest/Pydantic while collecting `ml/tests`; model tests import joblib/NumPy/matplotlib and worker tests import the sklearn-backed inference module without skip guards, so the declared minimal install is insufficient for clean collection (`ml/tests/unit/test_isolation_forest.py:11–16`, `test_ml_worker.py:14–15`). No trustworthy comprehensive ML gate is demonstrated.

C++ ASAN workflow configures `cmake -S engine`, whereas sanitizer options are applied in root CMakeLists; engine CMake does not apply that option. Thus its name does not prove sanitised binaries. Control-plane integration fixtures require explicit disposable TEST_DATABASE_URL and can create/drop/clear DB structures; this audit intentionally did not execute them.

## Historical JUnit receipt inventory

Counts below are parsed from saved XML, not fresh results; skipped tests are included in total.

| Saved XML | Tests | Failures | Errors | Skipped |
|---|---:|---:|---:|---:|
| `docs/evaluation/phase821/full_suite_junit.xml` | 434 | 0 | 0 | 8 |
| `docs/evaluation/phase821/security_suite_junit.xml` | 74 | 0 | 0 | 0 |
| `docs/evaluation/phase83/agents_junit.xml` | 373 | 0 | 0 | 1 |
| `docs/evaluation/phase83/full_suite_junit.xml` | 434 | 0 | 0 | 0 |
| `docs/evaluation/phase84/agents_junit.xml` | 373 | 0 | 0 | 1 |
| `docs/evaluation/phase84/full_suite_junit.xml` | 479 | 0 | 0 | 0 |
| `docs/evaluation/phase85/full_suite_junit.xml` | 479 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-86b.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-rc4.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-rc5.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-integration-rc4.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-integration-rc5.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-integration.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-unit-86b.xml` | 138 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit-rc4.xml` | 139 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit-rc5.xml` | 153 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit.xml` | 138 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-frontend.xml` | 32 | 0 | 0 | 0 |
