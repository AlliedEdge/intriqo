# ML implementation, ensemble and artifacts

Audit date: 2026-12-14. Source commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Static inspection; historical results are not current test execution.

## Model-by-model status

| Model | Implementation/training/artifact | Architecture, inputs, outputs | Assessment |
|---|---|---|---|
| Random Forest classifier | No model/trainer/artifact found | Input order, classes, hyperparameters, partitions, persistence and inference undefined | ABSENT |
| XGBoost | No model/trainer/artifact found; not declared ML dependency | All training/inference/evaluation details undefined | ABSENT |
| LSTM | No model/trainer/artifact/sequence builder found | No sequence length, tensor shape, hidden dimensions, layers, loss, optimiser, padding/masking or prediction target | ABSENT |
| Supervised heterogeneous ensemble | No voting, weighting, stacking or fusion implementation found | No shared class space, calibrated probabilities, missing-model policy, conflict handling or disagreement output | ABSENT |
| Isolation Forest v1 | sklearn training/evaluation and saved artifacts | 3 continuous fields; negative score_samples scalar, thresholded anomaly | IMPLEMENTED EXPERIMENTAL |
| Isolation Forest v2 | sklearn controlled training, saved artifacts, pinned worker | 9 native fields; negative score_samples scalar, thresholded anomaly | IMPLEMENTED EXPERIMENTAL |
| Post-anomaly attack classifier | Ordered deterministic feature rules | Attack type, severity and categorical confidence | IMPLEMENTED HEURISTIC, not supervised ML |

Search covered source, tests, configurations and local model inventory. Optional torch/ONNX dependency declarations are not evidence of model code. No notebooks or supervised checkpoints were located in ML inventory. Isolation Forest is independent; no supervised ensemble exists to fuse with it. An ensemble of Isolation Forest trees is not the requested heterogeneous RF/XGBoost/LSTM ensemble.

## v1 baseline

`ml/src/intriqo_ml/models/isolation_forest.py` defines `FEATURES`, `DEFAULT_MODEL_PARAMETERS`, `load_split`, `_fit_phase`, `_evaluate_phase`, `run_experiment`. Ordered inputs: duration_seconds, packet_count, packets_per_second. Parameters: 300 estimators, max_samples auto, contamination auto, random_state 42, n_jobs −1. Training population is BENIGN only; labels are evaluated separately. Loaded float64 matrix becomes float32 for sklearn. No preprocessing in this experiment; dataset preparation supports train-only standardisation but baseline manifest gates its expected contract.

Validation selects max recall under 1% benign FPR, ties by F1, lower FPR, higher threshold, with no-alert candidate (`:370–426`). Score is `-model.score_samples`, not predict/probability; threshold is inclusive. Persistence uses joblib plus model metadata, schema, fit/evaluation manifests and hashes (`:1035–1136`). Test evaluation loads the locked run and does not select a new threshold. Invalid/nonfinite inputs are rejected, not imputed. No HPO, repeated-seed CV, class reweighting, supervised class calibration, SHAP or LSTM preprocessing exists here.

Saved baseline and reproduction model bytes are identical, SHA-256 `d5fd3fcd8913e7ccd77992de78405916cf98eda0fb34953bc228f94437860bba`, 2,155,869 bytes each. Metadata records historical source commit `049c21462cf82398bc45903a0be2b23ff6147eca`, 502635 BENIGN fitting rows and 421610 validation rows. This provides a traceable receipt chain and matching copies, not a fresh independently reproduced training run.

## Controlled native v2

`models/isolation_forest_v2.py:354–459` hardcodes corpus qualification to 26 scenarios, 12 captured files, 8 BENIGN/18 ATTACK scenarios, split counts 6/10/10 and 26 EXACT label alignments. `_fit_phase:892–928` fits six BENIGN rows; validation includes one BENIGN and nine ATTACK. Same 300-tree fixed estimator, no preprocessing, nine features from report 02. Validation chooses zero FP with maximal recall then highest threshold; if none detects attacks it falls back to maximum F1, lower FPR, higher threshold (`:580–608`). Threshold locking and test verification use manifests/hashes (`:1069–1121`).

Saved model: `ml/artifacts/models/controlled-v2/isolation-forest-v2/model.joblib`, 409037 bytes, SHA-256 `69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5`. Threshold 0.5153855054112947; threshold artifact hash `28ebd68f65e255e9c32aa433b609c4dc969402605d936b8d49c357c5979058b2`. Contract hash `67b96b59fce896ba33fdfd93cb445eeab901a2cee2c5b3347267622e0a140924`. All three independently hashed during audit, matching inference constants. All 19 manifest-listed local artifact hashes matched. Joblib was **not deserialized**; fitted-tree state was not independently inspected.

Important methodology nuance: `verify_corpus` reads all rows and alignment/quality including test before `_fit_phase`, although fitting/scoring uses only train/validation. Thus “test_data_accessed=false” is stronger than the execution path proves. It can mean no test scoring/selection; it cannot mean test bytes/labels were never read. This is not proof that test labels influenced threshold choice, but the receipt language needs correction before research use.

## Runtime

`inference_v2.MLConfig.from_env:165–194`, `LockedArtifactLoader.load:215–260`, verification helpers `:263–342`, and `MLDetector.detect:430–460` implement optional enablement, hash-before-load, metadata/order/parameter/fittedness validation, float32 (1,9) scoring and finite scalar output. Disabled → DEGRADED; artifact error → FAILED; inference exception → DEGRADED and subsequent inference unavailable until restart/reconstruction. No automatic reload/retrain or fallback classifier.

The default contract path at `inference_v2.py:171` uses `parents[3]`, resolving from this checkout to `ml/contracts/features/flow_features_v2.json`, whereas the actual file is repository-root `contracts/features/flow_features_v2.json`. Explicit configuration avoids this; direct enabled CLI with omitted contract override is broken in this layout. This is static path resolution, not an executed worker failure.

## Heuristic attack naming and confidence

`attack_classifier.py:97–252` first-match rules label SYN_FLOOD, UDP_FLOOD, AMPLIFICATION_ATTACK, PORT_SCAN, FIN_SCAN, DATA_EXFILTRATION, COVERT_CHANNEL or UNKNOWN_ANOMALY. It uses the nine features, not protocol or host-role metadata. Consequently it cannot establish UDP vs ICMP/TCP, exfiltration direction or application semantics. “No completed handshakes” is inferred from feature patterns, not the available native handshake flags. Unknown severity uses a hardcoded distance from the locked threshold. HIGH/MEDIUM/LOW confidence and investigation confidence constants are heuristic, not calibrated attack probabilities. No empirical validation of these multiclass labels was found.

## Tests and evaluation

Unit tests cover parsing, projections, input guards, baseline scoring/threshold selection, locked v2 loading, worker ledger/queue/failure paths and HTTP delivery. Integration tests cover C++ feature streams, corpus alignment/splits, model experiment receipts and replay. Tests often use synthetic fixtures or mocked estimators; they must not be counted as model accuracy validation. Report 06 enumerates evidence. No tests were run during this audit.
