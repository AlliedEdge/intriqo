# Phase 3C sealed Friday benchmark evaluation

**Friday status: CONSUMED.** This was a one-time held-out CICIDS2017 day-level benchmark, within the same dataset and laboratory setting as training. It is not independent network generalisation. The fitted models, ordered features, preprocessing and Thursday-selected thresholds were loaded from the [pre-access frozen manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/frozen_evaluation_manifest_v1.json), SHA-256 `a76d46c000e57342f0d17726990e781d9b69c4a500e5ef897b1ded1678658dd6`. No model was refit, recalibrated or threshold-adjusted on Friday. The [consumption receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/evaluation-v1/friday_consumed.json) prevents treating Friday as untouched in later tuning.

## Source and preparation gate

The 285,188,226-byte `friday.csv` matches its member in the pinned local `CICIDS2017_improved.zip` byte for byte; SHA-256 is `ebd499e6f23bd59f9cb81bec28178491b02b925fa5640a24215c9437d79482d0`. Local ZIP agreement is not independent published authentication. The frozen 91-column schema and existing finite `float32` feature parser produced 547,557 source rows, excluded 4,067 `Botnet - Attempted` rows under the established attempted-label rule and retained **543,490** rows: **288,544 benign**, **254,946 attack**. Zero label-blind fingerprints overlapped Monday–Thursday and zero duplicate groups appeared within Friday. Receipts: [source verification](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/friday_source_verification_v1.json), [preparation](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/prepared-friday-v1/preparation_manifest.json), and [duplicate audit](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/friday_duplicate_audit_v1.json).

**Protocol deviation:** the original Phase 3A exact label allowlist covered Monday–Thursday but omitted Friday-only `Botnet`, `Portscan`, `DDoS`, and `Botnet - Attempted`. This was discovered by reading Friday label names and counts after the first freeze, before any Friday model scoring. The [taxonomy amendment](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/label_taxonomy_amendment_v1.json) adds the three non-attempted labels to attack and excludes the attempted label, preserving the binary rule, numeric policy, models, features and thresholds. The original manifest remains intact. **Strict pre-observation label-taxonomy freeze failed**; this limitation must accompany the results. No attack subtype or score result informed the amendment.

## Frozen-threshold results

Every model used `score >= threshold` to predict ATTACK. AP is the independently verified tie-aware calculation. ECE uses 15 equal-width bins on [0,1]. `Budget` refers to the *development* FPR target; pass/fail is measured on Friday. Inference throughput is one warm-started batch on this machine and is not end-to-end network capacity.

| Model | Frozen threshold | Friday TP | FP | FN | TN | Recall | FPR | 1% budget | Precision | Binary F1 | Macro F1 | MCC | ROC-AUC | AP | Brier | ECE | False alerts/10k benign | Rows/s |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| rf200_b0 | 0.00822502933 | 254,214 | 2,449 | 732 | 286,095 | 99.713% | 0.849% | PASS | 99.05% | 0.9938 | 0.9941 | 0.9883 | 0.9966 | 0.9955 | 0.2805 | 0.3140 | 84.9 | 471,014 |
| baseline_random_forest | 0.0160385817 | 254,023 | 2,115 | 923 | 286,429 | 99.638% | 0.733% | PASS | 99.17% | 0.9941 | 0.9944 | 0.9888 | 0.9979 | 0.9973 | 0.2616 | 0.3036 | 73.3 | 982,523 |
| xgb300_b1 | 0.265830159 | 252,512 | 1,837 | 2,434 | 286,707 | 99.045% | 0.637% | PASS | 99.28% | 0.9916 | 0.9921 | 0.9842 | 0.9925 | 0.9943 | 0.1776 | 0.3513 | 63.7 | 1,052,685 |
| baseline_logistic | 0.702923417 | 95,702 | 3,053 | 159,244 | 285,491 | 37.538% | 1.058% | FAIL | 96.91% | 0.5411 | 0.6599 | 0.4721 | 0.9016 | 0.8568 | 0.2781 | 0.2850 | 105.8 | 9,846,240 |
| baseline_dummy | 0.5 | 0 | 0 | 254,946 | 288,544 | 0.000% | 0.000% | NA | 0.00% | 0.0000 | 0.3468 | 0.0000 | 0.5000 | 0.4691 | 0.3504 | 0.3183 | 0.0 | 48,516,805 |

The separately frozen **XGB300 B1 0.1% comparison** uses threshold `0.324140042` and yields TP 252,490, FP 380, FN 2,456, TN 288,164; recall **99.037%** and FPR **0.132%**. It **fails** its 0.1% Friday budget. No replacement threshold was selected.

| Model | Accuracy | Balanced accuracy | FNR | Botnet detected / 736 | DDoS detected / 95,144 | Portscan detected / 159,066 |
|---|---:|---:|---:|---:|---:|---:|
| rf200_b0 | 0.9941 | 0.9943 | 0.287% | 42/736 | 95,144/95,144 | 159,028/159,066 |
| baseline_random_forest | 0.9944 | 0.9945 | 0.362% | 44/736 | 95,144/95,144 | 158,835/159,066 |
| xgb300_b1 | 0.9921 | 0.9920 | 0.955% | 0/736 | 95,044/95,144 | 157,468/159,066 |
| baseline_logistic | 0.7014 | 0.6824 | 62.462% | 0/736 | 95,123/95,144 | 579/159,066 |
| baseline_dummy | 0.5309 | 0.5000 | 100.000% | 0/736 | 0/95,144 | 0/159,066 |

The primary RF200 B0 threshold **meets** the prospective Friday 1% FPR cap, at 0.849% (84.9 false alerts per 10,000 benign rows). Compared with the simpler RF80 baseline, it finds 191 more attacks but produces 334 more false positives, runs slower in this batch inference, and has lower Friday AP. It is not uniformly superior. Logistic misses the 1% budget at 1.058% FPR. The strict XGB300 B1 point misses its 0.1% budget at 0.132% FPR. These budget outcomes were measured without threshold repair.

Botnet is the major blind spot: RF200 B0 detects **42/736 (5.7%)**, RF80 detects 44/736 and XGB300 B1 detects none, despite near-perfect aggregate recall dominated by Portscan and DDoS. This prevents a broad attack-coverage claim. Friday's attack prevalence is 46.9%; the reported precision and false-alert counts reflect that benchmark composition and are not deployment forecasts. There is only one held-out day group, so a row-wise confidence interval would misrepresent parent-level uncertainty.

The complete [evaluation summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/evaluation-v1/evaluation_summary.json) contains each confusion matrix, probability reliability bins, Brier decomposition, subtype recalls, model hashes, threshold provenance and timing. Per-model Parquet predictions and JSON metrics are under `evaluation-v1/<model>/`. Friday is consumed for future tuning or model selection. Native Intriqo admission remains **BLOCKED**; all fitted estimators remain benchmark-only.
