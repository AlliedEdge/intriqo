# Phase 3B development operating points

**Status:** RESEARCH_BENCHMARK_ONLY. Every threshold below was chosen on Thursday and is **DEVELOPMENT_SELECTED**. Friday and CSECICIDS2018 remain sealed. Thursday was also used for XGBoost early stopping. The budgets are prospective research limits, not production requirements.

## Method and audit

Training remained Monday–Wednesday. Thursday has 360,078 observations: 288,171 benign and 71,907 attack. A score **equal** to the threshold predicts ATTACK. The curve groups equal scores into one decision point, includes a finite no-positive sentinel, and never splits ties. At each FPR cap the selector maximises attack TP among points with `FP <= floor(cap × 288171)`. Ties choose fewer FP, then the higher threshold. Max F1, MCC and balanced accuracy use the same deterministic tie rule. The full curve for each model is in `analysis-v15/<model>/threshold_curve.parquet`, with threshold, TP/FP/FN/TN, precision, recall, FPR, F1, balanced accuracy and MCC.

The independent audit agrees with Phase 3A's corrected tie-aware AP, ROC-AUC, confusion, precision, recall, binary and macro F1, MCC, FPR, FNR and Brier within float32 rounding. Freshly generated baseline float32 probabilities match saved probabilities exactly. The installed scikit-learn 1.9.0 `average_precision_score` is unreliable for this score cardinality: a synthetic 32,767-distinct-score alternating-label fixture gives AP 0.5, while 32,768 scores give library AP 1.0 and direct tie-aware AP 0.50018. The library precision-recall curve reports precision 1.0 at a threshold where direct TP/FP counts give 0.5. Float32 versus float64, reversed ordering, and equal sample weights do not remove the discrepancy. See `ap_library_receipt_v1.json` and `analysis-v15/analysis.json`. We retain the independent AP throughout.

The Phase 3B candidate manifests generated during fitting contain an incorrect **0.5 point** for five models because an early direct-confusion helper dropped FP on a large array. The saved probabilities, full tie-grouped threshold curves, and constrained points were unaffected. `analysis-v15` recomputes and records every corrected 0.5 field under `candidate_manifest_point_correction`; use that analysis as the metric authority. The original manifests remain intact as receipts.

## Frozen selected point

`rf200_b0` at `0.008225029334425926` yields TP 70,276, FP 2,847, FN 1,631, TN 285,324. Empirical FPR is **0.987955%**, recall **97.7318%**, precision **96.1066%**, F1 **0.9691**, and MCC **0.9614**. This means 98.8 false alarms per 10,000 benign observations and 9,773.2 detections per 10,000 attacks **on the reused Thursday development population**. At 0.5 the same model has TP 0 and FP 1. The selected model and threshold file is `analysis-v15/selected_model_and_threshold.json`; full Thursday reload prediction parity passed.

For the selected RF, max F1 and max MCC both choose `0.011171138845384121` (recall 97.498%, FPR 0.827%); max balanced accuracy chooses the frozen 1% FPR point. All models' 0.5 and unconstrained optimisers are in the JSON analysis, along with each confusion matrix and utility measure.

## All constrained development points

The numbers below are measured on the same Thursday observations used to choose the thresholds. FP and FN are absolute counts.

| Model | FPR cap | Threshold | FPR | Recall | Precision | F1 | FP | FN | False alarms / 10k benign | Detected / 10k attacks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline_logistic | 0.1% | 0.9986766 | 0.0906% | 0.59% | 61.79% | 0.0116 | 261 | 71485 | 9.1 | 58.7 |
| baseline_logistic | 0.5% | 0.86995655 | 0.4803% | 1.18% | 37.94% | 0.0228 | 1384 | 71061 | 48.0 | 117.7 |
| baseline_logistic | 1% | 0.70292342 | 0.9914% | 6.13% | 60.69% | 0.1114 | 2857 | 67496 | 99.1 | 613.4 |
| baseline_logistic | 2% | 0.550964 | 1.9874% | 6.36% | 44.40% | 0.1113 | 5727 | 67333 | 198.7 | 636.1 |
| baseline_random_forest | 0.1% | 0.056560595 | 0.0999% | 21.74% | 98.19% | 0.3560 | 288 | 56275 | 10.0 | 2173.9 |
| baseline_random_forest | 0.5% | 0.037441753 | 0.1482% | 23.31% | 97.52% | 0.3763 | 427 | 55142 | 14.8 | 2331.5 |
| baseline_random_forest | 1% | 0.016038582 | 0.8786% | 97.34% | 96.51% | 0.9692 | 2532 | 1914 | 87.9 | 9733.8 |
| baseline_random_forest | 2% | 0.0051937732 | 1.7687% | 97.50% | 93.22% | 0.9531 | 5097 | 1796 | 176.9 | 9750.2 |
| baseline_xgboost | 0.1% | 0.86278629 | 0.0000% | 0.00% | 0.00% | 0.0000 | 0 | 71907 | 0.0 | 0.0 |
| baseline_xgboost | 0.5% | 0.33116937 | 0.2835% | 0.00% | 0.37% | 0.0001 | 817 | 71904 | 28.4 | 0.4 |
| baseline_xgboost | 1% | 0.21023889 | 0.9657% | 21.06% | 84.47% | 0.3371 | 2783 | 56765 | 96.6 | 2105.8 |
| baseline_xgboost | 2% | 0.17624198 | 1.8715% | 64.39% | 89.57% | 0.7492 | 5393 | 25609 | 187.1 | 6438.6 |
| rf200_b0 | 0.1% | 0.034619842 | 0.0999% | 44.35% | 99.10% | 0.6128 | 288 | 40017 | 10.0 | 4434.9 |
| rf200_b0 | 0.5% | 0.015030234 | 0.2186% | 66.33% | 98.70% | 0.7934 | 630 | 24212 | 21.9 | 6632.9 |
| rf200_b0 | 1% | 0.0082250293 | 0.9880% | 97.73% | 96.11% | 0.9691 | 2847 | 1631 | 98.8 | 9773.2 |
| rf200_b0 | 2% | 0.0011465754 | 1.9891% | 98.09% | 92.48% | 0.9521 | 5732 | 1370 | 198.9 | 9809.5 |
| rf200_b1 | 0.1% | 0.041288644 | 0.0986% | 0.47% | 54.49% | 0.0094 | 284 | 71567 | 9.9 | 47.3 |
| rf200_b1 | 0.5% | 0.0076114768 | 0.4810% | 30.42% | 94.04% | 0.4597 | 1386 | 50035 | 48.1 | 3041.7 |
| rf200_b1 | 1% | 0.0050074314 | 0.7319% | 30.58% | 91.25% | 0.4581 | 2109 | 49917 | 73.2 | 3058.1 |
| rf200_b1 | 2% | 0.0029400748 | 1.8968% | 83.06% | 91.62% | 0.8713 | 5466 | 12182 | 189.7 | 8305.9 |
| rf300_b0 | 0.1% | 0.04586995 | 0.0996% | 1.11% | 73.55% | 0.0219 | 287 | 71109 | 10.0 | 111.0 |
| rf300_b0 | 0.5% | 0.0086598834 | 0.4789% | 23.43% | 92.43% | 0.3738 | 1380 | 55062 | 47.9 | 2342.6 |
| rf300_b0 | 1% | 0.004155403 | 0.8589% | 66.89% | 95.11% | 0.7854 | 2475 | 23809 | 85.9 | 6688.9 |
| rf300_b0 | 2% | 0.0022916666 | 1.8728% | 97.75% | 92.87% | 0.9525 | 5397 | 1618 | 187.3 | 9775.0 |
| xgb300_b0 | 0.1% | 0.86980212 | 0.0000% | 0.00% | 0.00% | 0.0000 | 0 | 71907 | 0.0 | 0.0 |
| xgb300_b0 | 0.5% | 0.29918107 | 0.3404% | 20.57% | 93.78% | 0.3374 | 981 | 57117 | 34.0 | 2056.8 |
| xgb300_b0 | 1% | 0.20571297 | 0.8603% | 20.59% | 85.66% | 0.3320 | 2479 | 57099 | 86.0 | 2059.3 |
| xgb300_b0 | 2% | 0.16504404 | 1.9811% | 95.59% | 92.33% | 0.9393 | 5709 | 3172 | 198.1 | 9558.9 |
| xgb300_b1 | 0.1% | 0.32414004 | 0.0920% | 95.34% | 99.61% | 0.9743 | 265 | 3348 | 9.2 | 9534.4 |
| xgb300_b1 | 0.5% | 0.26583016 | 0.3956% | 95.36% | 98.36% | 0.9684 | 1140 | 3339 | 39.6 | 9535.7 |
| xgb300_b1 | 1% | 0.26583016 | 0.3956% | 95.36% | 98.36% | 0.9684 | 1140 | 3339 | 39.6 | 9535.7 |
| xgb300_b1 | 2% | 0.19741021 | 1.8770% | 95.68% | 92.71% | 0.9417 | 5409 | 3104 | 187.7 | 9568.3 |
| xgb400_b0 | 0.1% | 0.15105763 | 0.0940% | 0.03% | 6.23% | 0.0005 | 271 | 71889 | 9.4 | 2.5 |
| xgb400_b0 | 0.5% | 0.15105763 | 0.0940% | 0.03% | 6.23% | 0.0005 | 271 | 71889 | 9.4 | 2.5 |
| xgb400_b0 | 1% | 0.15105763 | 0.0940% | 0.03% | 6.23% | 0.0005 | 271 | 71889 | 9.4 | 2.5 |
| xgb400_b0 | 2% | 0.14532796 | 1.7163% | 97.70% | 93.42% | 0.9552 | 4946 | 1651 | 171.6 | 9770.4 |

The strict FPR caps often leave unused budget because moving to the next tied score group would exceed the cap. Each full curve permits independent review of that tradeoff. No threshold from Friday or CSECICIDS2018 was examined.
