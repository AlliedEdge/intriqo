# Phase 4D frozen development diagnostic

The [model and threshold freeze](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04d/frozen_models.json) was complete before diagnostic access. All four classifiers scored the identical 113,119-observation chronological diagnostic block with their three unchanged float32 thresholds. The [consumption summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04d/diagnostic_consumed_summary.json) confirms identical ordered IDs and labels across models and marks this diagnostic **consumed for future model selection**.

**Observed support:** 113,119 benign; **zero attack**; no attack-family support. Thus ROC-AUC, independent tie-aware AP, precision, attack recall, FNR, binary/macro F1, balanced accuracy, MCC and per-family attack recall are **undefined** here. The evaluation JSON stores null for these, not invented values. Accuracy equals benign specificity. Brier score is descriptive for this all-benign period and does not establish attack-probability calibration.

| Model | 0.1%: FP / FPR | 0.5%: FP / FPR | 1%: FP / FPR | Brier | Inference seconds / rows per second |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 126 / 0.1114% | 616 / 0.5446% | 1,167 / 1.0317% | 0.075515 | 0.016 / 6.98M |
| scikit-learn RF (reference) | 120 / 0.1061% | 847 / 0.7488% | 1,288 / 1.1386% | 0.000834 | 0.412 / 274.6k |
| XGBoost | 98 / 0.0866% | 740 / 0.6542% | 1,226 / 1.0838% | 0.001177 | 0.172 / 656.2k |
| cuML RF | 170 / 0.1503% | 807 / 0.7134% | 1,251 / 1.1059% | 0.000223 | 0.768 / 147.3k |

Only XGBoost's **0.1%** benign budget transferred to this period. Every other model/budget pair exceeded its predeclared FPR cap. At the 1% cutoff, false alerts per 10,000 benign observations were 103.2 (Logistic Regression), 113.9 (scikit-learn RF), 108.4 (XGBoost) and 110.6 (cuML RF). The exact confusion counts, accuracy, specificity/FPR, Brier scores, all three per-threshold results, inference timings and prediction hashes are in each [evaluation artifact](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04d/evaluations/). No threshold repair or post-diagnostic winner selection was performed.

This is a **within-acquisition, all-benign diagnostic**. It cannot establish attack detection or independent-network generalisation. The CPU RF remains the predeclared reference, with the other models as comparators. Formal corpus admission remains **BLOCKED**; all models remain **RESEARCH_ONLY**. The prior Phase 4C decision is unchanged.
