# Retrospective matched FPR comparison

The population is the consumed February prefix with 913,965 benign and 51,927 attack observations. Each percentage cap is the floor of the budget times benign support. A separate cap is exactly 24,167 benign alerts, the observed count at A's original 0.1% operating point. These caps compare the existing score rankings after outcomes are known.

For a model and cap, sort each distinct saved float32 score from highest to lowest and include whole tie groups in order. Stop before the first group that would exceed the cap, including any attack-only groups preceding it. Unused budget is cap minus attained FP. Every cell reports **attack recall (unused FP slots)**. Exact TP, FP, next tie-group benign support and paired outcomes are retained in count tables. All 66 cells were reconciled with the archived Phase 6B grouped curves and exact class histograms.

| Model | 0.01% (91) | 0.05% (456) | 0.1% (913) | 0.5% (4,569) | 1% (9,139) | 24,167 FP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 15.21% (0) | 33.02% (0) | 40.16% (0) | 69.63% (0) | 82.81% (0) | 99.98% (0) |
| rf_cpu | 12.02% (0) | 28.43% (6) | 36.35% (0) | 60.94% (0) | 75.84% (5) | 99.82% (0) |
| xgb_cuda | 9.29% (0) | 34.06% (0) | 40.34% (0) | 65.80% (2) | 79.76% (14) | 99.79% (1) |
| C | 16.08% (1) | 31.65% (0) | 38.31% (0) | 63.08% (0) | 78.29% (129) | 99.84% (0) |
| D | 13.91% (0) | 28.82% (0) | 40.83% (0) | 63.51% (0) | 78.60% (6) | 99.85% (0) |
| lstm_l16 | 12.41% (0) | 28.01% (3) | 41.42% (2) | 78.55% (0) | 87.51% (0) | 99.45% (0) |
| lstm_l1 | 18.92% (0) | 29.99% (0) | 33.35% (0) | 52.48% (1) | 75.98% (0) | 98.96% (0) |
| B | 0.00% (91) | 25.66% (101) | 31.37% (420) | 77.45% (235) | 86.81% (633) | 99.98% (1) |
| E | 0.00% (91) | 0.00% (456) | 0.00% (913) | 0.00% (4,569) | 0.00% (9,139) | 99.97% (21) |
| lr_cpu | 0.00% (91) | 0.00% (456) | 0.69% (0) | 9.80% (0) | 23.21% (0) | 62.68% (0) |
| cuml_cuda | 0.00% (91) | 0.00% (456) | 30.71% (0) | 68.61% (4) | 83.97% (1) | 99.62% (0) |

- A outdetects RF at every cap. At 913 FP each, A adds 3,021 detections and misses 1,042 RF detections for a net gain of 1,979. At exactly 24,167 FP each, A detects 51,917 to RF's 51,831. The alert sets differ by 67 A-only and 67 RF-only benign observations.
- A is ahead of XGBoost at the smallest, two largest percentage caps and the 24,167 cap. XGBoost leads by 543 detections at 0.05% and 93 at 0.1%. At 24,167 allowed, XGBoost uses 24,166.
- Two-tree C leads A by 451 detections at the smallest cap, using one fewer FP. A leads at the other five caps. L1 fusion D leads A by 350 at 0.1%, with both using 913 FP. A leads D at the other five caps.
- L16 trails L1 at 0.01% and 0.05%. L16 leads at 0.1%, 0.5%, 1% and the 24,167 cap. The gap is largest at 0.5%, with 40,787 versus 27,249 detections and 4,569 versus 4,568 FPs.
- Raw mean fusion A leads percentile mean B at the first three caps. B leads at 0.5% and 1% despite unused budget. Their TP counts both reach 51,917 under the largest cap. Percentile max E's top score group exceeds every percentage cap, giving zero detections and leaving all five budgets unused. These discrete jumps affect how precisely a single deterministic score cutoff can satisfy a budget.
- A and RF retain their original frozen roles. The original 0.1% point remains at 24,167 FPs for A and 24,049 for RF. No retrospective score cutoffs are in the Phase 6C artifacts.

[Full count table](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/ranking/matched.csv) · [Paired differences](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/ranking/matched_pairs.csv) · [Reconciliation](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/audit/ranking_cross_check.csv) · [Recall figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06c/figures/matched_recall.pdf)
