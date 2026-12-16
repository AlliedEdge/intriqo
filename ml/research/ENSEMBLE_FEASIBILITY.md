# Phase 3B ensemble feasibility

**Status:** descriptive Thursday development analysis only. No stacker, gate, learned fusion model or synthetic temporal sequence was trained. Both models' thresholds were individually selected on the same Thursday labels; their overlap is not an unbiased estimate of future ensemble benefit.

The most relevant heterogeneous pair is RF200 B0 and XGB300 B1. Their raw score Pearson correlation is 0.786 and Spearman correlation is 0.720. At their **individual** ≤1% FPR operating points, RF detects 70,276 attacks with 2,847 FP; XGBoost detects 68,568 attacks with 1,140 FP. The following four-cell overlap is directly counted from aligned Thursday observation IDs:

| Outcome | Attack rows | Benign rows |
|---|---:|---:|
| Both flag | 68,517 | 147 |
| RF only flags | 1,759 | 2,700 |
| XGBoost only flags | 51 | 993 |
| Neither flags | 1,580 | 284,331 |

Thus XGBoost recovers **51** of RF's 1,631 misses at this operating point, while the naive OR would raise FP to **3,840**, or **1.3325%** of benign rows, violating the prospective 1% cap. The naive AND would have only 147 FP but would lose 1,759 attacks found by RF. These are descriptive counterfactual counts, not selected ensemble operating points. The pair disagrees on 5,503 rows, including 1,810 attacks and 3,693 benign rows.

At the stricter 0.1% individual caps, XGB300 B1 detects 95.34% of attacks and RF200 B0 detects 44.35%; XGBoost alone is the more promising strict-budget candidate on Thursday. The pair's OR would produce 509 FP, about 0.177% FPR, exceeding the 0.1% cap. Full overlap at all four budgets and for matched B0, matched B1, and the Phase 3A RF/XGBoost pair is recorded in `analysis-v15/analysis.json`. For the Phase 3A pair at 1% FPR, XGBoost finds only **one** attack missed by RF, while their joint FP is 275 and the pair disagrees on 59,618 rows.

These data show some complementary attack decisions, but the marginal 1% budget benefit is small and comes with many additional false alarms. A learned meta-model would need predictions from training groups that were not used to fit the base models and a separate group for selection/evaluation. Monday has no attack support; Tuesday and Wednesday contain disjoint attack populations, and Thursday has already been used for early stopping, model choice and threshold choice. Defensible grouped out-of-fold meta-training and independent assessment are therefore unavailable in Phase 3B. Learned fusion is deferred. Friday and CSECICIDS2018 remain sealed for later predeclared evaluation, not for constructing a stacker on reused Thursday predictions.
