# Phase 3B model optimisation and probability shift

**Status:** RESEARCH_BENCHMARK_ONLY. Six full RF/XGBoost fits were predeclared in `configs/research/cic_phase03b_candidates.json` before fitting, below the cap of 16. B0 has 18 conservative behaviour features; B1 adds 25 statistical and timing features. Both retain the frozen leakage-sensitive exclusions. Monday–Wednesday supplied all eligible training rows (1,184,424); Thursday supplied all 360,078 development rows. Friday and CSECICIDS2018 were not accessed. Candidate artifacts are under `/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03b/full-v1/`.

## Model comparison on Thursday

AP is independent tie-aware noninterpolated average precision. ECE uses **15 fixed equal-width bins on [0,1]**, weighted by bin population. Brier is the mean squared probability error. Each recall is maximised on Thursday subject to the indicated empirical FPR cap. These are development selections, not held-out generalisation estimates.

| Model | Features | AP | ROC-AUC | Recall ≤0.1% FPR | ≤0.5% | ≤1% | ≤2% | Brier | ECE | Fit s | Peak RSS MiB | Artifact MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Phase 3A logistic | B0 | 0.4033 | 0.7028 | 0.59% | 1.18% | 6.13% | 6.36% | 0.1722 | 0.1732 | 12.7 | 918 | <0.01 |
| Phase 3A RF80 | B0 | 0.9478 | 0.9740 | 21.74% | 23.31% | 97.34% | 97.50% | 0.1852 | 0.1919 | 46.8 | 1068 | 0.99 |
| Phase 3A XGBoost | B0 | 0.8732 | 0.9582 | 0.00% | 0.00% | 21.06% | 64.39% | 0.1461 | 0.2356 | 1.3 | 1376 | 0.02 |
| **RF200 B0** | **B0** | **0.9694** | **0.9804** | **44.35%** | **66.33%** | **97.73%** | **98.09%** | 0.1834 | 0.1911 | 136.7 | 1039 | 2.58 |
| RF200 B1 | B1 | 0.8153 | 0.8282 | 0.47% | 30.42% | 30.58% | 83.06% | 0.1959 | 0.1975 | 186.1 | 1419 | 2.38 |
| RF300 B0 | B0 | 0.9371 | 0.9736 | 1.11% | 23.43% | 66.89% | 97.75% | 0.1951 | 0.1971 | 392.1 | 1045 | 2.37 |
| XGB300 B0 | B0 | 0.9006 | 0.9601 | 0.00% | 20.57% | 20.59% | 95.59% | 0.1438 | 0.2353 | 1.4 | 1084 | 0.03 |
| XGB300 B1 | B1 | 0.9664 | 0.9676 | 95.34% | 95.36% | 95.36% | 95.68% | 0.1051 | 0.2383 | 2.3 | 1535 | 0.03 |
| XGB400 B0 | B0 | 0.9208 | 0.9796 | 0.03% | 0.03% | 0.03% | 97.70% | 0.1621 | 0.0543 | 1.4 | 1097 | 0.03 |

The matched feature experiment shows a strong family interaction: B1 **hurts RF200** at the 1% FPR cap (97.73% to 30.58%) and **helps XGB300** (20.59% to 95.36%). RF300 B0 performs worse than RF200 B0 at that cap despite its deeper, larger forest and much longer fit. XGB400 B0 stopped at best iteration 0 and provides an especially poor constrained point despite ROC-AUC 0.9796; ROC alone would hide its score clumping near the boundary. Only one held-out development day exists, so cross-day generalisation of B1 remains unmeasured.

## Probability scale, day shift and subtype support

For the unchanged Phase 3A RF, the Thursday benign median score is about 0.00000155 and the attack median is 0.03647; the attack 99th percentile is 0.06959. For Phase 3A XGBoost those medians are 0.11761 and 0.17624, with attack 99th percentile 0.21807. Both families therefore place almost every Thursday attack below 0.5. Their 0.5 recalls are 0 and 2/71,907 respectively, yet the RF can separate many benign and attack rows at a lower threshold. The primary failure is operating probability scale; distribution shift and feature choice also matter. The RF training-day attack medians are 1.0 on Tuesday and Wednesday, versus 0.03647 on Thursday. XGBoost's are about 0.885 on the training attack days versus 0.176 on Thursday. These training scores are **in-sample** and do not estimate generalisation. The logistic Tuesday and Wednesday attack medians are 0.626 and 0.990, versus 0.049 on Thursday.

Thursday's 71,907 attacks contain 71,767 `Infiltration - Portscan` rows, a subtype absent from training. At RF200 B0's 1% FPR point it detects 70,221/71,767 of these. The much smaller groups are 33/36 `Infiltration`, 1/73 web brute force, 3/13 SQL injection and 18/18 XSS. All Thursday attack labels are absent from Monday–Wednesday. Aggregate recall is therefore dominated by one unseen subtype and does not establish broad unknown-attack detection. The complete benign/attack quantiles, 15-bin histograms, empirical CDFs, per-day profiles, per-subtype scores and reliability bins are in `analysis-v15/analysis.json` and each model's `diagnostic.json`.

## Calibration feasibility

Monday has 371,621 benign and **zero attacks**. Tuesday has 6,933 attacks; Wednesday has 171,645, with different subtype composition. Leave-one-day-out calibration cannot provide a two-class Monday holdout, and holding out either attack day leaves only one attack day for fitting. No random row split was substituted. Independent grouped out-of-fold probability calibration is **not defensible** from these groups. The selected RF remains uncalibrated.

For diagnostic comparison only, sigmoid and isotonic calibrators were fitted on Thursday predictions and measured on **those same rows**. Their numbers are in-sample calibration fit, not unbiased reliability evidence. The Phase 3A RF raw Brier/ECE are 0.18519/0.19185; Thursday-fitted sigmoid gives 0.01867/0.02749 and isotonic 0.01165/approximately 0. The near-zero isotonic ECE is a property of fitting the bins on the evaluated data; it is not a deployable result. XGBoost raw Brier/ECE are 0.14614/0.23562, Thursday-fitted sigmoid 0.03463/0.05476 and isotonic 0.02635/approximately 0. Logistic raw 0.17215/0.17317 changes to sigmoid 0.14578/0.20546 and isotonic 0.12365/approximately 0. Logistic's sigmoid ECE worsens even while Brier improves, showing why a shift above 0.5 is not a reliability criterion. The baseline sigmoid intercept/slope on logit scores are RF 5.3448/0.9320, XGBoost 17.2805/10.4313 and logistic -0.1472/0.3202. These fits use Thursday labels and inherit its development bias. Fixed-bin Brier reliability, resolution, uncertainty and within-bin residual are saved; the residual prevents treating the binned reconstruction as an exact decomposition.

## Resources and selection

The RF and XGBoost small resource smoke fits succeeded before the six full fits. RF full fits used four workers, took 136.7–392.1 seconds and peaked at 1,039–1,419 MiB process RSS. GPU fits ran sequentially on CUDA with best iterations 28, 23 and 0 for XGB300 B0, XGB300 B1 and XGB400 B0. The sampled per-process peak VRAM was 208, 248 and 82 MiB; sampled device use peaked at 232, 268 and 214 MiB. Peak sampled GPU utilisation was 2%, 21% and 0%, respectively, because the fits lasted only 1.4–2.3 seconds; these snapshots establish CUDA device use but are too sparse to characterise sustained utilisation. CPU-hosted prediction triggered XGBoost's device mismatch fallback warning, so its measured inference rate reflects that path.

The predeclared primary criterion is maximum Thursday attack recall at empirical FPR ≤1%. RF200 B0 wins at 97.7318%, versus 97.3376% for the simpler Phase 3A RF80. The tie order after primary recall is AP, MCC at selected threshold, stricter-budget recall, artifact bytes, then lexical ID. We froze the fitted RF200 B0 artifact and threshold together without refitting on Thursday. Its model SHA-256 is `2b844af0b36c3968b0d81b07d2d8527e0f35b5c03a97c397119cde9248163a20`. Selection and full Thursday reload parity are in `analysis-v15/selected_model_and_threshold.json`. The roughly 0.39 percentage-point recall gain is small relative to the 90 second extra fit time and unmeasured test variation; it is a development choice, not a production recommendation.
