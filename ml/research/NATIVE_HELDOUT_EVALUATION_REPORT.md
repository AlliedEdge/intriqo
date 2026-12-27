# Frozen February native held-out evaluation

At the predeclared **0.1% development budget**, the primary ensemble A detected **51,917** of 51,927 attacks (99.981%) and flagged **24,167** of 913,965 benign observations (2.644% FPR). The reference RF detected **51,703** (99.569%) with **24,049** false positives (2.631% FPR). 33 of all 33 frozen operating points exceeded their February FPR caps. A exceeded the primary cap. RF exceeded that cap.

The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status.

## Frozen operating points

| Model | Dev budget | TP | FP | TN | FN | Recall | February FPR | Cap met |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.100% | 662 | 1,486 | 912,479 | 51,265 | 1.275% | 0.163% | No |
| Logistic regression | 0.500% | 27,051 | 20,579 | 893,386 | 24,876 | 52.094% | 2.252% | No |
| Logistic regression | 1.000% | 35,396 | 28,341 | 885,624 | 16,531 | 68.165% | 3.101% | No |
| Scikit-learn RF | 0.100% | 51,703 | 24,049 | 889,916 | 224 | 99.569% | 2.631% | No |
| Scikit-learn RF | 0.500% | 51,920 | 26,646 | 887,319 | 7 | 99.987% | 2.915% | No |
| Scikit-learn RF | 1.000% | 51,922 | 30,403 | 883,562 | 5 | 99.990% | 3.326% | No |
| CUDA XGBoost | 0.100% | 51,794 | 24,087 | 889,878 | 133 | 99.744% | 2.635% | No |
| CUDA XGBoost | 0.500% | 51,917 | 26,710 | 887,255 | 10 | 99.981% | 2.922% | No |
| CUDA XGBoost | 1.000% | 51,919 | 29,868 | 884,097 | 8 | 99.985% | 3.268% | No |
| CUDA cuML RF | 0.100% | 51,062 | 22,127 | 891,838 | 865 | 98.334% | 2.421% | No |
| CUDA cuML RF | 0.500% | 51,891 | 26,673 | 887,292 | 36 | 99.931% | 2.918% | No |
| CUDA cuML RF | 1.000% | 51,898 | 30,132 | 883,833 | 29 | 99.944% | 3.297% | No |
| LSTM-L1 | 0.100% | 45,012 | 14,909 | 899,056 | 6,915 | 86.683% | 1.631% | No |
| LSTM-L1 | 0.500% | 51,888 | 27,605 | 886,360 | 39 | 99.925% | 3.020% | No |
| LSTM-L1 | 1.000% | 51,904 | 29,663 | 884,302 | 23 | 99.956% | 3.246% | No |
| LSTM-L16 | 0.100% | 50,793 | 21,744 | 892,221 | 1,134 | 97.816% | 2.379% | No |
| LSTM-L16 | 0.500% | 51,927 | 32,243 | 881,722 | 0 | 100.000% | 3.528% | No |
| LSTM-L16 | 1.000% | 51,927 | 35,227 | 878,738 | 0 | 100.000% | 3.854% | No |
| A · raw mean | 0.100% | 51,917 | 24,167 | 889,798 | 10 | 99.981% | 2.644% | No |
| A · raw mean | 0.500% | 51,921 | 26,392 | 887,573 | 6 | 99.988% | 2.888% | No |
| A · raw mean | 1.000% | 51,921 | 29,173 | 884,792 | 6 | 99.988% | 3.192% | No |
| B · percentile mean | 0.100% | 51,921 | 25,968 | 887,997 | 6 | 99.988% | 2.841% | No |
| B · percentile mean | 0.500% | 51,925 | 32,756 | 881,209 | 2 | 99.996% | 3.584% | No |
| B · percentile mean | 1.000% | 51,926 | 35,135 | 878,830 | 1 | 99.998% | 3.844% | No |
| C · two trees | 0.100% | 51,841 | 24,165 | 889,800 | 86 | 99.834% | 2.644% | No |
| C · two trees | 0.500% | 51,919 | 26,633 | 887,332 | 8 | 99.985% | 2.914% | No |
| C · two trees | 1.000% | 51,920 | 30,019 | 883,946 | 7 | 99.987% | 3.284% | No |
| D · L1 mean | 0.100% | 51,785 | 24,136 | 889,829 | 142 | 99.727% | 2.641% | No |
| D · L1 mean | 0.500% | 51,919 | 27,369 | 886,596 | 8 | 99.985% | 2.995% | No |
| D · L1 mean | 1.000% | 51,920 | 29,640 | 884,325 | 7 | 99.987% | 3.243% | No |
| E · percentile max | 0.100% | 51,834 | 23,932 | 890,033 | 93 | 99.821% | 2.618% | No |
| E · percentile max | 0.500% | 51,921 | 25,328 | 888,637 | 6 | 99.988% | 2.771% | No |
| E · percentile max | 1.000% | 51,921 | 28,184 | 885,781 | 6 | 99.988% | 3.084% | No |

The complete table includes exact thresholds, development FPR and support, accuracy, precision, specificity, FNR, binary and macro F1, balanced accuracy, MCC and false positives per 10,000 benign observations. [Operating-point CSV](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/operating_points.csv)

## Ranking and reliability

| Model | ROC-AUC | Tie-aware AP | Brier | Distinct float32 scores | Exact 0 / 1 |
| --- | --- | --- | --- | --- | --- |
| Logistic regression | 0.95385 | 0.49288 | 0.098350 | 613,254 | 898 / 918 |
| Scikit-learn RF | 0.99403 | 0.88615 | 0.021731 | 50,035 | 555,999 / 0 |
| CUDA XGBoost | 0.99483 | 0.90193 | 0.023513 | 33,447 | 0 / 0 |
| CUDA cuML RF | 0.99466 | 0.89991 | 0.012902 | 16,399 | 64,413 / 13,498 |
| LSTM-L1 | 0.99338 | 0.87408 | 0.025231 | 473,064 | 0 / 131 |
| LSTM-L16 | 0.99614 | 0.92461 | 0.021347 | 500,349 | 0 / 0 |
| A · raw mean | 0.99531 | 0.91267 | — | 90,243 | 0 / 0 |
| B · percentile mean | 0.99630 | 0.92344 | — | 90,116 | 0 / 10,274 |
| C · two trees | 0.99440 | 0.89597 | — | 61,046 | 0 / 0 |
| D · L1 mean | 0.99448 | 0.89723 | — | 188,021 | 0 / 0 |
| E · percentile max | 0.99108 | 0.76393 | — | 17,821 | 0 / 60,559 |

Ranking metrics measure score ordering across cutoffs. Operating metrics use the frozen thresholds. Brier scores and equal-width reliability bins are descriptive for constituent outputs. The weighted classifiers have no validated probability calibration. Empirical percentile fused scores measure benign-reference position, and the fusion results have no probability interpretation. [Reliability bin counts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/reliability.csv) · [Quantiles and ties by class and family](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/score_distributions.csv) · [Exact ROC and PR curve tables](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/curves)

## Runtime

End-to-end scoring, including preflight and prediction shard writes, took **277.03 s** (3,487 observations/s). Analysis of saved scores took 10.08 s. Window gathering took 2.54 s. The 11 score columns and their observation IDs occupied 35,355,377 bytes across 59 atomic Parquet shards. All six reload fixtures matched the saved scores exactly. The preflight verified 965,892 windows.

| Model | Total inference s | Mean batch ms | Rows per inference s |
| --- | --- | --- | --- |
| Logistic regression | 3.428 | 1.817 | 281,725 |
| Scikit-learn RF | 197.936 | 104.895 | 4,880 |
| CUDA XGBoost | 8.169 | 4.329 | 118,240 |
| CUDA cuML RF | 5.638 | 2.988 | 171,314 |
| LSTM-L1 | 8.062 | 4.272 | 119,814 |
| LSTM-L16 | 17.541 | 9.296 | 55,065 |

| Process | Peak RSS MiB | Sampled peak VRAM MiB |
| --- | --- | --- |
| parent | 1,746.8 | 96 |
| lstm | 1,320.3 | 210 |
| cuml | 1,095.7 | 124 |

Sampled RTX 4050 utilisation reached 6% (median 3.0%) and total device memory peaked at 462 MiB. These are shared device readings. The process peaks are separate measurements. CUDA XGBoost used the established host-array DMatrix path. The measurements cover offline prepared features and windows. Sustained live packet processing requires separate evidence. [Runtime summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/runtime_summary.json)

[ROC figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/roc.pdf) · [Precision–recall figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/pr.pdf) · [Operating-point figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/frozen_operating_points.pdf) · [Confusion matrices](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/confusion_primary_reference.pdf) · [Runtime figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/inference_resources.pdf)

## Interpreting the frozen operating budgets

The primary threshold of `0.38190826773643494` allowed at most 913 false positives among the 913,965 February benign observations. A produced 23,254 above that allowance. Its false-positive rate rose from 0.100% on January benign selection to 2.644% in February. About 31.76% of A’s alerts were false alarms. At the two larger budgets A detected 51,921 and 51,921 attacks. Moving between those two frozen operating points produced 2,781 additional benign alerts with the same number of attack detections.

February attack prevalence was 5.376%. Exact score groups contribute one precision step to AP. The grouped sweep was independently checked using attack-score multiplicities and binary searches over sorted benign scores. The ROC integral and grouped PR steps also matched the ranking estimates. Average precision weights precision by the increment in recall at each tied group. Its no-skill prevalence baseline is 5.376%. ROC-AUC and AP can be high even when a low false-alarm budget fails to transfer.

RF has 555,999 exact zeros and 555,999 observations in its largest tied group. The maximum percentile rule E produced 60,559 exact ones. Score ties reduce the granularity of threshold decisions. The six constituent reliability tables use equal-width tenths with the upper endpoint included in the final bin. Brier is the mean squared deviation from the binary target and equal-width ECE is the support-weighted absolute gap between each bin’s mean score and attack fraction.

Fusion time summed over saved shards was 2.703 seconds. A took 0.0408 s, B 1.4980 s, C 0.0197 s, D 0.0204 s and E 1.1239 s. Constituents were reused across candidates. Process RAM sampling began after scoring started, and the parent also recorded its OS high-water mark. The scoring wall clock includes preflight and prediction writes. Saved-score audit and figure generation ran separately.

The study used one acquisition with correlated flows, source-derived labels and shared simulation ancestry. Count changes are descriptive. Published tables use the verified saved-score analysis. The first auxiliary ranking check stopped on disagreement. The later paired-count and bin consistency checks identified draft discrepancies. The corrected analysis uses class-specific contingency cells and scalar bin means, with an independent audit against sealed scores. [Audit addendum](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/consumption_addendum.json)
