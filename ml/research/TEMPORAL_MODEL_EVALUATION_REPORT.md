# Temporal model evaluation

The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status.

LSTM-L1 and LSTM-L16 used the same 965,892 targets. L16 had 145 cold starts and 963,771 full windows. The saved windows use receipt order with independent stream boundaries. They support an order-only temporal comparison without elapsed-time or early-detection claims.

| Model | ROC-AUC | Tie-aware AP | Dev budget | Recall | February FPR | False positives |
| --- | --- | --- | --- | --- | --- | --- |
| LSTM-L1 | 0.99338 | 0.87408 | 0.100% | 86.683% | 1.631% | 14,909 |
| LSTM-L1 | 0.99338 | 0.87408 | 0.500% | 99.925% | 3.020% | 27,605 |
| LSTM-L1 | 0.99338 | 0.87408 | 1.000% | 99.956% | 3.246% | 29,663 |
| LSTM-L16 | 0.99614 | 0.92461 | 0.100% | 97.816% | 2.379% | 21,744 |
| LSTM-L16 | 0.99614 | 0.92461 | 0.500% | 100.000% | 3.528% | 32,243 |
| LSTM-L16 | 0.99614 | 0.92461 | 1.000% | 100.000% | 3.854% | 35,227 |

At 0.1%, L16 detected 50,793 attacks with 21,744 false positives. L1 detected 45,012 attacks with 14,909 false positives. A versus D tests the corresponding substitution in raw fusion. Both contrasts use separately trained models and their original frozen operating points. Results on one correlated lab acquisition cannot isolate architecture, score scale and temporal signal. [L1 versus L16 figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/temporal_comparison.pdf) · [Paired counts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/paired_comparisons.csv)

At the primary point, L16 found 6,477 attacks missed by L1 and missed 696 that L1 detected. L16 added 7,922 false positives and avoided 1,087 for a net increase of 6,835. This moves recall up by 11.13 percentage points and FPR up by 0.75 percentage points. At 0.5% and 1% it detected all eligible attacks, with 4,638 and 5,564 additional false positives respectively. L16 had higher tie-aware AP than L1 on this acquisition. Its separately selected thresholds and higher observed FPR leave the magnitude of a history benefit at matched alert volume unresolved. The histories contain retired observations in receipt order. The sequence length provides no time horizon or early warning estimate.
