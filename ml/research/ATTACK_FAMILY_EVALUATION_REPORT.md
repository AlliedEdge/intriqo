# Binary attack-family evaluation

The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status.

Exploits, Fuzzers, Reconnaissance account for 43,908 of 51,927 attack targets (84.557%). They account for 43,903 of A’s 51,917 primary detections (84.564%). Aggregate recall is therefore weighted heavily by these families. Per-family recall describes detection of a binary attack label within each source family. The smallest families have less support, so a few observations can change their recall materially.

| Model | Analysis (260) | Backdoors (301) | DoS (2,943) | Exploits (19,448) | Fuzzers (14,699) | Generic (3,103) | Reconnaissance (9,761) | Shellcode (1,279) | Worms (133) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic regression | 3 · 1.154% | 2 · 0.664% | 54 · 1.835% | 314 · 1.615% | 118 · 0.803% | 135 · 4.351% | 20 · 0.205% | 8 · 0.625% | 8 · 6.015% |
| Scikit-learn RF | 260 · 100.000% | 301 · 100.000% | 2,924 · 99.354% | 19,372 · 99.609% | 14,593 · 99.279% | 3,086 · 99.452% | 9,759 · 99.980% | 1,275 · 99.687% | 133 · 100.000% |
| CUDA XGBoost | 259 · 99.615% | 301 · 100.000% | 2,923 · 99.320% | 19,366 · 99.578% | 14,691 · 99.946% | 3,081 · 99.291% | 9,761 · 100.000% | 1,279 · 100.000% | 133 · 100.000% |
| CUDA cuML RF | 169 · 65.000% | 300 · 99.668% | 2,876 · 97.723% | 19,085 · 98.133% | 14,460 · 98.374% | 3,075 · 99.098% | 9,751 · 99.898% | 1,213 · 94.840% | 133 · 100.000% |
| LSTM-L1 | 34 · 13.077% | 276 · 91.694% | 2,280 · 77.472% | 17,065 · 87.747% | 11,811 · 80.352% | 2,449 · 78.924% | 9,750 · 99.887% | 1,221 · 95.465% | 126 · 94.737% |
| LSTM-L16 | 189 · 72.692% | 300 · 99.668% | 2,928 · 99.490% | 19,374 · 99.619% | 13,780 · 93.748% | 3,077 · 99.162% | 9,736 · 99.744% | 1,276 · 99.765% | 133 · 100.000% |
| A · raw mean | 260 · 100.000% | 301 · 100.000% | 2,941 · 99.932% | 19,444 · 99.979% | 14,698 · 99.993% | 3,100 · 99.903% | 9,761 · 100.000% | 1,279 · 100.000% | 133 · 100.000% |
| B · percentile mean | 260 · 100.000% | 301 · 100.000% | 2,941 · 99.932% | 19,446 · 99.990% | 14,699 · 100.000% | 3,101 · 99.936% | 9,761 · 100.000% | 1,279 · 100.000% | 133 · 100.000% |
| C · two trees | 260 · 100.000% | 301 · 100.000% | 2,928 · 99.490% | 19,398 · 99.743% | 14,692 · 99.952% | 3,089 · 99.549% | 9,761 · 100.000% | 1,279 · 100.000% | 133 · 100.000% |
| D · L1 mean | 260 · 100.000% | 301 · 100.000% | 2,925 · 99.388% | 19,359 · 99.542% | 14,688 · 99.925% | 3,081 · 99.291% | 9,759 · 99.980% | 1,279 · 100.000% | 133 · 100.000% |
| E · percentile max | 260 · 100.000% | 301 · 100.000% | 2,933 · 99.660% | 19,398 · 99.743% | 14,670 · 99.803% | 3,099 · 99.871% | 9,761 · 100.000% | 1,279 · 100.000% | 133 · 100.000% |

Cells show detected attacks and recall at the frozen 0.1% development operating points. The full table contains all 297 model/budget/family combinations with support, detections and misses. [Family metrics CSV](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/family_recall.csv) · [Family score distributions](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/score_distributions.csv) · [Recall heatmap](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/attack_family_recall.pdf)

At the primary point, the ten misses comprised four Exploits, three Generic, two DoS and one Fuzzers observation. The other five families had complete detection on this prefix. Worms had 133 targets, so one changed decision shifts its family recall by 0.75 percentage points. Family mixtures also influence pooled F1 and average precision. The source supports the measurement of binary IDS detection within each family. A family label is absent from the scoring inputs.
