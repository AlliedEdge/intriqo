# Heterogeneous ensemble comparison

At the predeclared **0.1% development budget**, the primary ensemble A detected **51,917** of 51,927 attacks (99.981%) and flagged **24,167** of 913,965 benign observations (2.644% FPR). The reference RF detected **51,703** (99.569%) with **24,049** false positives (2.631% FPR). 33 of all 33 frozen operating points exceeded their February FPR caps. A exceeded the primary cap. RF exceeded that cap.

The held-out February prefix covers chunks 1–26 in the UNSW-NB15 laboratory. The truncated chunk 27 is excluded. Earlier structural packet inspection and the Phase 4A annotation access deviation remain disclosed. Formal independent-network admission remains BLOCKED. Phase 6A granted LIMITED_EVALUATION_ONLY status.

At the primary budget, A and RF differed on 444 observations. The net changes for A versus RF were +214 attack detections and +118 false positives.

A averages RF, XGBoost and L16 raw scores. B averages the same constituents on the frozen benign percentile scale. C averages RF and XGBoost. D substitutes L1 in the three-model raw mean. E takes the maximum of the three percentiles. A, C, D and each individual model used 74,058 development benign targets. B and E used 18,634 later targets with 17,235 earlier reference rows.

| Left | Right | Dev budget | Left-only attack detections | Right-only attack detections | Left-only false positives | Right-only false positives | Total disagreements |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A · raw mean | Scikit-learn RF | 0.100% | 214 | 0 | 174 | 56 | 444 |
| A · raw mean | Scikit-learn RF | 0.500% | 1 | 0 | 576 | 830 | 1407 |
| A · raw mean | Scikit-learn RF | 1.000% | 0 | 1 | 1024 | 2254 | 3279 |
| A · raw mean | CUDA XGBoost | 0.100% | 123 | 0 | 89 | 9 | 221 |
| A · raw mean | CUDA XGBoost | 0.500% | 4 | 0 | 770 | 1088 | 1862 |
| A · raw mean | CUDA XGBoost | 1.000% | 2 | 0 | 814 | 1509 | 2325 |
| A · raw mean | LSTM-L16 | 0.100% | 1127 | 3 | 2760 | 337 | 4227 |
| A · raw mean | LSTM-L16 | 0.500% | 0 | 6 | 1363 | 7214 | 8583 |
| A · raw mean | LSTM-L16 | 1.000% | 0 | 6 | 3726 | 9780 | 13512 |
| LSTM-L16 | LSTM-L1 | 0.100% | 6477 | 696 | 7922 | 1087 | 16182 |
| LSTM-L16 | LSTM-L1 | 0.500% | 39 | 0 | 7262 | 2624 | 9925 |
| LSTM-L16 | LSTM-L1 | 1.000% | 23 | 0 | 10003 | 4439 | 14465 |
| A · raw mean | C · two trees | 0.100% | 76 | 0 | 58 | 56 | 190 |
| A · raw mean | C · two trees | 0.500% | 2 | 0 | 386 | 627 | 1015 |
| A · raw mean | C · two trees | 1.000% | 1 | 0 | 118 | 964 | 1083 |
| A · raw mean | D · L1 mean | 0.100% | 132 | 0 | 91 | 60 | 283 |
| A · raw mean | D · L1 mean | 0.500% | 2 | 0 | 110 | 1087 | 1199 |
| A · raw mean | D · L1 mean | 1.000% | 1 | 0 | 1154 | 1621 | 2776 |
| A · raw mean | B · percentile mean | 0.100% | 0 | 4 | 16 | 1817 | 1837 |
| A · raw mean | B · percentile mean | 0.500% | 2 | 6 | 1246 | 7610 | 8864 |
| A · raw mean | B · percentile mean | 1.000% | 1 | 6 | 3009 | 8971 | 11987 |
| B · percentile mean | E · percentile max | 0.100% | 87 | 0 | 2049 | 13 | 2149 |
| B · percentile mean | E · percentile max | 0.500% | 6 | 2 | 8254 | 826 | 9088 |
| B · percentile mean | E · percentile max | 1.000% | 6 | 1 | 9282 | 2331 | 11620 |

The left-only and right-only counts use identical observation IDs. A right-only attack detection is an extra miss for the left model. Compare recall alongside observed FPR. Flow correlation and one held-out acquisition prefix limit the paired results to descriptive comparisons. [Paired counts CSV](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/checked_metrics/paired_comparisons.csv) · [Comparison figure](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_06b/verified_figures/individual_ensemble.pdf)

## What changed at the primary operating point

A caught all 51,703 attacks caught by RF and 214 additional attacks. It raised 174 alerts on benign rows that RF cleared and avoided 56 RF false alarms. Against XGBoost the net change was 123 more detections and 80 more false positives. Against L16 the mean gained 1,127 detections, lost 3 and added a net 2,423 false alerts.

Compared with C, adding the L16 constituent in A coincided with 76 extra detections and two net extra false positives. Replacing D’s L1 with L16 in A coincided with 132 extra detections and 31 net extra false positives. The direction depends on the operating point. At 1%, A detected one fewer attack than RF while avoiding 1,230 false positives on balance.

B's percentile mean gained four detections over A with 1,801 more false positives. B had 87 extra detections and 2,036 more false positives than the percentile maximum E. B and E share a reference and smaller threshold cohort. A versus B reflects both the score transformation and different development cohorts. The predeclared A remains primary. All five fusion candidates exceeded all three budgets, which limits claims about the operational gain from fusion.
