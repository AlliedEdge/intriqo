# Phase 5C ensemble construction and benign operating points

Phase 5C froze five executable fusion candidates from the existing RF, XGBoost, L16 and L1 models. The protocol designated **A, equal-weight RF + XGBoost + L16, at the 0.1% benign budget** as primary before fusion. The machine protocol records all four source checkpoint fingerprints. Fitting in this phase consisted of estimating the empirical percentile references for B/E and setting benign thresholds. The base scores retain their original float32 values. [Protocol](ENSEMBLE_PROTOCOL.md)

The 74,058 saved tree scores joined one-to-one by observation ID. For each LSTM score position, the sealed selection matrix identified the target. Its features matched the final context step exactly. Reconstructing the stream in native receipt order reproduced every sealed history index and length using the Phase 5A builder. There were 102 cold starts. The CUDA reload reproduced all four original score vectors exactly over the whole selection cohort. The rebuilt reference and threshold cohorts also used the reloaded L16 checkpoint.

## Chronological reference and threshold support

The initial split required complete original prefixes and retained 17,235 early rows and zero late rows. The prospective protocol allowed rebuilding each retained history independently. The pre-fusion clarification exercised that option on the same group assignments and purge rules.

| Step | Excluded cumulatively | Retained |
|---|---:|---:|
| Receipt midpoint and ±120-second packet interval embargo | 5,125 | 68,933 |
| Endpoint pair assignment and connection / source identity purge | 38,189 | 35,869 |
| Rebuild histories from retained records on each side | 38,189 | 35,869 |

The early reference contains **17,235** observations and 50 cold starts. The later threshold population contains **18,634** observations and 52 cold starts. Packet intervals and receipt positions respect the chronological cut. Observation IDs, unordered endpoint pairs, connection groups, source annotation IDs and rebuilt context rows have zero overlap across sides. A/C/D use the full original selection cohort. B/E use the rebuilt histories and the disjoint cohorts.

## Frozen thresholds

Each threshold is shown rounded for reading. The artifact stores the exact float32 value and uses inclusive comparison. Entries show **threshold / false positives / empirical FPR**.

| Candidate | Benign N | 0.1% | 0.5% | 1% |
|---|---:|---:|---:|---:|
| A · mean of RF, XGBoost, L16 | 74,058 | 0.381908268 / 74 / 0.099922% | 0.057422865 / 370 / 0.499608% | 0.025100760 / 739 / 0.997867% |
| B · mean of three percentiles | 18,634 | 0.990494192 / 18 / 0.096598% | 0.977806866 / 93 / 0.499088% | 0.966096163 / 186 / 0.998175% |
| C · mean of RF and XGBoost | 74,058 | 0.547527015 / 74 / 0.099922% | 0.062585823 / 369 / 0.498258% | 0.031486206 / 740 / 0.999217% |
| D · mean of RF, XGBoost, L1 | 74,058 | 0.650982022 / 74 / 0.099922% | 0.059465319 / 370 / 0.499608% | 0.035324026 / 740 / 0.999217% |
| E · maximum of three percentiles | 18,634 | 0.999361813 / 18 / 0.096598% | 0.998027325 / 87 / 0.466888% | 0.996286690 / 186 / 0.998175% |

The maximum percentile hit a tie at the 0.5% budget and admitted 87 of a possible 93 flags. The mean percentile reached 93. On the same rebuilt support, descriptive raw A admitted 18, 93 and 184 at thresholds 0.377245605, 0.091215320 and 0.031875148. This comparison controls for which rows and histories entered the experiments. The primary population and thresholds are those in row A.

| Candidate | Median score | 99th percentile | Distinct scores |
|---|---:|---:|---:|
| A | 4.32418e-5 | 0.025100758 | 5,964 |
| B | 0.495048821 | 0.966076965 | 16,049 |
| C | 6.48627e-5 | 0.031486203 | 5,731 |
| D | 4.32418e-5 | 0.035310288 | 16,444 |
| E | 0.710792005 | 0.996267473 | 5,455 |

RF had 46,914 exact zeros. On the later cohort its zero-score tie maps to percentile 0.313983 and contains 12,008 rows. XGBoost had 5,197 distinct scores and a largest tie of 9,201 on the original cohort. L16 had 68,824 distinct values and a median of 1.138e-16, with no scores at either endpoint. On the later cohort one L16 score fell below the early reference minimum and mapped to 0. No reference component mapped to 1. The empirical reference changes score scale and ties and represents rank relative to benign reference traffic.

At the constituents' own 0.1% operating points RF and XGBoost shared 61 benign flags. RF and L16 shared 3, XGBoost and L16 shared 4, and L1 and L16 shared 4. At 1% those counts were 467, 65, 45 and 32. All pairwise counts, joint flag patterns, tie sizes, saturation counts and quantiles are retained for all budgets. [Detailed results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/fusion_metrics.json)

Every threshold cohort is benign and drawn from one January acquisition. These budgets measure observed false positives on the selection cohorts. Attack-bearing grouped validation and formal corpus admission remain **BLOCKED**. Longer-context benefit, ensemble superiority, new-network generalisation and publication readiness require separate evidence.
