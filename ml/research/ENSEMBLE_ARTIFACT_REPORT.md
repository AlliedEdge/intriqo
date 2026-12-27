# Phase 5C artifact and runtime verification

The freeze binds the five candidates and 15 thresholds to the exact constituent checkpoints, normalisation files, F1-no-IAT feature order, bounded order-only sequence policy, float32 score contract and sorted reference vectors. It also binds the authorised January source inputs and scorer implementation. Verification reloads the configuration and compares every saved score and threshold decision via the same public aggregation API. The manifest SHA-256 is `2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a`. [Freeze](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/manifest.json) · [Verification](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/verification_manifest.json)

| Artifact | Bytes |
|---|---:|
| RF joblib | 14,346,153 |
| XGBoost UBJSON | 456,866 |
| L16 final checkpoint including optimiser | 2,612,810 |
| L1 final checkpoint including optimiser | 2,612,810 |
| Two normalisation archives | 1,940 |
| Ensemble configuration | 12,057 |
| Three percentile references | 207,204 |
| Freeze manifest | 4,740 |

## Numerical verification

The CUDA path reproduced all 74,058 saved scores for each constituent exactly. All five combined score vectors and all 15 operating-point decisions reproduced exactly after reload on their respective benign threshold cohorts. The end-to-end replay rebuilt history from qualified records and reproduced primary A's score for every target. A separate single-call test covered 107 targets near the three cutoffs or at cold start. Its maximum score drift was 1.96e-5, with zero flips at the three A cutoffs on that fixture.

| CPU vs CUDA | Maximum absolute score drift | Flips at 0.1% / 0.5% / 1% |
|---|---:|---:|
| RF | 0 | 0 / 0 / 0 |
| XGBoost | 5.96e-8 | 0 / 0 / 0 |
| L1 | 2.39e-3 | 0 / 4 / 0 |
| L16 | 7.50e-4 | 1 / 0 / 1 |
| A | 2.50e-4 | 0 / 1 / 0 |
| B | 3.11e-3 | 0 / 0 / 0 |
| C | 5.96e-8 | 0 / 0 / 0 |
| D | 7.98e-4 | 1 / 0 / 1 |
| E | 7.66e-3 | 0 / 0 / 0 |

CPU has measurable decision drift. The research scorer uses the same CUDA LSTM backend as the freeze. Among the 73,718 L16 scores at or below 1e-13, maximum absolute and relative CPU differences were 1.86e-16 and 0.323%. L16's 0.5% and 1% standalone thresholds remain representable in float32 at about 3.48e-14 and 3.37e-15. These results give no basis to treat another backend or batch size as universally decision equivalent. [Score and parity receipts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/fusion_metrics.json)

## Measured runtime

The benchmark used the original sklearn / XGBoost environment and an RTX 4050 PyTorch 2.14.1+cu130 worker. XGBoost retains its CUDA configuration and emits its expected DMatrix warning for host inputs. No CUDA array provider was required. Model timing includes the adapter and host-to-worker transfers where applicable.

| Measurement | Single observation | Batch of 512 |
|---|---:|---:|
| Complete A median | 76.90 ms | 86.75 ms |
| Complete A p95 | 116.73 ms | 137.87 ms |
| Complete A throughput at mean latency | 13.25 rows/s | 5,676 rows/s |
| Sequence construction and packing, stage mean | 0.36 ms | 28.55 ms |
| Constituent inference and adapters, stage mean | 76.54 ms | 56.51 ms |
| Aggregation and threshold decision, stage mean | 0.26 ms | 0.32 ms |

Complete A includes record validation, history, packing, all three model calls and decisions. The three stage timings are a separate warmed benchmark. Isolated full-selection calls took 0.193 s for RF and 0.044 s for XGBoost, each called once over the matrix. L1 took 0.316 s and L16 0.621 s in 512-row batches with input packing. Full ensemble replay took 13.06 s. These are local measurements and exclude loading source tables and process start.

The parent and LSTM worker process peaks were 1,030,940 KiB and 1,385,948 KiB RSS, measured separately. Sampled GPU device memory peaked at 334 MiB with 96 MiB attributed to the parent in the complete run. The isolated reload recorded a worker peak of 212 MiB. The figures represent sampled peaks and avoid adding unsynchronised process measurements. [Complete benchmark](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/benchmark.json) · [Isolated reload](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/reload_resources.json)

Twenty-one targeted tests passed. They cover exact ID joins, ties, extrema, saturation, cold starts, reset behavior, missing scores, deterministic aggregation, threshold decisions and verified artifact reload. The scorer takes prequalified records, uses bounded history and closes the scoring path on invalid input or missing constituent output. Its outputs are advisory research artifacts. [Tests](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05c/verified/tests.txt)
