# Phase 5B model and operating-point artifacts

The [frozen artifact manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05b/frozen_artifacts.json) binds both final-epoch PyTorch `state_dict`/optimizer checkpoints, train-only normalisation files, sequence-array seal, score files and threshold receipts. The checkpoint records the ordered 19-feature contract and sequence length; the frozen protocol records entity, reset, mask and context policies. Each model is 2,612,810 bytes on disk. CUDA reload fixture score differences were **zero** for both models at the declared 1e-6 maximum tolerance. CPU inference executed on the same fixture with maximum absolute differences 0.000285 (L1) and 0.000685 (L16), confirming practical CPU compatibility with minor backend differences.

| Model | 0.1% threshold / FP | 0.5% threshold / FP | 1% threshold / FP | Selection cold starts |
|---|---:|---:|---:|---:|
| L1 | 0.979071438 / 74 | 0.073115788 / 370 | 0.030690163 / 740 | 102 |
| L16 | 0.697333515 / 74 | 3.483375e-14 / 370 | 3.371877e-15 / 740 | 102 |

All thresholds are finite float32 values selected from 74,058 benign targets with `score >= threshold`, preserving tied score groups. The actual serving comparisons were verified after scores were saved and reloaded. Achieved FPRs are respectively 0.099922%, 0.499608% and 0.999217% for both models. The unusually small L16 cutoffs reflect its score distribution; they are not calibrated attack probabilities. Its median and additional score quantiles are in `threshold_receipt.json`.

| Model | Single-item CUDA inference | 512-item CUDA inference | Full selection scoring |
|---|---:|---:|---:|
| L1 | 0.570 ms/call | 0.806 ms/call; 635,032 rows/s | 0.550 s |
| L16 | 0.566 ms/call | 1.447 ms/call; 353,923 rows/s | 0.813 s |

The microbenchmarks time 50 warmed CUDA forward calls with synchronization and resident tensors; they exclude feature parsing, sequence building, transfer and Python serving overhead. The full-selection timing includes batch preparation and transfer. See each `training_report.json` for exact measurements, environment version (PyTorch 2.14.1+cu130, NVIDIA RTX 4050 Laptop GPU), RAM/VRAM and GPU telemetry. The frozen inputs are Phase 4C January artifacts only. Formal corpus admission remains **BLOCKED** and models **RESEARCH_ONLY**.
