# Phase 4D native classifier training report

The [v3 prospective protocol](NATIVE_TRAINING_PROTOCOL_V3.md) was frozen before these fits. All four models trained on the same 381,009 Phase 4C prefix31 F1-no-IAT rows (371,318 benign; 9,691 attack), with the same ordered 19 float32 features. No diagnostic file was opened by the fit path. The historic Phase 4C two-class selection gate remains blocked. The [frozen model manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04d/frozen_models.json) was written after all four fits and before diagnostic access.

| Model | Backend / format | Fit seconds | Peak process RAM (MiB) | Model (MB) | Sampled peak GPU load / process VRAM |
|---|---|---:|---:|---:|---|
| Logistic Regression | CPU / joblib | 9.073 | 507.6 | 0.002 | n/a |
| scikit-learn RF (reference) | CPU / joblib | 41.577 | 605.4 | 14.346 | n/a |
| XGBoost | CUDA histogram / UBJSON | 1.523 | 751.7 | 0.457 | 69% / 152 MiB |
| cuML RF | CUDA histogram / trusted pickle | 9.703 | 1819.4 | 31.026 | 96% / 314 MiB |

The GPU monitor sampled at 0.2 seconds during each CUDA fit. XGBoost produced six samples (peak device memory 174 MiB); cuML produced 32 (peak device memory 334 MiB). Both monitors reported zero sampling errors. XGBoost retained `device=cuda` in the booster config. Its installed XGBoost/scikit-learn combination needed the classifier type tag set explicitly for model save/load; a first failed save run is preserved as `xgb_cuda.failed`, and the same frozen configuration was rerun successfully. XGBoost's CPU-array prediction path emitted a device-transfer warning; the fit backend remained CUDA. Fit process user/system CPU time, complete GPU samples, configurations, model sizes and hashes are in each `fit_report.json`.

All four saved models reloaded with **exact float32 score parity** on the first 128 training observations. The fixture predictions and their hashes are retained. The 74,058 benign selection rows were scored only after reload. Scores were cast to float32 before tie grouping and comparison. The selector used the lowest representable feasible `score >= threshold` cutoff and verified the actual count after reload.

| Model | 0.1% threshold / FP of 74 | 0.5% threshold / FP of 370 | 1% threshold / FP of 740 |
|---|---:|---:|---:|
| Logistic Regression | 0.999779463 / 74 | 0.917453825 / 370 | 0.875407338 / 740 |
| scikit-learn RF | 0.460095108 / 73 | 0.069174610 / 370 | 0.032682639 / 739 |
| XGBoost | 0.699796379 / 74 | 0.063846305 / 368 | 0.023309669 / 726 |
| cuML RF | 0.135001734 / 74 | 0.000654808 / 365 | 0.000050251 / 739 |

These are empirical benign false-positive cutoffs, **not** calibrated attack probabilities or detection-based model selection. Score quantiles, excluded tie boundaries, exact float32 thresholds, achieved FPRs and prediction hashes are in each model's `threshold_receipt.json` and `model_selection_predictions.parquet` under [Phase 4D artifacts](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_04d/). The freeze manifest binds all twelve thresholds, model hashes, feature order, score rule, label contract, metrics and comparison rules. Formal corpus admission remains **BLOCKED** and all models are **RESEARCH_ONLY**.
