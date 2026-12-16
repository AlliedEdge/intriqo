# Phase 3A handoff — supervised benchmark training

Date: 2026-12-16. **Track A completed:** four actual corrected-CIC benchmark classifiers were trained, evaluated on frozen Thursday development validation, saved and reloaded. **Track B native admission remains BLOCKED** under Phase 2C. These models are `RESEARCH_BENCHMARK_ONLY`, with no native Intriqo feature or deployment compatibility. See the [training report](BASELINE_TRAINING_REPORT.md), [scope amendment](TRACK_SCOPE_AMENDMENT.md), [feature contract](BENCHMARK_FEATURE_CONTRACT.md) and [split protocol](BENCHMARK_SPLIT_PROTOCOL.md).

The corrected CICIDS2017 local ZIP SHA256 is `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883`. Monday–Thursday CSVs byte-match local ZIP members, but the [authors' release index](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) provides no independently authenticated digest. The common 91-column schema passed validation. The [authors' Attempted-label documentation](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html) describes multiple semantics, so 7,912 attempted rows were excluded from the primary binary target and preserved as source evidence. Five rows with nonfinite or float32-overflow B1 predictors were quarantined. No exact duplicate or conflicting-label identity was found.

Frozen split: Monday–Wednesday **1,184,424 train** (1,005,846 benign; 178,578 attack), Thursday **360,078 validation** (288,171; 71,907). Friday internal test and CSECICIDS2018 external candidate stayed sealed. This is a day-aware benchmark split within one environment, not evidence of independent deployment generalisation. All models used the same 18 B0 float32 behaviour features; the broader 43-column B1 contract is prepared for later ablation. Neither is native F0/F1.

| Model | ROC-AUC | Average precision | Attack recall at 0.5 | Binary F1 | Train time |
|---|---:|---:|---:|---:|---:|
| Dummy | .500 | .200 | 0 | 0 | .08 s |
| Logistic | .703 | .403 | .0639 | .1106 | 12.72 s |
| Random Forest | .974 | .948 | 0 | 0 | 46.84 s |
| XGBoost CUDA | .958 | .873 | .000028 | .000055 | 1.29 s |

Thursday's dominant attack label (`Infiltration - Portscan`) is absent from training. RF/XGBoost rank attacks well but almost never cross the untouched 0.5 threshold; their raw probabilities are uncalibrated. These are weak cross-day detection results, despite strong ranking metrics. Full confusion matrices, accuracy, balanced accuracy, precision, macro F1, MCC, FPR, FNR, Brier score, artifact sizes, throughput and source-label behaviour are in the [training report](BASELINE_TRAINING_REPORT.md) and [machine-readable summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1/training_summary.json). A scikit-learn AP anomaly was corrected using a tie-aware explicit calculation; the [correction receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/metric_correction.json) preserves the original erroneous value.

The separate research environment ran Python 3.14.6, scikit-learn 1.9.0, XGBoost 3.1.2 and PyArrow 23.0.1. A real CUDA smoke fit succeeded. Full training took **66.89 s wall**, peaked at **1.34 GiB RSS** and sampled **172 MiB** GPU memory during XGBoost. Preparation took **102.83 s wall**, peak **159 MiB RSS**. The [prepared Parquet](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-v1), [trained models](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1), [split manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1/split_manifest.json) and [environment receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/environment.json) are outside Git. All four saved estimators reproduced fixture predictions after reload. Validation predictions are not stacking training data.

From `ml/`, reproduce with a **new output directory** and the isolated research environment:

```bash
RESEARCH_PY=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python
PYTHONPATH=src "$RESEARCH_PY" -m intriqo_ml.research.cic_benchmark --config configs/research/cic_benchmark_v1.json --output /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-recheck-001
PYTHONPATH=src OPENBLAS_NUM_THREADS=4 OMP_NUM_THREADS=4 "$RESEARCH_PY" -m intriqo_ml.research.cic_train --config configs/research/cic_benchmark_v1.json --prepared /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-recheck-001 --output /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-recheck-001
PYTHONPATH=src "$RESEARCH_PY" -m pytest -q tests/unit/test_cic_benchmark.py
```

Remaining work: investigate cross-day probability shift and calibration **within development groups**, run grouped out-of-fold predictions before stacking, assess attempted-label sensitivity, and qualify a truly independent external evaluation. Keep Friday/CSEC sealed until a later evaluation phase. Temporal LSTM and native deployment remain blocked; no model or production worker was modified for deployment.
