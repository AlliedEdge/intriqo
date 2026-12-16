# Phase 3A corrected-CIC supervised baseline report

Date: 2026-12-16. **Track A research benchmark only.** The native Intriqo corpus remains `BLOCKED` under Phase 2C. The [scope amendment](TRACK_SCOPE_AMENDMENT.md), [feature contract](BENCHMARK_FEATURE_CONTRACT.md), [split protocol](BENCHMARK_SPLIT_PROTOCOL.md) and [configuration](../configs/research/cic_benchmark_v1.json) were fixed before fitting. Friday CICIDS2017 and all CSECICIDS2018 observations stayed sealed.

## Source, preparation and split

The local `CICIDS2017_improved.zip` SHA256 is `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883`. Monday–Thursday extracted CSVs byte-match their local archive members; the [source receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/source_verification.json) gives individual SHA256 and sizes. The [authors' corrected release index](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) lists the archive but supplies no independently authenticated digest. Local agreement is therefore provenance evidence, not source authenticity proof. The four development CSVs share the validated 91-column schema. The [authors' label notes](https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html) use “Attempted” for heterogeneous conditions; the primary binary target excludes all explicit attempted labels and retains their original strings/categories in quarantine evidence.

| Day / role | Source rows | Eligible | Excluded attempted | Excluded nonfinite/float32 overflow | Eligible class support |
|---|---:|---:|---:|---:|---|
| Monday / train | 371,624 | 371,621 | 0 | 3 | 371,621 benign |
| Tuesday / train | 322,078 | 322,039 | 39 | 0 | 315,106 benign; 6,933 attack |
| Wednesday / train | 496,641 | 490,764 | 5,876 | 1 | 319,119 benign; 171,645 attack |
| Thursday / validation | 362,076 | 360,078 | 1,997 | 1 | 288,171 benign; 71,907 attack |

Total eligible: **1,184,424 train** (1,005,846 benign / 178,578 attack) and **360,078 validation** (288,171 / 71,907; 19.97% attacks). All 1,552,419 development rows were examined for explicit label and width validity; 7,912 attempted and five numeric-invalid rows were quarantined. The label-blind full-row fingerprint scan found zero exact duplicate copies, conflicting-label identities or cross-day identities. This check cannot prove that related but nonidentical flows lack shared ancestry. Train-day B0 diagnostics found no constant columns and six absolute Pearson correlations ≥0.99, primarily packet/byte/ACK counts; no feature was removed after inspecting them. Day groups are benchmark partitions within one environment, not independent networks.

Preparation wrote typed float32 predictors, labels and provenance to separate per-day Parquet files under [prepared-v1](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-v1). The 18 B0 predictors are the sole model inputs; 43 B1 columns were prepared but not selected for these baselines. Identity, ports, addresses, timestamp, day, attempted category and label never entered the model matrix. No imputation, scaling or sampling occurred before the split. Logistic scaling was fit on training rows only. The [preparation manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/prepared-v1/preparation_manifest.json), [split manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1/split_manifest.json) and [training feature diagnostic](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/training_feature_diagnostic.json) preserve these facts and hashes.
After training, the previously checked 91-column header was pinned by SHA256 in the config and the preparer was updated to fail on a different header; B0/B1 columns, selected rows, fitted models and predictions were unchanged. The split manifest distinguishes the loaded training-config snapshot from the current handoff config/code hashes.

## Development validation on Thursday

All four models trained on the **full eligible training population** with seed 71 and the same B0 matrix. Evaluation uses uncalibrated probabilities and an untouched 0.5 decision threshold; average precision (AP) is noninterpolated with tied scores evaluated as one threshold. Validation prevalence is unchanged.
Thursday also supplied XGBoost early stopping, so these are development/model-selection results, not an unbiased final test estimate.

| Model | Accuracy | Balanced accuracy | Precision | Recall | Binary F1 | Macro F1 | MCC | ROC-AUC | AP | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Dummy prior | .8003 | .5000 | 0 | 0 | 0 | .4445 | 0 | .5000 | .1997 | .1622 |
| Logistic + train-only scaler | .7946 | .5204 | .4090 | .0639 | .1106 | .4972 | .0940 | .7028 | .4033 | .1722 |
| Random Forest | .8003 | .5000 | 0 | 0 | 0 | .4445 | −.0012 | .9740 | .9478 | .1852 |
| XGBoost CUDA | .7986 | .4989 | .0032 | .000028 | .000055 | .4440 | −.0206 | .9582 | .8732 | .1461 |

| Model | TN / FP / FN / TP | FPR | FNR | Train wall | Model bytes | Inference rows/s |
|---|---:|---:|---:|---:|---:|---:|
| Dummy | 288,171 / 0 / 71,907 / 0 | 0 | 1 | .08 s | 417 | 120.3 M |
| Logistic | 281,529 / 6,642 / 67,310 / 4,597 | .02305 | .93607 | 12.72 s | 1,348 | 18.1 M |
| Random Forest | 288,169 / 2 / 71,907 / 0 | .0000069 | 1 | 46.84 s | 1,034,137 | 1.23 M |
| XGBoost | 287,544 / 627 / 71,905 / 2 | .00218 | .99997 | 1.29 s | 19,705 | 8.14 M |

The high RF/XGBoost ranking scores coexist with almost zero 0.5-threshold recall. Their probabilities are **raw, uncalibrated**; high ROC/AP must not be presented as successful attack detection at this threshold. Thursday attacks are overwhelmingly `Infiltration - Portscan` (71,767 of 71,907 attacks), absent from Monday–Wednesday training. At 0.5, Logistic detects 4,597 of those 71,767; RF detects zero; XGBoost detects zero, with two detections among 13 SQL Injection rows. Subcategory counts of 13–73 are descriptive only. See per-model `validation_source_label_metrics.json` under the [baseline run](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1).

**Metric correction:** installed scikit-learn 1.9.0 returned AP=1.0 for full-run Logistic predictions despite mixed labels at multiple score thresholds. An explicit tie-aware AP calculation yields **0.4033**. All validation metrics were recomputed from the saved float32 prediction Parquet; the [correction receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/metric_correction.json) records prior and corrected values. Model weights and predictions were unchanged.

## Training, artifacts and resources

Dummy uses the training prior; Logistic uses balanced class weights and converged before 500 iterations; RF uses 80 trees, max depth 14, leaf minimum 5, balanced subsample weights and four threads; XGBoost uses 120 maximum rounds, depth 5, histogram CUDA, regularisation, class ratio weighting and 12-round validation early stopping (best iteration 17). No hyperparameter search or threshold tuning occurred. The small deterministic smoke run preceded the full run. XGBoost's real GPU smoke fit used `cuda:0` / `grow_gpu_hist`; the full fit sampled up to **172 MiB** GPU memory. The full process used **66.89 s wall**, 204.31 CPU seconds and **1,408,608 KiB peak RSS**. Preparation used **102.83 s wall** and **162,996 KiB peak RSS**. Resource receipts and [environment](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/environment.json) are under the derived root. Python 3.14.6, NumPy 2.2.6, scikit-learn 1.9.0, XGBoost 3.1.2 and PyArrow 23.0.1 ran in a separate research venv; PyTorch was absent. The GPU is RTX 4050 with driver 595.112.07; no system CUDA driver was changed.

Each [model directory](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/baselines-v1) contains `model.joblib`, SHA256 artifact manifest, saved validation predictions and source-label metrics. Reloading all four models reproduced probabilities on a fixed 32-row development fixture. Every artifact is marked `RESEARCH_BENCHMARK_ONLY` and remains outside production model directories. Saved validation predictions are for analysis and **not unbiased stacking meta-training data**. Future stacking requires grouped out-of-fold or separate meta-training predictions; LSTM remains blocked on a valid temporal observation contract.
