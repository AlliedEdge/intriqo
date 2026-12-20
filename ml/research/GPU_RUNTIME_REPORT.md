# Phase 3C GPU runtime qualification

**Status: CUDA research runtime qualified for bounded synthetic engineering tests.** The RTX 4050 Laptop GPU is usable by both an official PyTorch CUDA wheel and RAPIDS cuML. This says nothing about native IDS training quality or deployable capacity. The production environment, system driver and frozen benchmark estimators were not changed.

## Hardware and backend inspection

`nvidia-smi` reported NVIDIA GeForce RTX 4050 Laptop GPU, driver **595.112.07**, compute capability **8.9**, and **6,141 MiB** device memory. PyTorch reports **5,772.8 MiB** as allocatable device total. The installed driver reports CUDA **13.2** capability and `libcuda.so` is available. The Phase 3A Python **3.14.6** environment has XGBoost **3.1.2**; inspection of the *fitted* XGB300 B1 artifact confirms `device=cuda:0` and `grow_gpu_hist` with best iteration 23 ([inspection receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/gpu_xgboost_capability_v1.json)). The Friday XGBoost prediction used CPU-hosted input, so XGBoost emitted a device-mismatch warning; the frozen model and predictions were preserved.

The [official PyTorch wheel matrix](https://pytorch.org/get-started/previous-versions/) lists the CUDA 13.0 build used here. [NVIDIA's RAPIDS support matrix](https://docs.nvidia.com/datascience/platform-support/index.html) lists RAPIDS 26.12 on Linux, Python 3.12–3.14, CUDA 13, Ada compute capability 8.9 and a sufficiently new driver. Those published ranges were checked against this machine; the actual smoke runs below establish local function. GPU power/clock state and other workloads can change timing.

## Isolated PyTorch environment and LSTM smoke

Created a separate Python **3.13.17** environment at [torch-cu130-env-v1](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-cu130-env-v1), pinned by [requirements](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-cu130-requirements-v1.txt) and [environment manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch_environment_manifest_v1.json). It contains official `torch 2.14.1+cu130`, CUDA runtime **13.0**, cuDNN **92400**, plus local research-module dependencies. `torch.cuda.is_available()` returned true and `cuda:0` identified the RTX 4050.

The [second, clean smoke run](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-smoke-v2/cuda_smoke_result.json) performed CUDA matrix multiplication and 50 synthetic LSTM forward/backward/AdamW updates. All 50 gradients were nonzero, weights changed, and the arbitrary arithmetic-target loss fell from **0.6819** to **0.1368**. Training wall time was **1.17 s**; PyTorch peak allocated/reserved memory was **29.3/46.0 MiB**. The approximately 200 ms [telemetry log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-smoke-v2/gpu_samples.jsonl) captured five samples, sampled process GPU memory peak **162 MiB**, whole-device memory peak **182 MiB**, utilization peak **16%**, temperature peak **42 °C**, power peak **10.41 W**, and zero monitor errors. The first smoke run lacked NumPy and emitted a bridge warning; NumPy was added and the clean second run is authoritative. This is a CUDA functionality check, **not an IDS sequence experiment**.

The reusable [GPU monitor](../src/intriqo_ml/research/gpu_monitor.py) queries device load and the current PID's compute-process memory separately, timestamps every sample, and writes JSONL. Device utilization, temperature, power and total device memory are not attributable to one process. Sampling can miss short spikes; PyTorch allocator peaks add a complementary measure. Monitor intervals are restricted to 100–250 ms.

## Optional cuML Random Forest feasibility

An isolated Python **3.13.17**, `cuml-cu13 26.12.0` environment is at [cuml-cu13-env-v1](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/cuml-cu13-env-v1), with [pinned package list](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/cuml-cu13-requirements-v1.txt). A bounded synthetic binary dataset of 50,000 rows and 18 float32 features was generated with seed 71. Each implementation fit 80 trees at depth 10 on the same 40,000 rows and predicted the same 10,000 rows. This is a resource comparison, not estimator parity: cuML used 64 quantization bins and distinct split construction, numerical kernels and RNG; package versions and Python environments also differ. Neither result was used in Friday evaluation.

| Measure | CPU scikit-learn 1.9.0 | GPU cuML 26.12.00 |
|---|---:|---:|
| Fit wall time | 7.91 s | 4.54 s |
| Prediction wall time / throughput | 0.033 s / 302,701 rows/s | 0.080 s / 124,412 rows/s |
| Peak process RSS | 357.8 MiB | 1,285.3 MiB |
| Sampled process GPU-memory peak | none | 258 MiB |
| Sampled whole-device utilization peak | 0% | 85% |
| Synthetic holdout accuracy sanity check | 0.9482 | 0.9503 |

The [CPU receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/rf-cpu-smoke-v1/result.json) and [GPU receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/rf-gpu-smoke-v1/result.json) link to 32 and 19 telemetry samples respectively. GPU fit was 1.74× faster in this small run, but GPU prediction including transfer was slower, host RSS was higher, and local 6 GB VRAM constrains larger experiments. The 0.0021 accuracy difference is not an algorithmic quality claim. cuML model serialization, quantized splits, CUDA dependency and portability require separate validation before any research-model substitution. **Retain the frozen scikit-learn RF baseline.**

## Reproduction

From `ml/`, all output paths must be fresh. These commands touch synthetic data only:

```bash
export PYTHONPATH=src
OUT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c
$OUT/torch-cu130-env-v1/bin/python -m intriqo_ml.research.gpu_torch_smoke --output "$OUT/torch-smoke-recheck"
$OUT/cuml-cu13-env-v1/bin/python -m intriqo_ml.research.gpu_rf_smoke --backend gpu --output "$OUT/rf-gpu-smoke-recheck"
/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python -m intriqo_ml.research.gpu_rf_smoke --backend cpu --output "$OUT/rf-cpu-smoke-recheck"
```

Further LSTM research needs native corpus admission, defensible time order, a tested paced or live interface and independent parent groups. This smoke run does not remove those blockers.
