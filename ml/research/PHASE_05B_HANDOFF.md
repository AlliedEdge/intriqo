# Phase 5B handoff

Trained two actual fixed-protocol CUDA LSTMs on the complete eligible January training population: [L1](LSTM_TRAINING_REPORT.md) as a one-observation comparator and L16 as the order-only history candidate. Both ran all 20 frozen epochs, retained final checkpoint and optimizer state, reloaded with exact CUDA fixture-score parity, and selected three tied-score-aware thresholds on the separate 74,058 benign observations. The [artifact report](LSTM_ARTIFACT_REPORT.md) and [frozen manifest](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05b/frozen_artifacts.json) contain hashes, resource measurements, thresholds and inference timings.

Context construction uses Phase 5A’s builder and native export ordinals. It applies the quarantine ledger, temporal partition embargo and entity/session resets without reading labels for context inclusion. The qualified records yielded no additional unlabeled context after exclusions. Training selection histories were reset. The sealed sequence arrays are checked before and after each accepted fit. An earlier L1 attempt overlapped their regeneration; it was stopped and preserved as invalid, then rerun on sealed inputs.

**Scientific status:** the Phase 5A attack-bearing fold gate remains **BLOCKED**. All 9,691 attacks occupy one conservative connected episode/group component. Training losses and training accuracy are descriptive only; no held-out ROC-AUC, AP, recall or F1 is claimed. L16’s benefit over L1 remains unmeasured. Sequences encode available retired-flow order, without validated physical time or age bounds. These are within-acquisition exploratory models, **RESEARCH_ONLY**; formal native corpus admission remains **BLOCKED**. February and the consumed Phase 4D diagnostic were untouched.

Reproduce from `ml/` using a fresh output directory and the frozen protocol:

```bash
export INTRIQO_PHASE05B_ROOT=/path/to/new-phase05b
mkdir -p "$INTRIQO_PHASE05B_ROOT"
cp /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05b/protocol.json "$INTRIQO_PHASE05B_ROOT/protocol.json"
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python research/tools/phase05b_prepare.py
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-cu130-env-v1/bin/python -m intriqo_ml.research.lstm_fixed --length 1
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03c/torch-cu130-env-v1/bin/python -m intriqo_ml.research.lstm_fixed --length 16
PYTHONPATH=src /run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_03a/env/bin/python research/tools/phase05b_verify.py
```

Targeted tests: **17 passed**; [verification receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05b/verification.json) records artifact and input checks. No production change, download, re-extraction, February evaluation, commit or push was performed. Stop after Phase 5B.
