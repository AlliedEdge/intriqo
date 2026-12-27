# Phase 5A handoff

Implemented the standalone research C++ replay driver, a bounded order-only sequence builder, training-only provenance/fold audit, and CUDA LSTM engineering smoke. Historical artifacts and admission decisions remain preserved. Generated evidence is in `/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_05a/`; `checksums.json` binds artifacts and `verification.json` records test outcomes.

| Gate | Decision | Evidence |
|---|---|---|
| Attack-bearing development folds | BLOCKED | All 9,691 attacks belong to one conservative episode/group component. All three chronological folds and the exploratory group holdout fail attack support. |
| Causal replay | LIMITED PASS | Paced/virtual packet, feature and logical enqueue parity on synthetic fixtures and 227 January packets; physical receipts remain separate. No live-maintenance or full-acquisition age-clock claim. |
| Sequence construction | PASS, order-only | 381,009 targets, 141 entities; append-future invariance, masks, resets, duplicate checks and online/batch parity tested. Age-bounded corpus sequences remain blocked. |
| Substantive LSTM training | BLOCKED | No qualified attack-bearing fold. CUDA engineering fixtures pass all five lengths with finite gradients; no substantive fit or detection claim. |

See [replay contract](TEMPORAL_REPLAY_CONTRACT.md), [sequence report](TEMPORAL_SEQUENCE_REPORT.md), and [development protocol](ATTACK_BEARING_DEVELOPMENT_PROTOCOL.md). The episode result is conservative connectivity, not proof of one real attack campaign. CPU RF/XGBoost models were not scored on their own training rows. February and consumed Phase 4D diagnostics were not used.

The final replay receipts are under `replay_v3/`; earlier runs preserve the discovered chunk-pacing reset and sparse initial excerpt. The corrected global pacing anchor keeps chunk boundaries continuous. All six final runs have exact receipts, zero queue losses and matching paired feature/logical ledgers. The real excerpt contains only shutdown retirements; synthetic evidence covers idle retirement and timestamp reversal. Sequence generation took 9.661 s (39,437 targets/s); process RSS includes the whole provenance audit. No temporal usefulness is inferred from long histories.

Reproduce from `ml/`, choosing unused output directories:

```bash
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PY=$ROOT/phase_03a/env/bin/python
TORCH=$ROOT/phase_03c/torch-cu130-env-v1/bin/python
g++ -std=c++20 -O2 -I../engine/include research/tools/temporal_replay.cpp ../build/intriqo-runtime-release/engine/libintriqo_engine_lib.a -pthread -lpcap -o "$ROOT/phase_05a/temporal_replay"
PYTHONPATH=src "$PY" research/tools/phase05a_replay.py --output "$ROOT/phase_05a/replay_fresh"
PYTHONPATH=src "$PY" research/tools/phase05a_audit.py --output "$ROOT/phase_05a/audit_fresh"
PYTHONPATH=src "$TORCH" research/tools/phase05a_cuda_smoke.py --output "$ROOT/phase_05a/cuda_fresh.json"
PYTHONPATH=src "$PY" -m pytest -q tests/unit/test_temporal_sequences.py tests/unit/test_phase_02b_pilot.py
```

Targeted tests: **16 passed**. Formal corpus admission remains **BLOCKED** and all outputs **RESEARCH_ONLY**. No production code, deployment, complete corpus replay, downloads, commits or pushes. Stop after Phase 5A.
