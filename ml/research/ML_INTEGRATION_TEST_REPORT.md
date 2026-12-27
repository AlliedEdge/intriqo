# Phase 7A integration verification

**Result** — the local worker loaded the pinned primary and delivered advisory observations on the qualified GPU. The frozen development batch reproduced exactly. Single-record calls changed the recurrent score in 13 of 14 checks. Interpret live scores with that grouping dependence.

[Verification directory](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a) · [Digest and result receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/receipt.json) · [Raw parity data](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/final-parity.json)

## Test scope and results

| Check | Observation |
| --- | --- |
| C++ engine and deterministic IDS | All 156 CTest cases passed in the existing release build. Coverage included detector histories, rule evidence with feature output enabled, unavailable sinks, lifecycle and CLI behavior. |
| Python worker, transport, flow contracts, ensemble, temporal and integration tests | 544 passed, 2 skipped, 13 warnings. The two existing Isolation Forest replay checks lacked the required enrolled capture set. The generated C++ stream and CUDA integration test ran. |
| Local verified bundle | All seven runtime hashes matched, including manifest and configuration. A modified copy of the RF file failed digest validation. Unit cases also reject altered manifest bytes, symlinked input artifacts, incomplete schema, inconsistent rates and invalid native inputs. |
| C++ → adapter → models → local output | The repository's 13-packet generated fixture yielded five retirements. Independent v1 and v2 runs produced identical float32 vectors for all five pairs. The v2 advisory file contained five valid scores, four true decisions and one false. The engine's deterministic event file was empty on this synthetic input. The test checks the exact mean and inclusive cutoff on each row. |
| CPU-only environment | With `CUDA_VISIBLE_DEVICES=-1`, startup was unavailable, exit code 1. Five rows had null scores and null decisions. No result was classified benign by default. |
| Process supervision | A forced exit of the live model process between synthetic receipts caused an explicit abstention. After the retry interval the second startup succeeded with sequence length one. A sleeping substitute process and a process that immediately exits exercise deadline and EOF cleanup. |
| Receipt and overload checks | Tests exercise reversed pairs, shutdown isolation, cold padding, L16 rollover, least-recent eviction, UUID change, rejected receipt, ordinal gap, duplicate across restarts, capacity refusal, overflow of each queue and a failed write. The CLI test traps attempted anomaly-detector and delivery-client construction with legacy variables enabled. |
| CLI and follow | Both documented launches were run. Each received, scored and wrote five records with zero overflow. Follow reached READY and handled SIGTERM, reporting STOPPED and zero pending observations. |
| Source checks | Ruff passed for the edited runtime, research helpers and tests. Git whitespace checks passed. |

## Frozen numerical checks

The [replay tool](tools/phase07a_verify.py) reads only Phase 5C verified development arrays and referenced Phase 5B model-selection contexts, lengths and window indices. It verifies fixture digests, reconstructs the first complete batch, confirms current target features, loads the primary and compares the three components, fused score and advisory to the saved arrays. The 14 individual calls cover the first twelve indices plus the nearest saved threshold score and the maximum length in that batch. The comparison uses the original float32 inclusive point throughout.

| Grouping vs saved CUDA values | RF changed | XGB changed | L16 changed | Combined changed | Decisions changed |
| --- | ---: | ---: | ---: | ---: | ---: |
| 512 together | 0 | 0 | 0 | 0 | 0 |
| 14 individually | 0 | 0 | 13 | 10 | 0 |

Maximum singleton absolute deltas were 3.42726707e-5 for L16 and 1.14291906e-5 for fusion. The tree outputs matched at both groupings. XGBoost logged host-input DMatrix conversion with its booster on CUDA. The runtime checks its effective device after scoring. The inclusive cutoff test also exercises the immediately preceding float32 value. No CPU/CUDA equivalence, full singleton parity or population-level validity was established.

## Reproduction

Run the first shell block of the [handoff](PHASE_07A_HANDOFF.md) from the repository root. These commands use a fresh test directory and the same release build. The generated fixture and previously frozen development tensors cover adapter delivery and parity separately. Both previously consumed populations were excluded. No model fits, threshold searches, dataset acquisition, rules or policy writes were involved.

```bash
ctest --test-dir build/flow-release -j 4 --output-on-failure > "$RUN/ids.txt"
INTRIQO_PHASE05C_ROOT="$BUNDLE" INTRIQO_PHASE05C_DATA_ROOT="$ROOT" INTRIQO_SHADOW_TEST_ROOT="$ROOT" INTRIQO_SHADOW_TEST_TORCH="$TORCH" "$PY" -m pytest -q -rs ml/tests/unit/test_ml_worker.py ml/tests/unit/test_ml_transport.py ml/tests/unit/test_inference_v2.py \
  ml/tests/unit/test_native_ensemble.py ml/tests/unit/test_temporal_sequences.py \
  ml/tests/unit/test_flow_features*.py ml/tests/unit/test_shadow_worker.py \
  ml/tests/integration/test_cpp_feature_stream*.py ml/tests/integration/test_shadow_ensemble.py \
  ml/tests/integration/test_ml_inference_replay.py --basetemp="$RUN/checks" --disable-warnings --tb=short > "$RUN/checks.txt"
"$PY" ml/research/tools/phase07a_verify.py "$ROOT" "$TORCH" > "$RUN/parity.json"
CUDA_VISIBLE_DEVICES=-1 "$PY" -m intriqo_ml.ml_worker "$RUN/input/flows.jsonl" \
  --shadow-ensemble --bundle "$BUNDLE" --artifact-root "$ROOT" --torch-python "$TORCH" \
  --output "$RUN/advisory/nocuda.jsonl" --ledger "$RUN/advisory/nocuda.db" \
  --stats "$RUN/advisory/nocuda.stats" || test "$?" = 1
```

[Engine log](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/ids.txt) · [Python summary](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/confirmed.txt) · [End-to-end results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/confirmed/test_native_advisory_path0/advisory.jsonl) · [Unavailable results](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/results/nocuda.jsonl) · [Failure and restart receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07a/crash.json)

The checks do not measure service throughput under sustained traffic, disk durability across power loss, live qualification agreement or independent cross-site transfer. The Phase 6D data requirement remains open.
