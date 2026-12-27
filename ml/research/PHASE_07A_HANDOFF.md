# Phase 7A handoff

Phase 7A ends with an opt-in CUDA advisory worker. It uses the original Phase 5C A point and writes local research JSONL. Deterministic IDS capture and alerting run independently. Phase 6D still requires fresh, independent calibration and validation data. [Architecture](ML_INTEGRATION_ARCHITECTURE.md) · [Runtime contract](ML_RUNTIME_CONTRACT.md) · [Test report](ML_INTEGRATION_TEST_REPORT.md)

## Start from the repository root

These Linux commands use the two existing qualified Python environments and a generated engine test capture. They create fresh output paths under Phase 7A. The only executable configuration outside the main environment is the trusted Torch interpreter. The tree contains the original Phase 4D, 5B and verified 5C files. `--bundle` and `--artifact-root` may point to separately staged, verified local copies with identical relative filenames.

```bash
set -eu
umask 077
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
OUT="$ROOT/phase_07a"
PY="$ROOT/phase_03a/env/bin/python"
TORCH="$ROOT/phase_03c/torch-cu130-env-v1/bin/python"
BUNDLE="$ROOT/phase_05c/verified"
export PYTHONPATH="$PWD/ml/src" OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=4
mkdir -p "$OUT"
RUN=$(mktemp -d "$OUT/run.XXXXXXXX")
mkdir "$RUN/input" "$RUN/advisory"
"$PY" engine/tests/fixtures/flow_feature_fixture.py "$RUN/input/fixture.pcap"
build/flow-release/engine/intriqo-engine \
  --pcap "$RUN/input/fixture.pcap" --flow-idle-timeout 1 \
  --feature-output "$RUN/input/flows.jsonl" --feature-schema flow_features.v2 \
  --output "$RUN/input/ids.events" > "$RUN/engine.log"
"$PY" -m intriqo_ml.ml_worker "$RUN/input/flows.jsonl" \
  --shadow-ensemble --bundle "$BUNDLE" --artifact-root "$ROOT" \
  --torch-python "$TORCH" --backend-timeout 45 --queue-capacity 256 \
  --output "$RUN/advisory/observations.jsonl" \
  --ledger "$RUN/advisory/shadow.db" --stats "$RUN/advisory/stats.json" \
  --status-file "$RUN/advisory/status.json"
cat "$RUN/advisory/stats.json"
```

The native engine also accepts `--feature-schema flow_features.v1`. Set the feature destination to a dedicated operator-managed staging file. Keep the advisory directory outside the input and model directories. Use a dedicated ledger, restrict directory access and budget staging, ledger and output storage independently. The default ML configuration and all existing deployment scripts keep the ensemble disabled. The worker switch alone selects the research branch even when legacy transport variables exist.

## Follow an authorised append-only file

Point `STAGED` at one local regular feature file created by the exporter. This example follows the generated file and waits for additional complete lines. Start the worker once per stream. Start with a fresh output path for each run. The same ledger preserves reservations when restarting that stream.

```bash
STAGED="$RUN/input/flows.jsonl"
LIVE=$(mktemp -d "$OUT/follow.XXXXXXXX")
"$PY" -m intriqo_ml.ml_worker "$STAGED" --follow --shadow-ensemble \
  --bundle "$BUNDLE" --artifact-root "$ROOT" --torch-python "$TORCH" \
  --output "$LIVE/observations.jsonl" --ledger "$LIVE/shadow.db" \
  --stats "$LIVE/stats.json" --status-file "$LIVE/status.json" \
  --queue-capacity 256 --backend-timeout 45 --shutdown-timeout 10
```

Use SIGINT or SIGTERM to stop. Check the final counters and worker exit code. Exit 1 signals a failed or degraded run, including loss, backend resets and ledger exhaustion. Held partial lines are never scored. Follow mode requires a single append-only inode. Stop and reopen on producer rotation or a reported native drop. A new process starts cold. If the backend fails, inspect status, the payload-free failure category, local hashes, environment pins and CUDA availability. The supervisor can reload automatically. A recovered run retains its failure counters.

## Remaining limits

The worker uses individual CUDA calls for timely receipt-order observations. The saved batched development scores and singleton results differ numerically. Live admissions omit offline alignment and research partition filters. A completed flow, a matching manifest and synthetic parity provide no independent evidence of site calibration or early detection. See the [Phase 6D evidence gate](PHASE_06D_HANDOFF.md). Phase 7A ends here.
