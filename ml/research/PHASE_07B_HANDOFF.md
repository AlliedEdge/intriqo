# Phase 7B handoff

Phase 7B delivers a research-only classification from retired C++ flows to the isolated ensemble worker, FastAPI, PostgreSQL and the existing Events dashboard. Singleton inference is the default. A batch cap above one requires explicit experimental configuration. Candidate A uses the original manifest and threshold. [Architecture](ARCHITECTURE_COMPLIANCE_REPORT.md) · [Runtime measurements](ML_RUNTIME_BENCHMARK.md) · [End-to-end tests](END_TO_END_INTEGRATION_REPORT.md)

## Control plane enrollment

Configure a dedicated ingestion identity on the existing control plane. Include the identity in both the current event-ingestion list and its classification subset. Keep deterministic ingestion identities in the trusted event list. Production applies the existing enrollment and account checks. This is an example for a service identity named `ml-shadow`. Merge the arrays with the existing installation's enrollment before starting its normal API service.

```sh
export EVENT_INGESTION_ACTORS='["ids-engine","ml-shadow"]'
export TRUSTED_EVENT_INGESTION_ACTORS='["ids-engine"]'
export ML_CLASSIFICATION_ACTORS='["ml-shadow"]'
```

Run `(cd control-plane && .venv/bin/alembic upgrade head)` using the operator database configuration, then provision and issue the approved service account from the repository root with the existing privileged operator configuration. Run provisioning once per new account. Issue subsequent credentials to fresh operator-controlled files. Supply the appropriate email address and private token path.

```sh
control-plane/.venv/bin/python scripts/identity-admin.py provision \
  --subject ml-shadow --role AGENT --email "$SHADOW_SERVICE_EMAIL"
control-plane/.venv/bin/python scripts/identity-admin.py issue \
  --subject ml-shadow --output "$SHADOW_TOKEN_FILE"
```

## Synthetic startup

Run from the repository root with the existing FastAPI service reachable and `INTRIQO_CONTROL_PLANE_URL` set to its base URL. Use HTTPS for remote endpoints. Use the repository's release build with PCAP support. This example creates a fresh run directory and leaves a diagnostic copy. Omit `--output` to use REST alone. Provide a clean ledger for an independent fixture replay.

```bash
set -eu
umask 077
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
OUT="$ROOT/phase_07b"
mkdir -p "$OUT"
RUN=$(mktemp -d "$OUT/repro.XXXXXXXX")
mkdir "$RUN/input" "$RUN/output"
PY="$ROOT/phase_03a/env/bin/python"
TORCH="$ROOT/phase_03c/torch-cu130-env-v1/bin/python"
export PYTHONPATH="$PWD/ml/src" OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=4
export INTRIQO_CONTROL_PLANE_TOKEN
INTRIQO_CONTROL_PLANE_TOKEN=$(cat "$SHADOW_TOKEN_FILE")
export INTRIQO_ML_TRANSPORT_TIMEOUT_SECONDS=2 INTRIQO_ML_TRANSPORT_MAX_ATTEMPTS=1

"$PY" engine/tests/fixtures/flow_feature_fixture.py "$RUN/input/fixture.pcap"
build/flow-release/engine/intriqo-engine \
  --pcap "$RUN/input/fixture.pcap" --flow-idle-timeout 1 \
  --feature-schema flow_features.v2 --feature-output "$RUN/input/flows.jsonl" \
  --output "$RUN/input/ids.events" > "$RUN/engine.log"

"$PY" -m intriqo_ml.ml_worker "$RUN/input/flows.jsonl" \
  --shadow-ensemble --shadow-rest --bundle "$ROOT/phase_05c/verified" \
  --artifact-root "$ROOT" --torch-python "$TORCH" --queue-capacity 256 \
  --backend-timeout 45 --shutdown-timeout 30 --experimental-batch 1 \
  --ledger "$RUN/output/shadow.db" --stats "$RUN/output/stats.json" \
  --status-file "$RUN/output/status.json" --output "$RUN/output/observations.jsonl"
```

The dashboard shows the feed under **Events → ML classifications** at `/events?view=shadow`. System Health shows the most recent enrolled-worker heartbeat. An empty feed and a missing heartbeat are displayed as separate conditions. Use `--follow` to tail an append-only staging file in a longer worker run. Use `--experimental-batch N --batch-wait-ms 5` to test a bounded grouping. The bound is 512, additionally capped by queue capacity. Stop with SIGTERM. On input rotation, truncation, or a reported producer drop, open a fresh stream and process so history starts cold. Native file ordinals cannot reveal silent producer-side loss.

If the service is unavailable, the worker counts failed deliveries and returns nonzero for a degraded run. The ledger provides at-most-once reservation. A successful duplicate readback covers bounded HTTP retry of the same payload. A reservation can persist without a delivered receipt after a timeout, failure or process loss. Keep diagnostic JSONL when reconciliation is required. Token rotation uses the existing operator issuance and worker restart workflow. The dashboard health is a recent authenticated report, with a 60-second freshness window and no separate service discovery.

## Reproduce the measurements

Run against a disposable local control plane with trusted synthetic input. The burst suite sends 7,168 observations plus health requests. The benchmark instance used `REQUEST_RATE_PER_MINUTE=10000` to avoid measuring the default rate limiter. Each execution expects an unused output directory and generates synthetic identities.

```bash
mkdir "$RUN/bench" "$RUN/steady" "$RUN/steady1" "$RUN/paced"
"$PY" ml/research/tools/phase07b_parity.py "$ROOT" "$TORCH" > "$RUN/parity.jsonl"
"$PY" ml/research/tools/phase07b_benchmark.py "$ROOT" "$TORCH" \
  "$RUN/input/flows.jsonl" "$RUN/bench" > "$RUN/benchmark.jsonl"
"$PY" ml/research/tools/phase07b_benchmark.py "$ROOT" "$TORCH" \
  "$RUN/input/flows.jsonl" "$RUN/steady1" --count 128 --pace 8 --widths 1 > "$RUN/steady1.jsonl"
"$PY" ml/research/tools/phase07b_benchmark.py "$ROOT" "$TORCH" \
  "$RUN/input/flows.jsonl" "$RUN/steady" --count 384 --pace 36 --widths 8 32 64 128 256 512 > "$RUN/steady.jsonl"
"$PY" ml/research/tools/phase07b_benchmark.py "$ROOT" "$TORCH" \
  "$RUN/input/flows.jsonl" "$RUN/paced" --count 512 --pace 60 --widths 8 32 64 128 256 512 > "$RUN/paced.jsonl"
```

The Phase 6D requirement for independent-network calibration and validation still applies. The original architecture attachment could not be cross-checked separately. Batch-size parity is fixture-limited and several widths changed numerical values. This handoff ends Phase 7B with advisory use only. [Phase 6D handoff](PHASE_06D_HANDOFF.md)
