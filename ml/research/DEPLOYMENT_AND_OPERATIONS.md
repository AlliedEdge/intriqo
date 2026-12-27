# Deployment and operations

Intriqo uses PostgreSQL, FastAPI, the C++ IDS, the Python agents and React. The existing local launcher runs these services. The supervised worker is optional and runs as a separate Python process. The [FYP acceptance run](FYP_DEMONSTRATION_GUIDE.md) starts the same service components in a disposable test environment with four specialist identities and a temporary PostgreSQL cluster.

## Build prerequisites

Use Linux with a C++20 compiler, CMake 3.24+, libpcap development headers, Python 3.10+, Node.js 20+ and npm. The managed local stack requires Docker with Compose. The acceptance script uses locally installed PostgreSQL client/server tools in place of Compose and also requires Chrome. Run from the repository root.

```bash
python3 -m venv control-plane/.venv
control-plane/.venv/bin/python -m pip install -e 'control-plane[dev]' -e 'agents[dev]' -e 'ml[dev]'
python3 -m venv agents/.venv
agents/.venv/bin/python -m pip install -e 'agents[dev]'
npm --prefix frontend/dashboard ci
cmake -S . -B build/flow-release -DCMAKE_BUILD_TYPE=Release   -DINTRIQO_BUILD_TESTS=ON -DINTRIQO_ENABLE_PCAP=ON
cmake --build build/flow-release --parallel 4
```

## Managed local stack

Use a fresh, private configuration file. Adjust the database credentials and service ports for the installation. Use `INTRIQO_ENGINE_MODE=synthetic` for the FYP walkthrough. Leave `INTRIQO_ML_ENABLED=false` when using the separate supervised worker below. That launcher setting selects the older Isolation Forest integration.

```bash
umask 077
test ! -e .env.phase07c
cp .env.example .env.phase07c
# Edit .env.phase07c before starting. Use an isolated development database.
export INTRIQO_ENGINE_BIN="$PWD/build/flow-release/engine/intriqo-engine"
./scripts/start-intriqo.sh --check --env-file .env.phase07c
./scripts/start-intriqo.sh --env-file .env.phase07c
./scripts/status-intriqo.sh --env-file .env.phase07c
curl -fsS http://127.0.0.1:8000/live
curl -fsS http://127.0.0.1:8000/ready
curl -fsS -o /dev/null http://127.0.0.1:5173/
```

The launcher starts Compose's PostgreSQL service, waits for database health, applies Alembic to head, starts FastAPI, waits for `/ready` and starts the configured application processes. `/live` reports the API process, while `/ready` checks database availability and migration state. The managed agent poller serves its configured identity. Use the acceptance harness when demonstrating all four distinct specialist identities. Start the dashboard at the configured frontend address and sign in with an enrolled analyst or administrator account.

For an existing dedicated PostgreSQL instance, use the existing operator migration path with the configured operator credentials and verify head before starting the application under its runtime role.

```bash
control-plane/.venv/bin/python -m alembic -c control-plane/alembic.ini current
control-plane/.venv/bin/python -m alembic -c control-plane/alembic.ini upgrade head
control-plane/.venv/bin/python -m alembic -c control-plane/alembic.ini current
```

## Optional supervised worker

Use the approved local research artifact tree and its original Python environments. CUDA access is required for the frozen XGBoost and LSTM backends. Use the stored interpreters for the worker and CUDA subprocess, which also preserve the artifact loader and dependency versions.

```bash
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PY="$ROOT/phase_03a/env/bin/python"
TORCH="$ROOT/phase_03c/torch-cu130-env-v1/bin/python"
test -x "$PY" && test -x "$TORCH"
printf '%s  %s\n'   2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a   "$ROOT/phase_05c/verified/manifest.json" | sha256sum --check
"$TORCH" -c 'import torch; assert torch.cuda.is_available(); print(torch.cuda.get_device_name(0))'
```

The worker verifies the bundle inputs against the manifest when loading. The manifest digest above identifies the Candidate A bundle exercised in Phase 7C. Load approved artifact files from the existing controlled research directory.

Configure the service account in `EVENT_INGESTION_ACTORS` and `ML_CLASSIFICATION_ACTORS` before starting FastAPI. Keep the C++ engine account in the separate `TRUSTED_EVENT_INGESTION_ACTORS` set. The enrollment and credential issuance commands are in the [Phase 7B handoff](PHASE_07B_HANDOFF.md). Export the operator-provided `SHADOW_TOKEN_FILE` path, then run the following from the repository root after `/ready` passes. Use the actual API endpoint if the port was changed.

```bash
set -euo pipefail
umask 077
ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PY="$ROOT/phase_03a/env/bin/python"
TORCH="$ROOT/phase_03c/torch-cu130-env-v1/bin/python"
RUN=$(mktemp -d)
mkdir "$RUN/input" "$RUN/output"
export PYTHONPATH="$PWD/ml/src" OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=4
export INTRIQO_CONTROL_PLANE_URL=http://127.0.0.1:8000
export INTRIQO_CONTROL_PLANE_TOKEN
INTRIQO_CONTROL_PLANE_TOKEN=$(cat "${SHADOW_TOKEN_FILE:?set an enrolled token file}")
export INTRIQO_ML_TRANSPORT_TIMEOUT_SECONDS=2 INTRIQO_ML_TRANSPORT_MAX_ATTEMPTS=1

"$PY" engine/tests/fixtures/flow_feature_fixture.py "$RUN/input/fixture.pcap"
build/flow-release/engine/intriqo-engine   --pcap "$RUN/input/fixture.pcap" --flow-idle-timeout 1   --feature-schema flow_features.v2 --feature-output "$RUN/input/flows.jsonl"   --output "$RUN/input/ids.events" > "$RUN/engine.log"

"$PY" -m intriqo_ml.ml_worker "$RUN/input/flows.jsonl"   --shadow-ensemble --shadow-rest --bundle "$ROOT/phase_05c/verified"   --artifact-root "$ROOT" --torch-python "$TORCH" --queue-capacity 256   --backend-timeout 45 --shutdown-timeout 30 --experimental-batch 1   --ledger "$RUN/output/shadow.db" --stats "$RUN/output/stats.json"   --status-file "$RUN/output/status.json" --output "$RUN/output/observations.jsonl"
```

The finite run exits after draining. Review the engine's feature counters, `stats.json` and `status.json`. The dashboard's **Events → ML classifications** shows advisory history. **System Health** reflects the latest enrolled-worker report. An analyst or administrator can check `GET /api/v1/events/ml-status` using their normal authenticated session. Review abstention and unsuccessful-delivery counters separately from inference timing. ML scores are uncalibrated.

For a longer authorized offline replay, use `--follow` with one append-only staging file. Create the staging file before starting the worker, and configure the native engine to write features to that file. Keep the original file and ledger for any reconciliation. Stop native intake first and allow queued feature writes to finish. Then send the separate worker `SIGTERM` and allow its configured drain timeout before shutting down the API. Verify the final counters and treat a nonzero exit as degraded delivery or inference. Review the [limitations](KNOWN_LIMITATIONS.md) before retrying a failed run.

## Shutdown and restart

```bash
./scripts/stop-intriqo.sh --env-file .env.phase07c
./scripts/status-intriqo.sh --env-file .env.phase07c
```

The stop script shuts down its managed processes and stops the PostgreSQL container while preserving the database volume. `--keep-postgres` leaves the database service running. For a refresh after API or DB trouble, check `/ready` and the launcher logs before resuming producers. For worker restart, rotate the credential if required and preserve the SQLite ledger where duplicate suppression is desired. A new process starts its sequence history cold. Keep singleton inference for the demonstration and use the established [Phase 7B benchmark](ML_RUNTIME_BENCHMARK.md) for experimental batch results.
