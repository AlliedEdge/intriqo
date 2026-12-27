# FYP demonstration guide

The Phase 7D demonstration starts isolated PostgreSQL and FastAPI, four Python specialists, the native IDS and the React dashboard. It uses built-in synthetic packets and optionally the generated development PCAP. Its single enabled capability creates a redacted report in the database sandbox.

## Start, demonstrate and stop

Follow the build prerequisites in [Deployment and operations](DEPLOYMENT_AND_OPERATIONS.md). Run this block from the repository root in Bash. Use a PCAP-enabled engine build and the installed PostgreSQL tools and Chrome. Set `FYP_WITH_ML=false` for the IDS and sandbox exercise without the CUDA bundle. Override the three ports when the defaults are occupied.

```bash
set -euo pipefail
umask 077

ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PG_BIN=/usr/lib/postgresql/18/bin
CHROME=/usr/bin/google-chrome
PG_PORT=${FYP_PG_PORT:-56482}
API_PORT=${FYP_API_PORT:-18581}
DASHBOARD_PORT=${FYP_DASHBOARD_PORT:-15281}
OUT=${FYP_OUTPUT_ROOT:-"$ROOT/phase_07d"}

mkdir -p "$OUT"
RUN=$(mktemp -d "$OUT/run.XXXXXXXX")
npm install --prefix "$RUN/browser" --ignore-scripts --no-audit --no-fund playwright-core@1.66.1

PGDIR=$(mktemp -d)
"$PG_BIN/initdb" -D "$PGDIR" -U fyp_test --auth=trust --locale=C --encoding=UTF8 \
  > "$RUN/postgres-init.log" 2>&1
"$PG_BIN/pg_ctl" -D "$PGDIR" -l "$RUN/postgres.log" \
  -o "-h 127.0.0.1 -p $PG_PORT -k $PGDIR" -w start
trap '"$PG_BIN/pg_ctl" -D "$PGDIR" -m fast -w stop > "$RUN/postgres-shutdown.log" 2>&1' EXIT
"$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT"

ml_args=()
if [[ ${FYP_WITH_ML:-true} == true ]]; then
  ml_args=(--demo-model-root "$ROOT")
fi
control-plane/.venv/bin/python scripts/validation/automatic_workflow.py \
  --disposable-postgres-port "$PG_PORT" --postgres-user fyp_test --api-port "$API_PORT" \
  --engine "$PWD/build/flow-release/engine/intriqo-engine" \
  --production --restart --sandbox-execution "${ml_args[@]}" \
  --dashboard-port "$DASHBOARD_PORT" --chrome "$CHROME" \
  --playwright-module "$RUN/browser/node_modules/playwright-core" \
  --output-dir "$RUN/demonstration" | tee "$RUN/demonstration.log"

"$PG_BIN/pg_ctl" -D "$PGDIR" -m fast -w stop > "$RUN/postgres-shutdown.log" 2>&1
trap - EXIT
"$PG_BIN/pg_isready" -h 127.0.0.1 -p "$PG_PORT" || test "$?" -eq 2
printf 'Demonstration evidence in %s\n' "$RUN"
```

PostgreSQL `trust` applies to the disposable loopback cluster. The harness applies migrations, starts the services with a restricted database identity and runs the browser exercise. `--sandbox-execution` sets `SANDBOX_EXECUTION_ENABLED=true` on this disposable API and uses the IDS's `--synthetic-start-now` option to satisfy the normal evidence freshness check. The fixed synthetic clock remains the default for other engine invocations.

On an existing approved test deployment, apply Alembic head and refresh the [runtime grants](../../infrastructure/postgres/runtime-role.sql) as the migration owner. Keep `SANDBOX_EXECUTION_ENABLED=false` unless enabling the sandbox demonstration.

## Walk through the evidence

| Presenter step | Expected evidence |
| --- | --- |
| Show native IDS input. | `engine.log` reports 20 parsed synthetic packets, ten flows, one `PORT_SCAN` and one correlated incident. |
| Inspect the incident and the specialist findings. | Four specialist processes submitted four findings. The synthetic case may be `PARTIAL` because some stages are inconclusive. The response finding includes a sandbox summary proposal. |
| Evaluate the response proposals. | The original review-only proposal stays `DENY`. The sandbox proposal yields `HUMAN_APPROVAL`. A direct execution request before approval returns HTTP 409. |
| Open **Approvals** as a second administrator. | The queue shows incident, decision and binding hashes. Select **Approve**. The recorded choice is visible through **Review history**. |
| Select **Export sandbox summary**. | The executor rechecks policy and approval, obtains `ALLOW` and stores a summary and receipt. The export comprises the incident identifier, detector class, incident state and severity. **Execution audit history** opens the audit entry. |
| Show replay protection and shutdown. | The identical request returns the original receipt. The API restart retains it. The harness removes its processes and owned database and login. The outer database then stops. |
| With CUDA enabled, show advisory separation. | The 13-packet PCAP yields five native features and five valid `RESEARCH_ONLY` classifications. The ML list and detail show scores and model provenance. Advisory ingestion adds no operational event, incident or specialist task. |

[Acceptance receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/results.json) · [Approval queue](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/approval-queue.png) · [Sandbox receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/sandbox-receipt.png) · [Advisory classifications](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/classification-history.png) · [Browser verification](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/final-acceptance/browser.log)

The documented startup block also passed with `FYP_WITH_ML=false`. [CPU-only startup and shutdown transcript](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07d/guide-startup.log)
