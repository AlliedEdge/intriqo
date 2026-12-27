# FYP demonstration guide

This demonstration starts a disposable PostgreSQL database, the existing FastAPI service, four Python specialist processes and the React dashboard. It drives the native engine with built-in synthetic packets and an offline development PCAP. The optional supervised worker uses the frozen CUDA bundle. Run it on a development host with no live packet interface or external reasoning provider configured.

## Prepare and run

Use the [prerequisites and build steps](DEPLOYMENT_AND_OPERATIONS.md). The acceptance command expects the existing control-plane and agents virtual environments and the original research Python/CUDA environments. Supply an installed Chrome executable and use free loopback ports. Run this block from the repository root in Bash.

```bash
set -euo pipefail
umask 077

ROOT=/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived
PG_BIN=/usr/lib/postgresql/18/bin
CHROME=/usr/bin/google-chrome
OUT="$ROOT/phase_07c"
mkdir -p "$OUT"
RUN=$(mktemp -d "$OUT/run.XXXXXXXX")

npm install --prefix "$RUN/browser" --ignore-scripts --no-audit --no-fund playwright-core@1.66.1

PGDIR=$(mktemp -d)
"$PG_BIN/initdb" -D "$PGDIR" -U fyp_test --auth=trust --locale=C --encoding=UTF8   > "$RUN/postgres-init.log" 2>&1
"$PG_BIN/pg_ctl" -D "$PGDIR" -l "$RUN/postgres.log"   -o "-h 127.0.0.1 -p 56481 -k $PGDIR" -w start
trap '"$PG_BIN/pg_ctl" -D "$PGDIR" -m fast -w stop > "$RUN/postgres-shutdown.log" 2>&1' EXIT
"$PG_BIN/pg_isready" -h 127.0.0.1 -p 56481

control-plane/.venv/bin/python scripts/validation/automatic_workflow.py   --disposable-postgres-port 56481 --postgres-user fyp_test --api-port 18580   --engine "$PWD/build/flow-release/engine/intriqo-engine"   --production --restart --demo-model-root "$ROOT"   --dashboard-port 15280 --chrome "$CHROME"   --playwright-module "$RUN/browser/node_modules/playwright-core"   --output-dir "$RUN/demonstration" | tee "$RUN/demonstration.log"

"$PG_BIN/pg_ctl" -D "$PGDIR" -m fast -w stop > "$RUN/postgres-shutdown.log" 2>&1
trap - EXIT
"$PG_BIN/pg_isready" -h 127.0.0.1 -p 56481 || test "$?" -eq 2
printf 'Demonstration evidence in %s\n' "$RUN"
```

Authentication `trust` applies to the temporary loopback PostgreSQL cluster only. Use a fresh cluster even if another PostgreSQL service is already running. The harness applies migrations, checks API readiness, creates restricted credentials and uses the dashboard through its usual REST route. It stops its processes and drops the database and role it created. The final PostgreSQL command stops the outer temporary cluster. Keep the run directory private. For component checks without CUDA, see [operations](DEPLOYMENT_AND_OPERATIONS.md).

## Walk through the evidence

| Presenter step | Expected evidence from the run |
| --- | --- |
| Show packet intake and the deterministic alert. | `engine.log` reports 20 parsed packets, ten flows and one emitted `PORT_SCAN`. The authenticated REST event is linked to the incident ID in `results.json`. |
| Show native feature export. | `feature-engine.log` reports 13 parsed PCAP packets, five retired flow records and zero feature drops. `staging/flows.jsonl` contains the five `flow_features.v2` records. |
| Show the isolated supervised worker and persistence. | `shadow-stats.json` records five classification deliveries. The diagnostic file reports the RF, XGBoost and LSTM scores, combined score and frozen threshold for each observation. An authenticated PostgreSQL-backed read returned five valid `RESEARCH_ONLY` rows. |
| Open Events → ML classifications at `/events?view=shadow` on a running installation, or show the captured history and detail. | The Playwright run found five rows and a below-threshold result. Detail displayed the bundle fingerprint and offered no investigation action. Use **score** when explaining the model output. |
| Walk through the deterministic incident's specialist workflow. | The four stage records in `results.json` show Investigation `SUCCESS`, Threat Intel `INCONCLUSIVE`, Correlation `INCONCLUSIVE` and Response `INCONCLUSIVE`. Each accepted finding has the corresponding task and worker. The workflow ended `PARTIAL`. |
| Open the response finding's policy decision. | A test policy in the disposable DB enabled review of the proposal. An administrator's attempt to review their own request returned 403. A second admin recorded approval. Validating the action still returned `DENY` with `execution_permitted=false`. |
| Show independence and shutdown. | The regular event, incident and task totals stayed at one, one and four after advisory ingestion. The API restart retained the earlier workflow. The final report confirms cleanup of harness-owned processes and database resources. |

## Captured Phase 7C run

The fresh-engine exercise passed. The harness measured **14.17 seconds** from deterministic packet replay through the persisted specialist workflow. The separate PCAP replay fed the advisory classifications, which the harness checked after the workflow.

[Run receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/results.json) · [Classification history](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/classification-history.png) · [Classification detail](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/classification-detail.png) · [Policy finding](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/policy-finding.png) · [Browser verification](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/browser.log) · [PostgreSQL shutdown](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/postgres-shutdown.log)

The command block above was replayed successfully with Playwright 1.66.1. Its final readiness probe returned no response after stopping the temporary PostgreSQL cluster. [Guide replay transcript](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/documented-startup.log) · [Guide replay receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/run.yyvVVjMg/demonstration/results.json)
