# Phase 8.1 — durable automatic specialist workflow

Implementation: 4 December 2026 (Asia/Kolkata). Base revision:
`a577d8eabcaaeb66e176546034de96911e5bd048`. Phase 8.0's untracked report and
measurement artifacts were present at entry and preserved. No deployment,
commit, push, real application migration or subsequent phase is included.

## Original behavior and change

Phase 8.0's source review and real-process test established that trusted
deterministic ingestion created Investigation only. The other specialists ran
when an analyst explicitly created tasks. Registering an implementation in the
Orchestrator did not authorize a server identity or schedule successors.

The new opt-in admission setting creates a persisted four-stage sequence in the
Control Plane. Existing `agent_tasks`, task claiming/heartbeat, findings,
Orchestrator, evidence validators and independent Policy Engine remain the
execution path. There is no additional queue broker, agent messaging system,
LLM scheduler, response executor or detection algorithm.

```mermaid
flowchart LR
    E[Authorized deterministic event] --> I[Existing incident association]
    I --> W[Persisted workflow and four stages]
    W --> A[Investigation task]
    A --> F1[Accepted finding]
    F1 --> T[Threat Intelligence task]
    T --> F2[Accepted finding]
    F2 --> C[Correlation task]
    C --> F3[Accepted finding]
    F3 --> R[Response task]
    R --> P[Independent policy evaluation and DENY history]
    DB[(PostgreSQL task, stage, finding and audit state)] --- W
    S[Bounded reconciliation loop] --> DB
```

## Persistence and dependencies

Migration **0010**, following unchanged 0009, adds `agent_workflows`,
`agent_workflow_stages`, and nullable `agent_tasks.workflow_id`. The workflow is
metadata for the existing queue; a stage points to its current ordinary task and
accepted finding. Prior attempt tasks/findings remain stored and traceable by
workflow foreign key, deterministic idempotency key and append-only audit rows.

Workflow UUID is UUIDv5 over `intriqo:workflow:v1:<incident-id>`. Unique incident
identity admits at most **one automatic revision per incident**, with revision 1
and a snapshot containing the triggering event. Stage identity is `(workflow_id,
ordinal)` with unique type; successor task IDs and idempotency keys include the
workflow, stage and next attempt. The first Investigation retains its existing
per-event identity. Four stage rows exist from admission; downstream task rows
are created only when prerequisites are accepted.

| Stage | Required persisted findings | Evidence access |
|---|---|---|
| Investigation | None | Trigger event and assigned incident |
| Threat Intelligence | Investigation | Exact bounded Investigation projection, trigger event and incident |
| Correlation | Investigation + TI | Exact bounded projections, trigger event and incident |
| Response | Investigation + TI + Correlation | Existing validated response projections of exactly these findings |

Prerequisite finding IDs are persisted when each stage becomes ready. Task context
contains a server-owned, inspectable manifest; authority comes from the workflow
foreign key/stage records, not arbitrary context supplied by an analyst or worker.
Claim-time reconciliation checks manifest, type, scope and prerequisite bindings.
Both projection retrieval and submission validation restrict finding IDs to that
stage's snapshot. Nonfailed submissions must include the complete prerequisite
set. Missing/unprojectable evidence blocks progression rather than inventing
support. The TI integration is a small existing-session extension for consuming
Investigation gaps/conflicts; its intelligence algorithms are unchanged.

### Outcomes

| State | Meaning and progression |
|---|---|
| PENDING | Persisted stage awaiting earlier accepted findings; no task yet |
| READY | Existing queue task available; absent worker leaves it ready without spending attempts |
| RUNNING | Worker acquired a lease; fresh acquisition increments durable stage attempt count |
| SUCCESS | Accepted SUCCESS finding; permits next analytical stage |
| INCONCLUSIVE | Accepted INCONCLUSIVE finding; permits next analytical stage with uncertainty preserved |
| PARTIAL | Explicit aggregate workflow outcome when one or more stages are INCONCLUSIVE; the stage schema also reserves PARTIAL, but the current finding contract emits INCONCLUSIVE |
| RETRYABLE_FAILURE | Expired lease or explicitly classified transient failure awaiting bounded recovery |
| FAILED | Permanent failure or exhausted attempts; downstream stages become BLOCKED |
| CANCELLED | Explicit analyst cancellation, closed incident, or accepted worker cancellation; no successors |
| BLOCKED | Missing/invalid prerequisite or inconsistent task/state; operator investigation required |

INCONCLUSIVE is not a successful threat determination. The existing deterministic
Response rules retain gaps, contradictions, unassessed confidence and unsupported
execution. A complete normal chain currently ends **PARTIAL**, not a claim of
confirmed malicious activity. Terminal workflows never restart automatically.

## Transactions, concurrency and recovery

Admission shares the event/incident/Investigation transaction. Finding insertion,
task completion, required audit, Response policy decisions, stage transition and
successor creation share one transaction. A database/audit failure rolls them back;
the worker's existing acknowledgement reconciliation can discover an already
committed result. No outbox is needed between these operations because all durable
writes are in the same PostgreSQL transaction; no external side effect is scheduled.

Locks follow incident → workflow → task, including policy source resolution for
workflow tasks. Workflow locks serialize completion/reconciliation/claim/cancel
across API processes; database primary/unique keys are the final duplicate boundary.
Manual tasks retain their existing locking behavior. Concurrent same-result POSTs
return the accepted finding; altered evidence cannot hide behind an idempotent
replay. Duplicate event IDs retain the existing HTTP 409 behavior.

The API lifespan starts a reconciliation loop even when new admission is disabled.
Each pass selects at most 100 active workflows, oldest inspected first, and uses
one transaction per workflow. It checks scope, accepted results, expired leases,
retryable failures, closure and missing successors. Restart reconstructs state
from PostgreSQL. Cancellation on API shutdown rolls back any unfinished pass.
A failed workflow transaction logs its identifier without evidence/credentials and
is retried on a later pass; other selected workflows can still be inspected.

`WORKFLOW_MAX_ATTEMPTS` is copied into each workflow at admission (default 3,
range 1–5). Heartbeat renewal does not increment attempts. A crashed worker's
expired lease is cleared; the same task can be reclaimed with a new token within
the limit. The old token cannot renew or submit a new finding. Exhaustion fails
the task/stage and blocks downstream work. Accepted transient FAILED findings
(`CONTROL_PLANE_FAILURE` or `TIMED_OUT`, including a timed-out execution receipt)
remain immutable; a later reconciliation creates a new ordinary task attempt.
Other agent failures are terminal. Retryable state is persisted before retry;
there is no recursive retry/task-creation loop.

This provides **idempotent persistence, not exactly-once computation**. A worker
can compute again after an expired lease or lost connection. Only the current
lease holder may persist new results. A no-op replay of its already accepted result
retains existing terminal replay semantics. The execution receipt's `attempt=1`
remains its original per-dispatch contract; the workflow stage/audit attempt is
the durable aggregate count, including lease reclaims.

## Event revisions, late arrivals and closure

New events for the same incident continue to receive their ordinary Investigation
tasks under existing dispatch rules. They do not alter the admitted event snapshot,
replace prerequisites or automatically create another Response. Out-of-order
arrival uses the existing event-time incident correlator; the first authorized
arrival admitting that incident selects the automatic snapshot, not necessarily
the chronologically earliest event. A distinct incident may admit its own workflow.
No historical incident scan/backfill occurs.

Later findings, alternate investigations and manually requested specialist work
are not silently substituted into a running or completed workflow. Follow-up
analysis remains an explicit analyst task with a distinct idempotency key when
necessary. Revision 2/rescheduling is deliberately not exposed in this phase.
This bounds automatic Response tasks per incident to at most the configured
attempt limit. It does not impose a global incident/event retention quota.

Incident reads for workflow-only active assignments expose only their authorized
snapshot event IDs; event and finding validation enforce the same restriction.
Incident status/severity remain live, not frozen. Closing/resolving/marking false
positive cancels active workflows in the incident update transaction, clearing
leases. A source event unlinked from the incident blocks the workflow. Persisted
Response evidence and policy context hashes remain authoritative for later review;
old approval bindings are never transferred to new tasks or changed proposals.

## Authorization and policy

Four distinct enrolled subjects are required. A subject enrolled for multiple
specialist types cannot claim automatic workflow tasks. Investigation enrollment
does not confer TI/Correlation/Response claim rights. Queue discovery remains
redacted; evidence reads require current enrollment and active task ownership.
The workflow does not grant a worker database access or a signing key.

Workflow task lifecycle cannot be overridden to fabricate completion. Findings
must come through the owned worker lease; human override findings on workflow
tasks are rejected. Analysts can inspect/cancel workflows through the API;
workers cannot mutate workflow state or invoke those analyst routes. Manual tasks
continue through the existing analyst-driven API and override rules.

Every accepted automatic Response proposal reaches the existing independent policy
facade in the finding transaction, **even if the legacy manual submission hook is
disabled**. Existing source validation, immutable policy history, live human
reviewer checks, separation of duties and hash-bound approval are preserved.
All current capabilities remain unsupported and DENY. ALLOW is not execution;
this phase introduces no enforcement interface.

## Configuration and operation

After reviewing/rehearsing migration 0010 on a disposable database, deploy it using
the migration owner and reapply the reviewed `infrastructure/postgres/runtime-role.sql`
grants. The API must use a separate non-owner login. This work migrated only unique
disposable test databases, never the user's application database.

```dotenv
AUTO_SPECIALIST_WORKFLOW=false
WORKFLOW_MAX_ATTEMPTS=3
WORKFLOW_RECONCILE_SECONDS=5
INVESTIGATION_AGENT_ACTORS=["inv-worker"]
THREAT_INTEL_AGENT_ACTORS=["ti-worker"]
CORRELATION_AGENT_ACTORS=["cor-worker"]
RESPONSE_AGENT_ACTORS=["response-worker"]
```

Set `AUTO_SPECIALIST_WORKFLOW=true` explicitly in the Control Plane to admit new
trusted deterministic workflows. Existing `AUTO_CREATE_INVESTIGATION_TASKS` and
trusted-ingester requirements still apply. Setting it back to false affects **new
admission only**; incomplete admitted workflows finish/reconcile unless explicitly
cancelled. Changing attempt limits affects new workflows only. No live intelligence
feed is required; leave `INTRIQO_LLM_CONFIG` unset for deterministic operation.

Start four instances of the existing `scripts/run-agent.py --poll`, each with its
own AGENT JWT in `INTRIQO_AGENT_TOKEN` and private `INTRIQO_CONTROL_PLANE_URL`.
The launcher strips database/signing/ingester credentials. Tokens are supplied by
the existing operator credential process; no unrestricted service identity or
new token issuer is added. The old development stack launcher still starts one
poller and is not a four-worker production supervisor. This phase does not repair
unrelated deployment packaging or OS isolation.

| API | Authorization / behavior |
|---|---|
| GET `/api/v1/workflows?incident_id=...&page=1` | Analyst/Admin; 50 workflows per page, stages and reasons |
| GET `/api/v1/workflows/{id}` | Analyst/Admin; exact persisted state, attempts, IDs, timestamps and prerequisites |
| POST `/api/v1/workflows/{id}/cancel` | Analyst/Admin; idempotent terminal cancellation, audited, committed before success |

No create-stage, change-prerequisite, force-success, retry-reset, backfill or
execution route exists. Existing task/finding/audit APIs provide detailed evidence.
`WORKFLOW_STAGE_TRANSITION` records workflow/event/incident/revision, stage, task,
finding, attempt, actor, reason and timestamp. `WORKFLOW_COMPLETED` records the
aggregate disposition. Audit rows use the existing append-only protection.

### Migration rollback

0010 preserves existing tasks/findings/incidents/policy/audit data. New tables have
foreign keys, unique workflow/stage/task identities and bounded state/attempt
checks. Runtime grants are SELECT/INSERT/UPDATE only on workflow tables, with no
history-deletion privilege added. The existing runtime-role script conditionally
adds these grants when 0010 tables exist, preserving older migration rehearsals.

Downgrade is supported only when no workflow rows exist. Populated downgrade
raises an explicit error and retains history; disable admission and retain schema
for operational rollback. It never silently deletes workflow history. No historical
migration file was edited.

## Verification and acceptance

Validation ran against disposable PostgreSQL 18 on loopback port 55444, with a
fresh Release C++ build (`INTRIQO_BUILD_TESTS=ON`, `INTRIQO_ENABLE_PCAP=OFF`).
No application database was used. Retained logs are under `docs/evaluation/phase81/`.

| Check | Actual final result |
|---|---|
| Full Control Plane suite | 383 passed in 242.31 s |
| Final focused workflow and migration suite | 19 passed in 21.41 s |
| Agent suite | 366 passed, 1 skipped, 6 subtests passed in 2.23 s |
| C++ CTest | 157 passed in 1.94 s |
| Runtime/launcher/flow-feature helper tests | 42 passed in 10.54 s |

The focused suite overlaps the full suite; it additionally includes the final
required-projection omission test added after full-suite collection. These counts
must not be summed as distinct tests. The agent skip is the explicitly opt-in live
LLM test. Deprecation warnings remain (Starlette 422 alias and helper datetime use).
A regression run exposed projection test doubles without `workflow_id`; optional
attribute handling was corrected before these passing runs.

The full suite was run with `control-plane/.venv/bin/python -m pytest
control-plane/tests -q -rs -p no:cacheprovider --tb=short`, with `APP_ENV=test`,
`DATABASE_URL` and `TEST_DATABASE_URL` pointing at the disposable test database,
and `INTRIQO_ENGINE_BINARY` pointing at the fresh Release binary. The focused run
used the same command/environment against a separate disposable database, selecting
`test_automatic_workflow.py` and `test_workflow_migration.py`. Agent tests used
`control-plane/.venv/bin/python -m pytest agents/tests -q -rs -p no:cacheprovider`.
CTest ran from the fresh build. Helper coverage selected `test_agent_environment`,
`test_demo_lab_scripts`, `test_demo_topology`, `test_flow_feature_boundary`,
`test_runtime_token_refresh` and `test_smoke_freshness` with the existing ML and
engine-fixture Python paths.

New tests exercise actual engine event ingestion and all four agent implementations,
automation disabled, unavailable workers, lease expiry/reclaim and exhaustion,
permanent/transient failure, cancellation and incident closure, late-event scope,
concurrent duplicate ingestion/completion/claims/reconciliation, rollback after
an injected audit persistence failure, immutable failed-attempt history, forged
context, invalid prerequisite/type bindings, unauthorized/overlapping identities,
cross-worker submission and missing prerequisite projections. Migration checks
cover upgrade, uniqueness and bounded-attempt constraints, empty downgrade/reupgrade
with older history retained, and refusal to downgrade populated workflows.
The persistence interruption test injects a transactional failure; it does not kill
the database server. Existing regression suites cover manual execution, cross-incident
references, policy review/hash binding, unsupported-action denial, mocked reasoning
outages, contradictory and insufficient evidence. Those are regression coverage,
not separate live-provider acceptance runs.

### Real processes

| Run | End-to-end elapsed | Outcome | Manual specialist task calls |
|---|---:|---|---:|
| [Normal](evaluation/phase81/automatic-normal.json) | 12.178 s | All four stages accepted; PARTIAL; five DENY decisions | 0 |
| [Interrupted](evaluation/phase81/automatic-restart.json) | 15.818 s | All four stages accepted; PARTIAL; five DENY decisions | 0 |

Both runs used actual FastAPI, PostgreSQL with a restricted non-owner API role,
the fresh C++ executable processing synthetic packet traffic, and four separate
poller processes with distinct single-specialist subjects. Each worker received
its own JWT and no database/signing credentials. Execution order was Investigation
→ Threat Intelligence → Correlation → Response. Investigation returned SUCCESS;
the other three stages returned INCONCLUSIVE, preserving missing intelligence and
uncertainty. LLM reasoning was disabled and no live intelligence feed was required.
No active policy was installed in these acceptance databases, so the independent
Policy Engine failed closed; configured unsupported-action denial is covered by
the policy regressions. No security executor exists.

In the interrupted run, TI was paused before ingestion, then killed while its
persisted stage was READY after Investigation completed. The API was restarted
with new admission disabled, and TI was restarted. The admitted workflow finished
without manual task creation. This demonstrates between-stage process recovery;
lease-expiry tests separately exercise loss of an already-claimed worker. Both
runs then restarted the API again and verified completed history was unchanged.
The JSON records retain workflow/event/incident/task/finding/decision identifiers,
per-stage timings, worker identities, transitions and audit timestamps. Each
harness run removed its own processes, database and runtime role.

The reusable acceptance command is:

```sh
control-plane/.venv/bin/python scripts/validation/automatic_workflow.py \
  --disposable-postgres-port 55444 --postgres-user phase81 \
  --api-port 58083 --engine /path/to/fresh/engine/intriqo-engine \
  --output-dir /path/to/new/acceptance-output
```

Use an explicitly disposable loopback cluster and a new output directory. Add
`--restart` for the controlled interruption run. The harness creates/migrates only
its own unique database. The underlying temporary validation cluster was stopped
after validation. Source lint and `git diff --check` were also checked.


## Limitations and remaining deployment blockers

- One-event, one-revision automatic snapshots are conservative. Broader incident
  aggregation and new automatic revision admission require a separately reviewed
  bounded policy; analysts retain explicit follow-up tasks.
- Missing workers can remain READY indefinitely; this is observable, not a retry
  failure. Token rotation, process supervision, alerting and OS isolation remain
  deployment responsibilities.
- No long-duration capacity, live packet privilege/interface, actual Dell resource
  coexistence, public exposure or production PostgreSQL 16 qualification is claimed.
- Existing cooperative worker cancellation, bounded evidence/projection limits,
  uncertain transport acknowledgements and untrusted source truth remain.
- A compromised database owner/API runtime is within the trusted computing base;
  the scheduler is not a sandbox against arbitrary privileged SQL mutation.
- Automatic workflow admission remains opt-in. Phase 8.0's other packaging,
  secret-management, retention, delivery, TLS and capacity blockers remain open.

Phase 8.1 does not authorize deployment or automatic security enforcement.

## Complete Phase 8.1 file inventory

Paths are relative to the repository root. Pre-existing Phase 8.0 artifacts are excluded.

- `.env.example`
- `agents/src/intriqo_agents/contracts/execution.py`
- `agents/src/intriqo_agents/orchestrator/session.py`
- `agents/src/intriqo_agents/threat_intel/agent.py`
- `control-plane/alembic/versions/0010_automatic_workflow.py`
- `control-plane/src/intriqo/api/app.py`
- `control-plane/src/intriqo/api/v1/incidents.py`
- `control-plane/src/intriqo/api/v1/router.py`
- `control-plane/src/intriqo/api/v1/workflows.py`
- `control-plane/src/intriqo/auth/agent_scope.py`
- `control-plane/src/intriqo/config/__init__.py`
- `control-plane/src/intriqo/db/models/__init__.py`
- `control-plane/src/intriqo/db/models/agent_task.py`
- `control-plane/src/intriqo/db/models/workflow.py`
- `control-plane/src/intriqo/schemas/correlation.py`
- `control-plane/src/intriqo/services/agent_task_service.py`
- `control-plane/src/intriqo/services/correlation_context.py`
- `control-plane/src/intriqo/services/event_service.py`
- `control-plane/src/intriqo/services/finding_integrity.py`
- `control-plane/src/intriqo/services/incident_service.py`
- `control-plane/src/intriqo/services/policy_service.py`
- `control-plane/src/intriqo/services/response_context.py`
- `control-plane/src/intriqo/services/workflow_service.py`
- `control-plane/tests/conftest.py`
- `control-plane/tests/integration/test_automatic_workflow.py`
- `control-plane/tests/integration/test_workflow_migration.py`
- `docs/evaluation/phase81/agents.txt`
- `docs/evaluation/phase81/automatic-normal.json`
- `docs/evaluation/phase81/automatic-restart.json`
- `docs/evaluation/phase81/control-plane-final.txt`
- `docs/evaluation/phase81/cpp.txt`
- `docs/evaluation/phase81/focused-final.txt`
- `docs/evaluation/phase81/helpers.txt`
- `docs/phase-8.1-automatic-workflow.md`
- `infrastructure/postgres/runtime-role.sql`
- `scripts/validation/automatic_workflow.py`
