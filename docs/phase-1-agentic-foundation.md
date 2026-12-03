# Phase 1 — Agentic Foundation

## Compatibility decisions (before implementation)

The verified Control Plane accepts task states PENDING, IN_PROGRESS, COMPLETED,
FAILED and CANCELLED, but has no cancellation transition. Findings accept SUCCESS,
INCONCLUSIVE and FAILED. Claims currently authorize INVESTIGATION only. These
contracts will remain unchanged. Execution lifecycle CLAIMED/RUNNING maps to
IN_PROGRESS; PARTIALLY_COMPLETED maps to COMPLETED with an INCONCLUSIVE finding;
TIMED_OUT/CANCELLED maps to FAILED with an explicit execution outcome. COMPLETED
means the attempt closed, not that the investigation was conclusive.

The new versioned execution receipt will live in existing finding_metadata. Registry
identity is implementation identity, never JWT ownership. Future specialist types
can register without altering routing, but registration cannot grant server rights.
Server enrollment and future specialist evidence policies must be implemented
before enabling those types in production. No additional persistent task store,
lease mechanism or migration is required.

Cancellation is cooperative at tool boundaries and before submission. Python code
running in this process is trusted; a deadline cannot forcibly terminate a blocked
extension. The existing HTTP timeout bounds individual network operations. The
launcher does not provide an OS sandbox.

## Implemented architecture

The existing `AgentOrchestrator.execute_task` is the persisted entry point used by
both one-shot and polling runners. `process_event` remains the local deterministic
demo path. Production registration of `InvestigationAgent()` automatically adds an
`InvestigationAdapter`; it delegates to the existing investigator, including its
grounding, detector routing, evidence normalization and finding construction.
No specialist implementation or detector was replaced.

```mermaid
flowchart LR
  CP[Existing CP queue and atomic claim] --> O[AgentOrchestrator]
  O --> V[ExecutionTask validation]
  V --> R[AgentRegistry: type and capability]
  R --> S[ScopedSession and existing heartbeat]
  S --> A[InvestigationAdapter]
  A --> I[Existing InvestigationAgent]
  I --> S
  S --> F[Validated finding with execution receipt]
  F --> DB[Existing CP transaction, finding uniqueness and audit]
```

`AgentRegistry` retains local `Agent` registration for the demo and adds explicit
`RegisteredAgent` implementations for persisted execution. It rejects duplicate
IDs, ambiguous routes, unsupported contracts/tools, invalid identity and changed
identity after registration. Availability is controllable independently of stable
implementation identity. Registration happens at startup; runtime availability
changes are intended for the owning process. No module discovery, dynamic imports,
provider loading, network response tools or shell tools were added.

The registry supports INVESTIGATION, THREAT_INTEL, CORRELATION and RESPONSE as
types. Only Investigation has a production adapter. Multi-type execution tests
use explicitly named deterministic test implementations; they are not production
Threat Intelligence, Correlation or Response agents. Future implementations
subclass `RegisteredAgent`, return a validated `AgentIdentity`, implement `run`,
and register explicitly. Core routing does not need another type-specific branch.
Server-side enrollment and evidence policies remain a separate prerequisite for
enabling those implementations.

## Contracts and execution controls

`contracts/execution.py` contains frozen standard-library value objects. Existing
HTTP DTO fields remain authoritative: `ExecutionTask.from_control_plane` validates
and projects them, including identifiers, priority, status, timezone-aware creation
and lease timestamps, event and incident references. This phase executes tasks
with an assigned primary event and incident. Context is bounded with the existing
evidence canonicalizer. Arbitrary task context is not forwarded to the specialist.

The reserved optional `context.execution` object accepts only:

```json
{
  "schema_version": "agent_execution.v1",
  "trace_id": "incident-workflow-1",
  "deadline": "2027-01-01T00:00:00Z",
  "prerequisites": ["previous-task-id"]
}
```

Omitting this object preserves existing tasks: trace defaults to task ID, there is
no explicit execution deadline, and there are no prerequisites. Empty/invalid
explicit timestamps and unsupported versions are rejected. Creation time and
lease time come from the CP DTO; execution deadline is independent of renewal.

`AgentIdentity` has stable ID, type, semantic implementation version, permission
profile, availability and a `Capability`. Capability declares task types, permitted
operations, input/output versions and LLM requirement. This runtime rejects LLM
requirements and all undeclared tool names. No JWT subject or claim token appears
in the identity, task projection, execution context or result envelope.

`ExecutionContext` carries only the validated assignment, identity, cancellation
signal and immutable prerequisite result envelopes. Its authorized initial
references are the primary event and incident. `ScopedSession` adds related event
read scope only from the assigned incident returned by the CP. It checks operation
capability, exact task/incident/event scope, live lease, cancellation and deadline
before operations and after evidence reads. It exposes no general HTTP request,
query, command or filesystem interface. Task context passed to the investigator is
stripped; relationship expansion still requires the authorized incident read.

`ResultEnvelope` validates task and agent identity, typed outcome, findings,
evidence references, error/warning categories, finite nonnegative duration and
trace. Evidence records are reparsed through the existing v1 contract; hashes,
reference conflicts, authorized references and grounding references are checked
before submission. Findings and numeric confidence are checked before the legacy
DTO conversion. The existing agent result return type remains available to CLI
callers; its metadata includes the new execution receipt.

The wire receipt at `finding_metadata.execution` contains the versioned envelope,
start/end times, incident ID, attempt, retry count and renewal-failure count.
`contracts/agents/agent_execution_v1.json` is generated from the independent
Control Plane `ExecutionReceipt` model; a parity test checks it. Server validation
binds receipt task/type/agent label/incident/trace/outcome/evidence/findings to the
assigned task and payload. Optional legacy findings without the reserved
`execution` key remain accepted under their existing authorization contract.

## Lifecycle, leases and failure handling

| Execution state/outcome | Existing CP representation |
|---|---|
| PENDING | PENDING; queue discovery only |
| CLAIMED | IN_PROGRESS with JWT subject and current proof token |
| RUNNING | IN_PROGRESS with the same renewable lease |
| COMPLETED / SUCCESS | COMPLETED task, SUCCESS finding |
| PARTIALLY_COMPLETED / PARTIAL_SUCCESS | COMPLETED task, INCONCLUSIVE finding |
| FAILED | FAILED task, FAILED finding |
| TIMED_OUT | FAILED task/finding, explicit TIMED_OUT receipt |
| CANCELLED | FAILED task/finding, explicit CANCELLED receipt |

`ExecutionLifecycle` rejects restarting a terminal attempt. Before calling an
implementation the orchestrator validates the DTO and renews through the existing
claim endpoint, proving subject and token ownership on the server. Expired leases
are rejected before execution. A process-wide active-task set rejects overlapping
dispatches across orchestrator instances; the database remains the authority
across processes. The active set is cleared in `finally` and is not a task store.

The existing heartbeat class moved to `orchestrator/lease.py`. The investigator
imports it under its previous internal name and accepts an optional managed
heartbeat. Direct investigator calls still own their original heartbeat; the
orchestrated path injects the one already running. Constructor/environment interval
configuration is preserved through the adapter. There is never an inner and outer
renewal thread for the same execution. Stop-before-submit and server-side fencing
remain in force. Renewal failure blocks subsequent tools and result submission;
no failure finding is submitted after lease loss.

Cancellation and deadlines stop at checkpoints. The polling runner shares its
SIGINT/SIGTERM event with the active orchestrator and stops claiming more tasks.
An implementation must checkpoint during long computation. There is no detached
worker thread used to pretend a timed-out computation has stopped. An in-flight
HTTP operation may take its configured timeout (normally 10 seconds), and trusted
Python extensions that never return cannot be forcibly terminated by this design.

Safe reads retry once on transport failure or selected temporary HTTP responses,
with a short interruptible delay for evidence reads. Task work is never automatically
rerun. Terminal POST is sent once: on a temporary failure it queries the assigned
finding and accepts only a matching receipt/result. If acknowledgement and
reconciliation both fail, the outcome remains uncertain, no failure write is
sent over it, and a later dispatch can replay the CP's accepted finding. Normal
POST acknowledgement is also checked against the proposed result. Terminal
partial results replay as partial and never start a second investigation.

Agent exceptions, malformed results, cancellation and deadline expiry produce
sanitized local categories. When ownership remains safe, a FAILED finding stores
the explicit failure outcome using the existing atomic finding/audit transaction.
If the CP cannot accept the receipt, the local result does not claim persistence.
Unavailable implementations, invalid tasks, failed prerequisites and rejected
ownership do not execute an agent. Tasks without a safe terminal write remain
recoverable through existing lease expiry/reclaim; there is no hidden terminal
retry scheduler.

## Controlled coordination

`execute_tasks` accepts at most 128 distinct existing `(task_id, claim_token)`
pairs. It executes in caller-supplied order, independently continuing unrelated
tasks after a failure. Dependencies must refer to an earlier successful result;
missing, cyclic/out-of-order, failed or partial prerequisites block downstream
execution. It never claims or creates another task implicitly.

The orchestrator passes immutable validated result envelopes through
`ExecutionContext.upstream`. Trace IDs must agree. Upstream evidence references
must fit the destination's explicitly assigned primary event/incident scope;
related-event-only references are conservatively rejected for handoff in this
phase. References are preserved, never rewritten to manufacture authority.
Broader cross-incident correlation needs an explicit server authorization design.
No agent messaging bus or access to another implementation's internal state exists.

## Observability and security boundary

Every normal execution/replay emits a structured `agent_execution` log containing
trace/task/agent/incident IDs, attempt, start/end, outcome, failure category,
lifecycle history, task duration, agent duration, read/reconciliation retries and
renewal failures. Exceptions are categorized rather than interpolated into these
logs. `ExecutionMetrics.snapshot()` provides process-local counters, total task
and agent durations, and success/partial/failure/timeout/cancellation rates.
Attempt is 1 per dispatch: retries are HTTP reads/reconciliation, not new agent
attempts. Metrics include replay dispatches and reset on process restart.

The existing required `FINDING_SUBMITTED` audit stores a compact validated
execution receipt summary in the same transaction. Claim/start/finalization audit
behavior and Phase 0.5 append-only migration remain unchanged. Rejected operations
and cases where the database is unavailable have operational logs rather than a
false claim of durable audit persistence. No packet bodies, credentials or raw
agent exception text are added to execution logs.

Server enrollment still authorizes INVESTIGATION only. Registering RESPONSE or
claiming a different implementation identity cannot grant response authority.
Existing JWT role/subject enforcement, live lease proof, task-scoped evidence,
source/incident matching and database finding uniqueness continue to apply.
Registry types do not become JWT capabilities. No production database migration
or service enrollment was applied during this phase.

These are application boundaries for trusted code. Python plugins in the same
process can introspect private fields or import system modules; neither a narrow
facade nor the environment-filtering launcher is an OS security sandbox. Use
separate service credentials, runtime database roles, process/container/network
isolation and reviewed implementations for deployment. No arbitrary-code plugin
installation or hostile in-process isolation is claimed.

## Tests and review results

Implementation date: 3 December 2026. Phase 0.5 changes already present in the
working tree were preserved; no commit was created. Before implementation, the
reports, orchestrator/registry/runner, investigator, evidence contracts, task and
finding DTOs, claim repository, lifecycle/finding service, scope authorization,
ORM models, migration 0008 and existing tests were reviewed.

Baseline reruns: **140 agent tests passed** (0.57s) and **216 Control Plane tests
passed** (34.45s). The first disposable database used SQL_ASCII and rejected the
Unicode observation fixture (215 passed, one failed); switching the disposable
test database to UTF8 restored the baseline without changing the assertion or
application. An earlier startup attempt lacked permission for PostgreSQL's
default socket directory; the cluster uses its own temporary socket directory.

| Final executed check | Actual result |
|---|---|
| Full agent suite | **193 passed**, 0.47s (140 existing plus 53 new) |
| Full Control Plane suite, real PostgreSQL/ASGI | **232 passed**, 39.14s (216 existing plus 16 new) |
| ML unit suite | **609 passed**, 13 warnings, 14.25s |
| ML integration with existing release engine | **21 passed, 3 skipped**, 2.27s |
| Selected root runtime/boundary helpers | **42 passed**, 4 warnings, 8.71s |
| Ruff F/I checks for every Phase 1 Python file | Passed |
| `git diff --check` | Passed |

The 53 new agent cases cover all four registration types, duplicate/ambiguous
identity handling, availability, malformed identities/capabilities/tasks/results,
version rejection, expiry and invalid proof, partial replay, cancellation before
and during work, timeout, sanitized exceptions, scoped reads and undeclared tools,
lost acknowledgement, bounded reads, overlapping dispatch, real heartbeat renewal
and failure, prerequisite handoff and rejection, independent continuation,
terminal lifecycle rejection, uncertain-write preservation, metrics and preserved
heartbeat configuration. The existing forwarding test now supplies a full CP DTO,
asserts the original proof token reaches the investigator through a scoped facade,
and verifies the shared heartbeat and persisted success. Assertions were
strengthened for the new boundary; no existing test was removed.

The 16 new CP cases execute the real sync orchestrator and investigator through
an HTTP transport bridge to FastAPI and PostgreSQL. They cover partial result
persistence/replay, lost HTTP acknowledgement with one finding, explicit cancelled
receipt, ten malformed/forged receipt variants, actual background renewal and
lease-loss fencing, and exported-schema parity. Existing tests continue to cover
JWT enrollment, cross-task reads/submissions, concurrent claims, finding races,
legacy evidence compatibility, migration upgrade/downgrade and audit rollback.

Two ML integration skips lack completed capture/raw-PCAP/enrolled-replay artifacts;
one requires the opt-in external CIC-IDS2017 dataset. Warnings include existing
Pytest async-loop configuration, estimator serialization/runtime version mismatch,
and deprecated JWT datetime calls. C++ and React were not modified or rerun during
Phase 1; the earlier reported 157 C++ and 21 dashboard passes are historical,
not new Phase 1 verification. No deployment, live capture, production load test,
hostile-plugin sandbox test or external provider call was performed.

Reproduction uses the existing interpreters (agent/ML global Python; Control Plane
`.venv/bin/python`). No dependency installation was required. The agent local venv
still points at an unavailable interpreter; the CP venv avoids the global
SQLAlchemy/Python compatibility issue recorded in the audit.

```bash
# From agents/
python3 -m pytest -q -p no:cacheprovider

# From control-plane/; this database must be disposable, never the app database.
TEST_DATABASE_URL=postgresql+asyncpg://phase1_test@127.0.0.1:55441/intriqo_phase1_utf8 \
DATABASE_URL=postgresql+asyncpg://phase1_test@127.0.0.1:55441/intriqo_phase1_utf8 \
APP_ENV=test REQUIRE_EMAIL_VERIFICATION=false \
.venv/bin/python -m pytest -q -p no:cacheprovider

# From ml/
python3 -m pytest tests/unit -q -p no:cacheprovider
INTRIQO_ENGINE_BINARY=/run/media/rayan/Workspace/01_Projects/intriqo/build/intriqo-runtime-release/engine/intriqo-engine \
python3 -m pytest tests/integration -q -rs -p no:cacheprovider
```

The helper selection was `test_flow_feature_boundary.py`, `test_demo_lab_scripts.py`,
`test_demo_topology.py`, `test_runtime_token_refresh.py`, `test_smoke_freshness.py`
and `test_agent_environment.py` under `tests/e2e`, with
`PYTHONPATH=ml/src:engine/tests/fixtures` and the same existing engine binary.
The disposable PostgreSQL 18 cluster was under `/tmp/intriqo-phase1-pg`, bound to
loopback port 55441; it is stopped after verification. This tests PostgreSQL 18,
not an independent PostgreSQL 16 deployment validation. No migration was applied
to the user's application database. Test logs are in `/tmp/intriqo-phase1-*.log`.

## Performance and remaining debt

Registry lookup is linear in the small registered implementation set. A batch
is bounded to 128 tasks and executes serially; callers must account for leases
expiring while waiting in a batch. There is no claim prefetch pool, worker queue
or speculative concurrency. Each active execution has one heartbeat thread,
which is stopped/joined before finalization and cleanup. Preflight adds one claim
renewal request to prove ownership before implementation entry. The investigator's
original task read and idempotency read remain intact. Evidence normalization and
validation add deterministic CPU work proportional to the bounded result size.
These are design considerations, not a measured production throughput claim.

Remaining limitations are explicit:

- Cancellation/deadline enforcement is cooperative, and HTTP timeouts are per
  operation. Strong termination/isolation needs a separate process/runtime design.
- Only INVESTIGATION is server-enrolled. Future specialists require real
  implementations, reviewed evidence tools and least-privilege server policies.
- Tasks in this phase require an assigned event and incident. Cross-incident,
  standalone enrichment and broader related-event result handoff need explicit
  authorization extensions; they are not inferred from agent-declared capability.
- Batch dependency ordering is explicit and in-memory. There is no durable DAG,
  automatic reordering or automatic downstream task creation. Rejected downstream
  tasks remain available for a later valid dispatch or operator handling.
- Logs/metrics are process-local. Receipts freeze before terminal POST, so a
  later acknowledgement-reconciliation retry appears in local metrics/logs but
  cannot amend the already committed receipt. There is no metrics exporter or
  durable global attempt counter. Audit durability still depends on the CP and
  production role/migration deployment.
- An ambiguous submission is deliberately not overwritten. Recovery uses the
  existing accepted-finding read and lease-reclaim path; external reconciliation
  scheduling and HTTP `Retry-After` policies are future operational work.
- The prior large-incident evidence normalization bound, cross-entity scalar
  contradiction semantics, service-token rotation/revocation, production launcher
  isolation and deployment/CI debt described in earlier reports remain outside
  this phase. No LLM, Redis, WebSocket or response executor was introduced.

Phase 1 ends here. Phase 2 was not started.

## Complete Phase 1 file list

This list is relative to the captured Phase 0.5 working tree, not `git HEAD`.
The working tree also contains earlier authorized Phase 0/0.5 changes.

| Change | File |
|---|---|
| Created | [agents/src/intriqo_agents/contracts/execution.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/contracts/execution.py) |
| Modified | [agents/src/intriqo_agents/investigation/agent.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/investigation/agent.py) |
| Created | [agents/src/intriqo_agents/orchestrator/adapters.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/adapters.py) |
| Created | [agents/src/intriqo_agents/orchestrator/lease.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/lease.py) |
| Created | [agents/src/intriqo_agents/orchestrator/lifecycle.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/lifecycle.py) |
| Modified | [agents/src/intriqo_agents/orchestrator/main.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/main.py) |
| Modified | [agents/src/intriqo_agents/orchestrator/orchestrator.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/orchestrator.py) |
| Modified | [agents/src/intriqo_agents/orchestrator/registry.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/registry.py) |
| Created | [agents/src/intriqo_agents/orchestrator/session.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/session.py) |
| Created | [agents/tests/unit/test_execution_foundation.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/tests/unit/test_execution_foundation.py) |
| Modified | [agents/tests/unit/test_orchestrator.py](/run/media/rayan/Workspace/01_Projects/intriqo/agents/tests/unit/test_orchestrator.py) |
| Modified | [contracts/README.md](/run/media/rayan/Workspace/01_Projects/intriqo/contracts/README.md) |
| Created | [contracts/agents/agent_execution_v1.json](/run/media/rayan/Workspace/01_Projects/intriqo/contracts/agents/agent_execution_v1.json) |
| Created | [control-plane/src/intriqo/schemas/execution.py](/run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/execution.py) |
| Modified | [control-plane/src/intriqo/services/agent_task_service.py](/run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/agent_task_service.py) |
| Modified | [control-plane/src/intriqo/services/finding_integrity.py](/run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/finding_integrity.py) |
| Created | [control-plane/tests/integration/test_execution_foundation.py](/run/media/rayan/Workspace/01_Projects/intriqo/control-plane/tests/integration/test_execution_foundation.py) |
| Created | [docs/phase-1-agentic-foundation.md](/run/media/rayan/Workspace/01_Projects/intriqo/docs/phase-1-agentic-foundation.md) |
