# Phase 4 — Correlation Agent

## Contract decisions before implementation

The Control Plane deterministic five-minute event grouping remains authoritative
and unchanged. Correlation tasks already exist in the enum but require separate,
empty-by-default CORRELATION_AGENT_ACTORS enrollment.

Existing list_findings only authorizes the worker's own task. A new bounded,
lease-token-protected correlation-context read will expose validated finding
projections from the assigned incident, without granting general task/finding
reads. Projections preserve upstream identity and hashes and are checked against
the database on submission; they use the existing TOOL_RESULT evidence kind and a correlation-finding digest namespace.

Graph evidence uses TOOL_RESULT/DETERMINISTIC_TOOL with a task-bound digest.
The existing finding transaction, lease, audit and replay path remain unchanged.
Numeric confidence remains the required 0.0 unassessed compatibility sentinel;
categorical relationship assessments are not probabilities. Optional shared
reasoning is stored separately and cannot mutate the deterministic graph.

## Architecture and execution flow

`CorrelationAgent` (`correlation_agent`, implementation `1.0.0`) is a registered
specialist for explicit `CORRELATION` tasks. One-shot and polling startup register
it alongside Investigation and Threat Intelligence. It uses the existing queue,
claim token, heartbeat, execution receipt, idempotent finding submission and
Control Plane audit transaction. There is no new event store or graph database.

```mermaid
flowchart TD
  CP[Existing Control Plane incident grouping] --> T[Explicit CORRELATION task and lease]
  T --> S[ScopedSession]
  S --> E[Assigned incident and bounded linked event snapshots]
  S --> F[Lease-protected validated upstream finding projections]
  E --> A[Deterministic indexed analysis tools]
  F --> A
  A --> G[Typed graph, timeline, repeated observations and gaps]
  G --> R[Optional shared reasoning receipt]
  R --> V[Independent consumer checks and authoritative snapshot comparison]
  V --> P[Existing finding persistence and audit]
```

The authoritative grouping service in
`control-plane/src/intriqo/services/correlation_service.py` is unchanged. Its
five-minute directional detector grouping, analyst-linked ML behavior and locking
remain intact. Analytical relationships never merge incidents, change severity,
create downstream tasks or authorize actions.

## Authorized upstream context

`GET /api/v1/agent-tasks/{task_id}/correlation-context` is restricted to an enrolled
AGENT with an active CORRELATION lease and matching `X-Claim-Token`. It returns at
most eight recent successful/inconclusive Investigation/Threat Intelligence
findings whose primary events belong to that assigned incident. It does not widen
generic `/findings` or `/agent-tasks` reads. The query reads nine rows to detect
truncation and orders deterministically by creation time and finding ID.

Each projection is validated against `correlation_finding_v1.json`. It contains
finding identity, upstream task ID, agent/source, event/incident IDs, bounded
summary, original evidence reference/hash pairs, indicator IDs, gaps,
contradictions and up to eight source-intelligence observations. Original
source verdict, previously assessed freshness and retrieval time remain source
assertions. Historical `FRESH` in an upstream finding is not a new freshness
assessment at correlation time. Ungrounded, invalid or oversized legacy findings
produce explicit gaps instead of silently becoming trusted input.

Projections use `ev:v1:tool:correlation-finding:<sha256>` and existing
TOOL_RESULT/DETERMINISTIC_TOOL records: they are deterministic projections of
persisted source evidence, not newly collected intelligence. On submission the
Control Plane retrieves each referenced finding, rebuilds the projection, and
requires exact equality and the correct digest. Validated upstream task IDs are
retained without granting access to those tasks. Original findings/evidence remain
in their existing storage; the projection is a bounded audit receipt, not a
second intelligence store.

The ML worker currently emits `ML_ANOMALY` events rather than a separate finding
API contract. The agent consumes those authorized events and associated
Investigation findings with source `ML`. It does not invent an ML-worker finding
endpoint. Predictions and anomaly labels remain experimental observations.

## Deterministic algorithms and tools

Ten explicitly registered tools have strict input/output DTOs, capability and
lease checks, authorized-reference checks, five-second cooperative time limits,
structured task/trace logging and bounded error envelopes. At most 32 tool calls
are allowed per run. Scope/cancellation errors propagate; invalid analysis data
fails closed. No tool accesses an external intelligence service or executes a
security action.

| Tool | Algorithm |
| --- | --- |
| `cor_refs` | Reject duplicate event references/finding IDs and unauthorized inputs |
| `cor_entities` | Index canonical entity IDs to event references; bounded entity nodes |
| `cor_indicators` | Connect consecutive observations per shared indicator index, avoiding complete pairwise cliques |
| `cor_timeline` | Sort aware timestamps in UTC; stable reference tie-break for serialization; ties remain explicitly unordered |
| `cor_windows` | Measure consecutive known-event time deltas; proximity edges remain weak context |
| `cor_behaviors` | Group by exact directional source/destination/type; segment by bounded first-to-last span; count repeated observations and bursts |
| `cor_relationships` | Conservative scan-followed-by-observation hypotheses on the same directional endpoints |
| `cor_findings` | Persisted finding-to-event links, exact finding-indicator matches, and source-observation membership |
| `cor_deduplicate` | Deduplicate stable relationship IDs |
| `cor_consistency` | Recompute permitted relationship candidates and require exact typed proposal equality |

Network indicators reuse Phase 3 normalization and SHA-256 `kind:normalized`
identities. IP roles are tracked separately; conflicting source/destination alias
fields suppress the corresponding role and add a gap. Ports/protocols remain
context entities but cannot, by themselves, establish a meaningful relationship.
Opaque host labels are exact, case-sensitive values and are never resolved.
Domain/hash matching preserves Phase 3 semantics; arbitrary narrative text is not
mined for indicators. Each event retains at most twelve structured entities.

The primary event is inspected first, followed by lexically ordered linked IDs,
up to the configured event cap. This is a reproducible bounded sample, not a
claim to retrieve the newest N events. Events outside the primary usable event's
configured time window are excluded with explicit gaps. Missing/invalid/naive
timestamps are preserved in the original payload, receive unknown timeline
positions, and cannot support temporal, burst or sequence claims. Unknown time
does not invalidate an independently observed exact entity match.

Shared entity indexes produce a sparse consecutive chain per entity. Every
emitted edge has direct support, but the graph intentionally does not enumerate
all possible pairs. Repeated-behavior clusters split when first-to-last span
exceeds the configured analysis window. Rate is `(count - 1) * 60 / span_seconds`,
measuring observed inter-arrival frequency, not packet rate or estimated attack
frequency; a zero span yields unknown rate. A burst means at least the configured
count occurs in a sliding burst-duration window. These are descriptive heuristics
rather than calibrated detection thresholds.

## Graph and timeline contracts

The published `correlation_graph_v1.json` schema is packaged independently with
the Control Plane and parity-tested against the worker's Pydantic contract.

Nodes support EVENT, INCIDENT, ENTITY, FINDING, INTELLIGENCE and HYPOTHESIS. Each
has a stable ID, bounded label and evidence references. Hypotheses include the
reviewed ATT&CK ID/reference/version. Source intelligence nodes point to validated
finding projections that preserve the upstream observation reference and hash.
At most eight intelligence nodes are displayed across the graph; additional
projected observations remain in the finding receipt with an explicit graph gap.

Every relationship includes a digest ID, source/target nodes, typed relationship,
evidence references, derivation-method version, observation timestamps, measured
time delta where available, concise explanation, validation status and categorical
classification. Supported types are SAME_SOURCE_IP, SAME_DESTINATION_IP,
SHARED_INDICATOR, TEMPORALLY_ADJACENT, REPEATED_BEHAVIOUR, RELATED_FINDING,
RELATED_INTELLIGENCE, FINDING_INDICATOR and SUPPORTS_HYPOTHESIS. Unavailable
contradiction edges are not fabricated; upstream contradictions are preserved in
the graph and shared grounding instead.

Timeline entries contain event reference/time/type, entity references, related
finding references (including intelligence), original evidence references,
serialization order and KNOWN/TIED/UNKNOWN ordering. Unknown timestamps appear
last for display but have null order: this does not assert that they happened
last. No missing event is synthesized to complete a timeline.

The graph is one task-bound `ev:v1:tool:correlation:<sha256>` EvidenceRecord. Its
typed payload contains the task and incident IDs, policy, graph, timeline,
patterns, gaps, contradictions and reasoning mode. The existing content hash
protects the record. Compact `correlation_report.v1` metadata points to that graph
and records counts/classification; it does not duplicate the entire graph.

## Classification and attack-sequence boundaries

| Classification | Meaning |
| --- | --- |
| DIRECTLY_RELATED | At least one exact cross-event entity or repeated directional-behavior relationship; this is factual shared context, not a claim of shared attacker/intent |
| POTENTIALLY_RELATED | Validated partial-sequence hypothesis without stronger retained direct edges |
| WEAKLY_RELATED | Only measurable temporal adjacency, without substantive shared-event support |
| INSUFFICIENT_EVIDENCE | Fewer than two usable events or no supported retained relationship |
| UNRELATED | Reserved; absence of a relationship in a bounded snapshot does not establish unrelatedness |

Individual finding/source-membership edges can be directly supported without
raising the overall event-relatedness classification. Relationship strength,
source evidence quality and model-reported ordinal confidence are distinct.
There is no numeric correlation score. The existing result remains INCONCLUSIVE,
with required compatibility confidence `0.0` and
`UNASSESSED_NOT_PROBABILITY`.

The only implemented sequence rule requires a structured scan with at least two
distinct valid destination ports, followed at a strictly later time by an
ML_ANOMALY, SYN_FLOOD, CONNECTION_ATTEMPT or SUSPICIOUS_CONNECTION observation on
identical directional endpoints within the window. Events of those latter types
are consumed only if actually present; this does not add new detectors.

The scan portion is consistent with [MITRE ATT&CK T1046 Network Service
Discovery](https://attack.mitre.org/techniques/T1046/), version 3.2, reviewed
2026-12-03. The later stage remains unknown. No initial access, execution,
persistence, escalation, lateral movement, command-and-control or exfiltration
stage is inferred from a scan or ML score. Authorized scanning and unrelated later
activity remain alternative explanations. Missing endpoint telemetry and intent
prevent a complete attack-chain claim.

## Shared reasoning and model-output validation

The dedicated CORRELATION prompt is version `1.1.0`. The example profile remains
disabled. When explicitly enabled, the existing ContextBuilder receives authorized
original event/incident records, validated finding projections, graph evidence,
grounding gaps and contradictions. Existing redaction, whole-record context
budgets, provider enrollment, citation validation and output limits remain active.

The shared output remains `reasoning_output.v1`: concise summary, cited claims,
uncertainty/evidence sufficiency, missing evidence, contradictions, recommendations
and existing read-tool proposals. Hidden chain-of-thought is neither requested nor
stored. No schema extension grants models graph-writing or execution authority.

`validate_relationship_proposal` validates typed candidate relationships by
recomputing deterministic candidates, including exact endpoints, time, references,
classification and hypothesis status. Unsupported entities, fabricated evidence,
altered measurements and promotions are rejected. Model prose remains a separate
unverified explanation receipt; it is never promoted to graph relationships.
JSON validity and real citations cannot prove semantic correctness of generated
prose. The consumer independently rechecks graph relationships before persistence.

`NOT_PERFORMED_DISABLED` means no reasoning engine was attached.
`REQUESTED_SHARED_ENGINE` means the engine was asked; its separate receipt records
whether the profile/model was enabled and generation actually succeeded. A
provider outage or invalid output preserves deterministic analysis.

## Independent evidence validation and security model

The Control Plane validates schema, task/incident binding, graph digest, node and
reference uniqueness, event occurrence, entity identity/roles, relationship
support, timestamp deltas, temporal order/ties, pattern measurements,
classification, hypothesis support, upstream contradictions and metadata parity.
Correlation event endpoints, types, timestamps and details are compared with
authoritative persisted events, and finding projections are rebuilt from stored
findings. Generic cross-task/event authorization remains in force.

| Threat | Boundary | Residual limitation |
| --- | --- | --- |
| Cross-task access | Separate enrollment, assigned incident, active lease plus token for context, ordinary scoped event reads | Trusted Python worker code is not an OS sandbox |
| Forged findings/graphs | Hash validation plus database projection comparison and independent relationship checks | Upstream observations can themselves be incorrect; hashes are not truth proofs |
| Prompt injection | Untrusted evidence stays outside system instructions; no autonomous tool execution; graph remains deterministic | Model explanations may still be misleading |
| Unsupported causality/attack attribution | Weak temporal edges, explicit partial hypotheses, restricted ATT&CK rule, no model graph writes | Exact endpoint identity can reflect NAT, proxies or shared infrastructure |
| Graph/context exhaustion | Hard policy maxima, byte/count caps, indexed sparse edges, context budgets and cooperative deadlines | Oversized canonical payloads fail closed; hard CPU/I/O preemption requires process isolation |
| Duplicate findings/lease loss | Existing idempotent submission, replay checks, heartbeat and final fencing | Existing transport/cancellation remains cooperative |
| Malformed time and missing context | Unknown timestamps and explicit exclusion gaps | Bounded sampling can miss relevant observations; no unrelated incident search |

Graph relations are read-only analytical findings. There are no response actions,
policy decisions, scans, external intelligence requests or new database queries
available to the model. Read tools log IDs/counts/duration/error categories rather
than raw prompts, source text or credentials. Finding submission audit includes a
compact correlation receipt.

## Configuration, bounds and setup

Set the Control Plane's `CORRELATION_AGENT_ACTORS='["cor-worker"]'` and supply a
properly issued AGENT-role JWT with that subject to the worker through
`INTRIQO_AGENT_TOKEN`. Set `INTRIQO_CONTROL_PLANE_URL` as usual. Enrollment is empty
by default and does not grant Investigation or Threat Intelligence claim rights.
Create a CORRELATION task through the analyst-authorized existing task API with
real `event_id` and `incident_id`. Run
`python3 scripts/run-agent.py --task-id TASK_ID` or `--poll`.

An optional operator-owned JSON file at `INTRIQO_CORRELATION_CONFIG` can specify:

```json
{
  "window_seconds": 3600,
  "adjacency_seconds": 300,
  "burst_seconds": 60,
  "burst_count": 3,
  "max_events": 12,
  "max_findings": 6,
  "max_entities": 24,
  "max_relationships": 32
}
```

The one-hour default is an exploratory analytical horizon distinct from incident
grouping. Five-minute adjacency is display context only. Three observations in a
minute is a descriptive burst heuristic, not a validated attack threshold.
Operators should evaluate these values against their traffic and use case.
Hard maxima are 24-hour analysis, one-hour adjacency/burst spans, 16 events,
8 findings, 32 entity nodes, 48 relationships and 64 total graph nodes. Event
snapshot input is additionally bounded to 48,000 canonical bytes; the existing
64 KiB canonical record/metadata limits remain. Hypothesis and intelligence nodes
share the total-node budget. Limits and unavailable reads produce explicit gaps;
malformed/oversized analytical contracts fail closed.

Configuration files are bounded to 4 KiB. Invalid policy disables only the
Correlation registration, leaving other specialists operational. Unset policy
uses defaults. No task text, event or model can change these settings.

LLM reasoning stays off when `INTRIQO_LLM_CONFIG` is unset. For optional use,
follow Phase 2 model/provider setup and explicitly enable only the CORRELATION
profile with `agent_ids: ["correlation_agent"]`, selected models and
`prompt_version: "1.1.0"`. Inspect the reasoning receipt for actual generation.

## Complexity and limitations

For N events and at most K=12 entities per event, indexing is O(NK), sorting is
O(N log N), and sparse entity links are O(NK), not a global O(N²) clique. Repeated
behavior/sequence scans are linear after sorting. Finding indicator matches are
O(FNK) with F<=8 and N<=16. Consumer validation repeats bounded checks; the worker
performs at most sixteen event reads and one context request. The upstream query
and projection comparisons remain in the Control Plane's existing database
boundary. No performance claim covers unlimited event streams.

Limitations: bounded incident-only sampling, no graph expansion across incidents,
no packet/endpoint reconstruction, exact host matching only, partial ATT&CK
coverage, no calibrated probabilities, no independent verification of source
truth, no automatic promotion of model hypotheses, no hard preemption, and no
production model/traffic benchmark. Response Agent and Policy Engine remain
outside Phase 4.

## Verification

Tests use deterministic synthetic scenarios and mock providers, plus real
specialist-to-API-to-PostgreSQL integration. No paid or live model calls are
required. Final results and file inventory follow after validation.

Final results on 2026-12-03:

- Agent suite: **329 passed, 1 skipped**, 1.26 seconds. The skip is the existing
  opt-in live-provider test.
- Full Control Plane suite: **276 passed**, 55.69 seconds, against disposable
  PostgreSQL, including the final projection and ML-sequence tests.
- Worker environment/smoke freshness and ML compatibility entry-point checks:
  **4 passed, 1 skipped**, 8.05 seconds. The ML end-to-end test lacked its optional
  existing capture/model assets; no capture was generated.
- Ruff import/undefined-name checks for new modules passed; new Python files
  formatted; `git diff --check` passed.

The full regression run caught a compatibility bug in the initial graph consumer:
legacy evidence without `evidence_ref` must remain on the existing legacy
validation path. That was corrected without relaxing graph validation. An audit
assertion was also corrected to select the relevant receipt instead of assuming
unspecified database row order. Final tests pass after both corrections.

Coverage includes unrelated nearby events, shared sources/indicators, similar
behavior on unrelated endpoints, bursts, repeated events, incomplete scan-to-ML
sequences, missing/invalid/naive timestamps, timezone ties, upstream contradictions,
real Investigation and Threat Intelligence finding consumption, projected source
intelligence, model prompt trust separation, unsupported model relationship
proposals, cross-incident access, graph/reference/time/classification forgery,
rehashed upstream finding mutations, bounded graph expansion, invalid policy,
heartbeat renewal, cancellation, lease-loss fencing and idempotent replay. Schema
parity is checked for graph, projection and existing execution contracts.

Reproduce from the repository root:

```sh
(cd agents && python3 -m pytest -q -p no:cacheprovider)
# Configure DATABASE_URL and TEST_DATABASE_URL to the same disposable test DB.
(cd control-plane && APP_ENV=test REQUIRE_EMAIL_VERIFICATION=false \
  .venv/bin/python -m pytest tests -q -p no:cacheprovider)
python3 -m pytest tests/e2e/test_agent_environment.py \
  tests/e2e/test_smoke_freshness.py tests/e2e/test_ml_inference_integration.py \
  -q -p no:cacheprovider
```

The test run reused the existing disposable database on loopback port 55441.
Database fixtures create/drop test tables; do not target a production database.
An existing pytest-asyncio fixture-loop deprecation warning remains.

## Performance evaluation

A 100-run benchmark per scenario instantiated a fresh registry, ran the specialist
through the orchestrator and submitted to the deterministic mocked Control Plane
client. Events shared directional endpoints and had ten-second spacing. Default
relationship limits applied; `max_events` matched each scenario.

| Events | Median | p95 | Nodes | Retained relationships |
| --- | --- | --- | --- | --- |
| 2 | 6.45 ms | 7.75 ms | 5 | 4 |
| 12 | 34.38 ms | 37.10 ms | 15 | 32 |
| 16 | 42.48 ms | 46.25 ms | 19 | 32 |

These are in-process mock timings, not live API/database throughput, production
SOC load capacity or LLM latency. The sparse graph remains bounded as input grows;
truncated relationships are explicitly reported. No live provider/model calls,
paid APIs, active scans or security actions were used.

## Dependencies, migrations and final file inventory

No third-party dependencies, database migrations, event stores, queues or graph
databases were added. Control Plane package data includes two new JSON schemas.
The existing execution capability enum was extended for eleven scoped operations.
All reasoning profiles remain disabled in the checked-in example.

This inventory is measured against the workspace snapshot at the start of Phase 4,
so existing uncommitted Phase 3 changes are preserved and excluded unless this
phase further modified the file. The deterministic grouping engine, Investigation
Agent implementation, Threat Intelligence implementation, C++ and React components
are unchanged from that snapshot. Changes remain uncommitted.

| Change | File |
| --- | --- |
| Modified | `agents/README.md` |
| Modified | `agents/config/reasoning.example.json` |
| Modified | `agents/src/intriqo_agents/contracts/execution.py` |
| Modified | `agents/src/intriqo_agents/control_plane/client.py` |
| Created | `agents/src/intriqo_agents/correlation/__init__.py` |
| Created | `agents/src/intriqo_agents/correlation/agent.py` |
| Created | `agents/src/intriqo_agents/correlation/analysis.py` |
| Created | `agents/src/intriqo_agents/correlation/contracts.py` |
| Created | `agents/src/intriqo_agents/correlation/runtime.py` |
| Created | `agents/src/intriqo_agents/correlation/tools.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/adapters.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/main.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/session.py` |
| Modified | `agents/src/intriqo_agents/reasoning/prompts.py` |
| Created | `agents/tests/unit/test_correlation.py` |
| Modified | `contracts/agents/agent_execution_v1.json` |
| Created | `contracts/agents/correlation_finding_v1.json` |
| Created | `contracts/agents/correlation_graph_v1.json` |
| Modified | `control-plane/pyproject.toml` |
| Modified | `control-plane/src/intriqo/api/v1/agent_tasks.py` |
| Modified | `control-plane/src/intriqo/auth/agent_scope.py` |
| Modified | `control-plane/src/intriqo/config/__init__.py` |
| Created | `control-plane/src/intriqo/schemas/correlation.py` |
| Created | `control-plane/src/intriqo/schemas/correlation_finding_v1.json` |
| Created | `control-plane/src/intriqo/schemas/correlation_graph_v1.json` |
| Modified | `control-plane/src/intriqo/schemas/execution.py` |
| Modified | `control-plane/src/intriqo/services/agent_task_service.py` |
| Created | `control-plane/src/intriqo/services/correlation_context.py` |
| Modified | `control-plane/src/intriqo/services/finding_integrity.py` |
| Created | `control-plane/tests/integration/test_correlation.py` |
| Modified | `docs/agents/correlation-agent.md` |
| Modified | `docs/agents/overview.md` |
| Created | `docs/phase-4-correlation.md` |
| Modified | `scripts/run-agent.py` |
