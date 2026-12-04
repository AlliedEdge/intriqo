# Phase 5 — Response Agent

Implemented 4 December 2026. This phase ends at structured response proposals.
No Policy Engine, authorization workflow, execution tool, new task queue,
database migration, network change, endpoint action or notification sender was added.

## Context and architecture

The Phase 0 audit, Phase 0.5 hardening, Phase 1 execution foundation, Phase 2
reasoning, Phase 3 intelligence and Phase 4 correlation reports informed this
implementation. Actual registry, orchestrator, specialist/evidence models,
reasoning context, provider validation, task enrollment, finding persistence and
audit interfaces were inspected. Their earlier descriptions of planned phases
are historical; the code and this report describe Phase 5 behavior.

`ResponseAgent` is an explicit `RegisteredAgent`, identity `response_agent`,
version `1.0.0`, task type `RESPONSE`, `requires_llm=False`. Both one-shot and
polling startup register it. Server enrollment is separate and empty by default.
The existing Orchestrator implementation and all three previous specialist
implementations remain unchanged.

```mermaid
flowchart TD
  T[Existing RESPONSE task and verified lease] --> S[ScopedSession]
  S --> I[Assigned incident and at most four events]
  S --> U[Lease-protected specialist and prior response projections]
  I --> A[Deterministic assessment and strategy]
  U --> A
  A --> P[Versioned ActionRequest proposals and catalogue]
  P --> L[Optional shared reasoning: explanations and exact proposal copies]
  L --> V[Control Plane scope, source, schema and recomputation checks]
  V --> F[Existing finding transaction and audit]
```

There is no edge from proposals to an executor. Proposed incident review,
notification or monitoring is not an API mutation. Even informational work must
be reviewed and performed through a separate authorized process.

## Scoped input and provenance

`GET /api/v1/agent-tasks/{task_id}/response-context` requires an enrolled AGENT,
an owned active RESPONSE task and its current `X-Claim-Token`. It queries only
findings whose primary events are still linked to the assigned incident. Generic
finding and task read permissions are unchanged.

Selection is deterministic: the newest two SUCCESS/INCONCLUSIVE findings per
specialist (Investigation, Threat Intelligence, Correlation, Response), ordered by
creation time and finding ID. A third row detects omission. Each projection
retains finding/task/event/incident identity, original evidence references and
hashes, summary, limitations, contradictions and bounded structured analysis:

- Investigation: metric-validation receipt and finding statements.
- Threat Intelligence: report and at most four original source observations,
  including source reliability, freshness, timestamps and supplied mappings.
- Correlation: classification, at most eight relationships and timeline entries,
  and four patterns. Sequence relationships remain hypotheses.
- Response: previous proposal IDs, action categories, recommendation status and
  expiration. Actual approval/execution status is explicitly unknown.

Invalid, ungrounded or oversized upstream findings become unavailable gaps.
Projections use `ev:v1:tool:response-finding:<sha256>`. Before persistence, the
Control Plane re-reads each source row and demands exact projection equality and
digest agreement. This authorizes a bounded projection, not access to the source
task. Scope is rechecked against current incident membership.

Incident/event records use existing EvidenceRecord provenance. Response events
are compared against authoritative event identity, type, endpoints, time, details
and severity. Incident status and severity must still match the database when the
finding is submitted. A concurrent relevant change rejects the stale proposal.
The response report is a task-bound `TOOL_RESULT` with
`ev:v1:tool:response:<sha256>`, persisted inside the existing finding evidence.

## Assessment methodology

No free-text summary, model confidence or arbitrary incident metadata can grant
certainty. The deterministic method uses these explicit criteria:

| Assessment | Criterion and interpretation |
| --- | --- |
| Severity | Maximum persisted incident/event severity: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL. This is triage priority, not a probability or proof of compromise. |
| SUSPECTED_MALICIOUS | An analyzed event is PORT_SCAN, UDP_SCAN or SYN_FLOOD. Suspicious detection is not proof of malicious intent. |
| ANOMALOUS_UNCONFIRMED | ML_ANOMALY without one of those deterministic detections. Experimental anomaly predictions remain unconfirmed. |
| BENIGN_OR_AUTHORIZED | Persisted incident disposition FALSE_POSITIVE. Describes the analyst disposition, not independent proof that all underlying activity is benign. |
| INSUFFICIENT_EVIDENCE | Other/missing supported event evidence. Reputation alone never confirms current behavior. |
| CONFIRMED_MALICIOUS | Reserved contract value; current sources cannot independently establish this. The current strategy never emits it. |
| Investigation support | DETECTION_REVIEWED only for a SUCCESS projection with no gaps, conflicts or metric issues; otherwise INCOMPLETE or UNAVAILABLE. Does not establish intent. |
| Intelligence quality | Conflicts dominate. Current reviewed adverse observations require reviewed source reliability, evidence availability, previously FRESH quality and a nonfuture observation age still within the source maximum age at response time. Otherwise adverse observations are historical/unverified; absent adverse observations and unavailable TI are distinct. |
| Correlation support | DIRECTLY_RELATED/POTENTIALLY_RELATED establishes related observations only. Other classifications are weak/insufficient; absent correlation is unavailable. |

Potential affected entities are canonical source/destination IPs observed in the
analyzed events, with supporting references. They are not assertions of asset
ownership or compromise. Invalid endpoints are excluded. Only an observed source
IP can appear in the declined block alternative; a destination or model-invented
IP cannot become that target.

Evidence sufficiency is PARTIAL when events are available, otherwise INSUFFICIENT.
Operational criticality, owners, NAT/shared use, change windows, intent and
successful compromise remain unverified. Contradictions remain unresolved and
increase the need for analyst review. All missing specialist types are explicit.
Compatibility confidence stays `0.0`, labeled unassessed, never calibrated.

## Catalogue and strategy

The immutable `response_catalogue.v1` has fourteen entries. Recommendation
support means the implementation can create a structured proposal; execution
support is **UNSUPPORTED for every entry**.

| Action | Recommendation support | Impact / current use |
| --- | --- | --- |
| REVIEW_INCIDENT | SUPPORTED | LOW operational risk; first choice for open incidents. |
| PRESERVE_EVIDENCE | SUPPORTED | MODERATE storage/privacy/load risk; proposed with suspicious/anomalous or relevant contextual evidence. |
| INCREASE_MONITORING | SUPPORTED | MODERATE overhead/privacy/alert volume; same selection criteria. |
| NOTIFY_ANALYST | SUPPORTED | LOW operational risk; recommendation for HIGH/CRITICAL severity or contradictions. No message is sent. |
| BLOCK_IP | SUPPORTED | HIGH disruption risk; only a NOT_RECOMMENDED alternative for suspicious source traffic. |
| RESTRICT_CONNECTION | UNSUPPORTED | HIGH disruption; no reviewed connection-control integration. |
| TEMPORARY_NETWORK_RULE | UNSUPPORTED | HIGH disruption; no rule-control integration. |
| RATE_LIMIT_SOURCE | UNSUPPORTED | HIGH risk to shared users; no traffic-control integration. |
| ISOLATE_HOST | UNSUPPORTED | HIGH disruption; host identity/integration unavailable. |
| INVESTIGATE_ENDPOINT | UNSUPPORTED | MODERATE collection impact; endpoint inventory/integration unavailable. |
| REVIEW_CREDENTIALS | UNSUPPORTED | MODERATE operational risk; credential identity and recovery context unavailable. |
| ESCALATE_SEVERITY | UNSUPPORTED | LOW impact category but no specialist incident-mutation capability. Analyst notification is the supported alternative. |
| WATCHLIST_INDICATOR | UNSUPPORTED | MODERATE false-positive/monitoring impact; no watchlist integration. |
| ADDITIONAL_LOGGING | UNSUPPORTED | MODERATE load/privacy/storage impact; no logging-control integration. |

Review comes first, followed by preservation and monitoring when justified,
then escalation to an analyst and the declined containment alternative. Reviewed
current adverse intelligence or related correlation findings can justify further
observation even without a supported deterministic detection. Historical reputation
alone does not select containment or imply a current attack.

FALSE_POSITIVE, RESOLVED and CLOSED incidents produce no new ActionRequests.
They retain the assessment and no-action explanation. The agent never reopens an
incident or overrides its disposition. CONTAINED incidents still receive review
and observation recommendations because containment effectiveness is unverified.

These conservative criteria deliberately leave possible threats uncontained.
Severe incidents require timely human review. No rule combines numeric model
scores into a purportedly calibrated threat probability.

## Risk, approval and rollback

Security risk is UNKNOWN for investigative/observational recommendations because
these can leave a real threat active. The declined block alternative is HIGH:
wrong-target selection, evasive threats and shared infrastructure are unresolved.
Operational LOW denotes analyst workload without an infrastructure mutation;
MODERATE denotes collection/monitoring load, privacy or retention consequences;
HIGH denotes possible loss of connectivity or service availability. UNKNOWN is
available in the contract when impact cannot be categorized. These are explicit
ordinal engineering categories, not fitted probability estimates.

All proposals require human approval. Recommendation statuses are INFORMATIONAL,
RECOMMENDATION, REQUIRES_APPROVAL and NOT_RECOMMENDED. The current generator uses
RECOMMENDATION for review/notification, REQUIRES_APPROVAL for preservation and
monitoring, and NOT_RECOMMENDED for the block alternative. INFORMATIONAL is a
reserved contract category, not an authorization shortcut.

Rollback is prose, never a command. REVERSIBLE means a prior configuration can
in principle be restored, subject to permissions and a captured baseline.
PARTIAL covers retained evidence and messages which cannot reliably be uncollected
or recalled. UNKNOWN covers unsupported operations lacking an inventory/recovery
path. Each proposal includes rollback obstacles and checks before implementation
and after reversal. No rollback is performed or claimed successful.

## ActionRequest and future policy contract

The old unused `action_request_v1.json` and placeholder policy evaluator are
unchanged. The new, incompatible contract is explicitly **action_request.v2** at
`contracts/actions/action_request_v2.json`. No migration of old proposals is
implied. Strong validation rejects extra fields, unknown action types and commands.

Fields include proposal/task/incident IDs, action type, typed target and its
references, justification, evidence references, assessment ID, expected benefit,
operational impact, security/operational risks, reversibility, rollback and
verification instructions, required permission categories, approval requirement,
creation/expiry times, support status and recommendation status. No ALLOW/DENY or
execution-result value is accepted. `policy_authorization` is always NOT_EVALUATED.

Proposal IDs are deterministic over task, action and target. There is one accepted
finding per task and replay returns that finding without regenerating proposals.
The complete report digest binds the evidence revision; proposal ID alone is not
an approval binding. Creation and expiry must be timezone-aware, with a positive
lifetime at most one hour. Current generator uses one hour; the CP rejects expired
reports and creation times more than five seconds in the future. This is a review
freshness limit, not permission to act during that hour. Expired proposals remain
historical evidence on replay.

A future policy component would need the entire immutable proposal, report digest,
current evidence/incident state, actor permissions, target ownership, protected
asset context and its own policy version. It must independently evaluate eligibility
and bind any approval to that exact revision and expiration. Phase 5 implements
none of those authorization decisions or execution interfaces.

## Shared reasoning

Response prompt version `1.1.0` uses the existing shared ReasoningEngine. It sees
only bounded authorized evidence: report/assessment/catalogue, selected upstream
projections, events, incident and explicit gaps. Excluded whole records are listed.
If the response report itself is excluded, model output is rejected.

The shared receipt output gains optional `action_requests` (maximum six; default
empty for older outputs). Non-Response provider schemas retain their previous
shape and do not advertise action proposals. The provider's Response schema contains the full strict
ActionRequest schema, exported as `contracts/agents/response_reasoning_output_v1.json`. The engine validates each object, requires an exact match
to a deterministic proposal, rejects duplicate IDs and checks included citations.
Other profiles cannot submit nonempty action_requests. The CP repeats structural
and exact-match checks independently, as well as reasoning receipt validation.

Generated text explains options, least-disruptive choices, consequences, uncertainty
and analyst checks. It is stored separately from deterministic assessment. The
model can select/copy proposal objects; it cannot change targets, approval flags,
expiry, risk categories or declined alternatives. No hidden chain-of-thought is
requested or persisted. Unavailable, malformed or rejected reasoning preserves
the deterministic finding. REQUESTED_SHARED_ENGINE does not assert successful
model generation; the separate receipt records the actual outcome.

## Security model and independent validation

| Threat | Boundary | Residual limitation |
| --- | --- | --- |
| Cross-incident/task retrieval | Server enrollment, owner/token/expiry fence, membership joins; unchanged generic read restrictions | Trusted worker code is not an OS sandbox. |
| Forged evidence/target | Source row comparisons, normalized observed targets, exact projection reconstruction, canonical hashes | Upstream detector/feed observations may themselves be wrong. |
| Altered risk, capability or approval | CP recomputes the full deterministic report and compares it; strict proposal schema | The rule catalogue requires versioned engineering review as capabilities evolve. |
| Prompt injection/scripts | Fixed trusted prompt, untrusted evidence section, redaction, exact proposal admission, no execution tool | Model explanatory prose can still be misleading. |
| Expired or stale proposal | Time checks, current incident fields and event comparison, immutable replay | No continual re-evaluation after persistence; future authorization must recheck. |
| Hidden contradictions | Original projections, report and grounding preserve limitations; CP rejects erased report gaps/conflicts | Bounds may omit additional context, with explicit limit gaps. |
| Privilege escalation | Required permissions are descriptive; no grant, admin impersonation or policy invocation | Deployment identities and process isolation remain operator responsibilities. |
| Duplicate work / lease loss | Existing claim, heartbeat, cancellation, idempotency and acknowledgement reconciliation | Cancellation is cooperative; hard preemption needs process isolation. |

The deterministic rules are a pure standard-library module. A byte-identical copy
is packaged in the CP as `response_rules.py` so independent consumer recomputation
requires neither the agent runtime nor an additional dependency. A parity test
prevents drift. The CP owns authentication, source truth and persistence checks;
sharing recommendation mathematics does not share execution authority.

## Bounds, reliability and configuration

At most four events, eight projections (two per type), fourteen catalogue entries
and six proposals are accepted. Projection size is at most 12 KB; event input is
bounded to 20 KB and combined input to 40 KB before the report. Existing canonical
record limits apply. Excess data yields explicit gaps or a structured failed task
if a strict record cannot be represented. Intelligence/graph projections are bounded;
this is not complete incident reconstruction. Existing retries apply only to safe
reads, not proposal execution. Existing shared provider limits, timeout, circuit,
redaction, cancellation and lease checks remain in force.

The `response_assess` capability admits deterministic bounded analysis;
`get_response_context` admits only the scoped read. No filesystem/network/execution
tool is added to the worker. Existing execution metrics cover elapsed agent/task
time, retries, outcomes and lease failures; existing reasoning metrics cover
provider calls, budgets and failures. Finding audit adds a compact response receipt
with report ref, proposal IDs, classification and NOT_EVALUATED authority state.

Setup:

1. Configure Control Plane `RESPONSE_AGENT_ACTORS='["response-worker"]'`.
2. Supply a correctly issued AGENT JWT for that subject through the existing
   `INTRIQO_AGENT_TOKEN` and set `INTRIQO_CONTROL_PLANE_URL`. This phase mints no token.
3. An authorized analyst creates a RESPONSE task with existing incident/event IDs
   using the existing task API. No automatic successor task is created.
4. Run `python3 scripts/run-agent.py --task-id TASK_ID` or `--poll`.
5. Leave `INTRIQO_LLM_CONFIG` unset for deterministic operation. For optional model
   use, follow Phase 2 setup and enroll only the RESPONSE profile with
   `agent_ids: ["response_agent"]`, a verified configured model and
   `prompt_version: "1.1.0"`. Checked-in models/profiles remain disabled.

No new dependencies or migrations. Additional schema JSON files are package data.
No C++, React, production database or infrastructure configuration was changed.

## Validation and limitations

Test results and complete file inventory follow below.
Tests use synthetic detections, authenticated API bridges and disposable local
PostgreSQL. Mock providers exercise structured reasoning; no live model or paid
API is needed. A synthetic latency sample is not a production throughput claim.

Known limitations include bounded incident-only sampling; no asset inventory,
identity inventory, execution/approval history or independently verified malicious
intent; conservative unsupported containment/endpoint integrations; potentially
misleading model prose; cooperative cancellation; existing deployment/token/process
isolation debt; and no automatic expiry cleanup, approval UI or downstream policy
service. False positives and closed dispositions produce no new action, while
high severity with incomplete evidence still calls for urgent analyst review.

## Executed verification

- Agent full suite: **366 passed, 1 skipped** (optional live-provider test).
- Control Plane full regression run: **290 passed** on the disposable PostgreSQL
  database, before the final additional response security/history cases.
- Final response integration and reasoning contract checks: **35 passed**.
- Additional projection-truncation checks after the final bounds review: **3 passed**.
- Root worker environment, smoke freshness and ML compatibility helpers:
  **4 passed, 1 skipped** (existing optional ML capture/model assets).
- Targeted Ruff import/undefined-name checks, changed-Python parse checks,
  schema/rules parity and `git diff --check` passed.

Coverage includes all twelve requested scenarios: scanning; incomplete SYN flood;
historical adverse reputation; correlated detections; conflicting intelligence;
shared IP risk; uncorroborated ML anomaly; critical incomplete incident; false
positive/no action; disruptive containment; expired/invalid proposals; unsupported
capabilities. Security cases include cross-task context, fabricated targets and
references, model injection/commands, malformed contracts, approval bypass,
provider outage and rehashed changes. Integration uses all three actual upstream
specialists, authenticated scoped APIs, finding persistence/audit, lease renewal,
cancellation, lease loss, replay and previous response proposal history.

The rehashed tampering tests update evidence hashes and grounding references, so
they exercise the independent response decision/scope gate rather than merely
failing an obsolete hash. A history test explicitly supplies a new idempotency
key for a follow-up review: the existing default correctly returns the prior
same-event/type task instead of silently creating a second one.

Local mock benchmark (50 fresh orchestrator/client runs per size, no providers or
HTTP/PostgreSQL latency): one event median **10.98 ms**, p95 **20.21 ms**; four events
median **11.89 ms**, p95 **23.44 ms**. This measures bounded local work, not production
throughput. Existing pytest async-loop configuration warnings remain.

Reproduce from `agents/` with `python3 -m pytest -q -p no:cacheprovider`.
For Control Plane use its existing `.venv/bin/python`, an explicitly disposable
`TEST_DATABASE_URL` and matching `DATABASE_URL`, `APP_ENV=test`, and
`REQUIRE_EMAIL_VERIFICATION=false`; run `-m pytest control-plane/tests -q -p no:cacheprovider`
from repository root. No live provider request or infrastructure action was made.

## Complete Phase 5 file inventory

Relative to the captured pre-Phase-5 workspace, which already contained the
uncommitted Phase 3 and Phase 4 changes. Those changes are preserved.

| Change | File |
| --- | --- |
| Modified | `agents/README.md` |
| Modified | `agents/config/reasoning.example.json` |
| Modified | `agents/src/intriqo_agents/contracts/execution.py` |
| Modified | `agents/src/intriqo_agents/control_plane/client.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/adapters.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/main.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/session.py` |
| Modified | `agents/src/intriqo_agents/reasoning/context.py` |
| Modified | `agents/src/intriqo_agents/reasoning/contracts.py` |
| Modified | `agents/src/intriqo_agents/reasoning/engine.py` |
| Modified | `agents/src/intriqo_agents/reasoning/prompts.py` |
| Created | `agents/src/intriqo_agents/response/__init__.py` |
| Created | `agents/src/intriqo_agents/response/agent.py` |
| Created | `agents/src/intriqo_agents/response/contracts.py` |
| Created | `agents/src/intriqo_agents/response/rules.py` |
| Created | `agents/src/intriqo_agents/response/validation.py` |
| Created | `agents/tests/unit/test_response.py` |
| Created | `contracts/actions/action_request_v2.json` |
| Modified | `contracts/agents/agent_execution_v1.json` |
| Modified | `contracts/agents/reasoning_receipt_v1.json` |
| Created | `contracts/agents/response_finding_v1.json` |
| Created | `contracts/agents/response_reasoning_output_v1.json` |
| Created | `contracts/agents/response_report_v1.json` |
| Modified | `control-plane/pyproject.toml` |
| Modified | `control-plane/src/intriqo/api/v1/agent_tasks.py` |
| Modified | `control-plane/src/intriqo/auth/agent_scope.py` |
| Modified | `control-plane/src/intriqo/config/__init__.py` |
| Created | `control-plane/src/intriqo/schemas/action_request_v2.json` |
| Modified | `control-plane/src/intriqo/schemas/execution.py` |
| Modified | `control-plane/src/intriqo/schemas/reasoning.py` |
| Modified | `control-plane/src/intriqo/schemas/reasoning_receipt_v1.json` |
| Created | `control-plane/src/intriqo/schemas/response.py` |
| Created | `control-plane/src/intriqo/schemas/response_finding_v1.json` |
| Created | `control-plane/src/intriqo/schemas/response_report_v1.json` |
| Created | `control-plane/src/intriqo/schemas/response_rules.py` |
| Modified | `control-plane/src/intriqo/services/agent_task_service.py` |
| Modified | `control-plane/src/intriqo/services/finding_integrity.py` |
| Created | `control-plane/src/intriqo/services/response_context.py` |
| Created | `control-plane/tests/integration/test_response.py` |
| Modified | `docs/agents/overview.md` |
| Modified | `docs/agents/response-agent.md` |
| Created | `docs/phase-5-response.md` |
