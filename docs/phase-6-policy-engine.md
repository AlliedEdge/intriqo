# Phase 6 — Deterministic security policy engine

Implemented 2026-12-04. This phase evaluates and records authorization; it does
not execute actions. Phase 7 has not been implemented.

## Current behavior

The Control Plane independently resolves persisted Phase 5 ActionRequests,
validates their provenance and current context, applies versioned declarative
rules, and persists decisions with the existing audit trail. Neither the API nor
policy files can supply trusted validation facts or execution capabilities.

The actual `action_request.v2` catalogue declares every capability unsupported.
The server's capability set therefore remains empty. **Every current production
proposal receives DENY, including after an approved human review.** Unknown
security risk also fails every configured risk ceiling. ALLOW and HUMAN_APPROVAL
resolver branches are tested with explicit synthetic trusted contexts; no
production capability or approval has been fabricated to demonstrate them.

A valid but blocked proposal can have a human review record. APPROVED means the
human supplied their disposition; it does not change a DENY into ALLOW. All
responses explicitly carry `execution_permitted: false`. No frontend approval
panel, execution queue, firewall adapter, shell runner or action executor is added.

## Context and architecture

The Phase 0, 0.5, 1, 2, 3, 4 and 5 reports and their current contracts were reviewed.
The implementation retains the Response Agent, specialist agents, registry,
orchestrator, authenticated task leases, evidence envelope, deterministic response
catalogue and append-only audit infrastructure. The old permissive placeholder is
now a fail-closed compatibility entry point: legacy unverified requests return
`LEGACY_UNVERIFIED_REQUEST`.

```mermaid
flowchart TD
    A[Response Agent and existing orchestrator] --> B[Persisted finding and submission audit]
    B --> C[Authenticated policy facade]
    P[Immutable policy version and active generation] --> C
    C --> V[Ownership, schema, target and evidence validation]
    V --> R[Pure deterministic resolver]
    R --> D[Immutable decision and existing audit log]
    D --> H[Bound human review request]
    H --> I[Server-side reviewer checks]
    I --> C
    D --> S[Historical record only; no execution]
```

- `policy/contracts.py`: strict frozen Pydantic request, rule, policy and decision
  models; unknown fields and coercions rejected.
- `policy/engine.py`: pure resolver, ActionRequest validation, canonical SHA-256
  hashing and explicit validation facts. No I/O, wall-clock reads or LLM calls.
- `services/policy_service.py`: authoritative DB resolution, live identities,
  provenance, evidence verification, policy activation, review lifecycle and audit.
- `api/v1/policies.py`: existing JWT/RBAC dependencies, no parallel authentication.
- `db/models/policy.py` and migration 0009: transactional persistent records.

The optional Control Plane submission hook evaluates each nonfailed RESPONSE
finding from an AGENT in the same transaction as finding submission. Existing
orchestrator behavior is unchanged. Human override findings do not run this hook;
their provenance cannot satisfy normal agent authorization. Failed submissions
and idempotent submission replays do not create extra automatic decisions.

## Validation and authorization model

Clients submit only `finding_id`, `action_request_id`, `action_request_hash`,
`task_id` and `incident_id`. Raw proposals, caller-supplied facts, model decisions,
confidence scores and generated policy instructions are not accepted.

The facade locks and resolves the authoritative task/finding, requires the owning
currently enrolled RESPONSE subject for agent calls, and verifies completed task
status, incident/event association, registered response identity and execution
receipt capabilities. Human inspection uses existing global ADMIN/ANALYST scope,
with an additional current active database account/role check.

The original `FINDING_SUBMITTED` audit actor and its response report hash establish
submission provenance after the task's claim fields have been cleared. A changed
or missing audit/report binding fails validation. Human override audits cannot
substitute for normal worker submission provenance.

The existing independent persistence validator rechecks evidence hashes, source
snapshots, projection provenance, task/incident membership, receipts and exact
recomputation of the response report/catalogue. Policy evaluation passes its
explicit timestamp to the response time validator. Source timestamps, schema,
creation/expiration (at most one hour), target references, recommendation state,
approval and rollback fields are checked against the real ActionRequest schema.
The proposal hash must equal the persisted action's canonical SHA-256.

Incident targets must match the assigned incident and incident evidence. IP
targets must be canonical addresses present in referenced authoritative event
source/destination fields. Other targets fail closed. Evidence must be present
and scoped; freshness uses the oldest supplied event timestamp, conservatively
including supporting events. Unknown asset criticality and operational context
block actions other than review/notification. Model-generated narrative never
supplies authorization, risk exemptions, source truth or reviewer identity.

Malformed or unauthorized API pointers return non-authorizing 4xx responses;
unavailable storage or auditing can return non-authorizing 5xx. Neither is a policy
ALLOW. Valid resolved proposals receive structured DENY records on policy or
validation failure. An unresolved request cannot produce a complete decision
record and is not represented as a successful evaluation.

## Policy schema and precedence

Machine-readable schema: `contracts/actions/security_policy_v1.json`.
Example: `control-plane/config/security-policy.example.json`.

One active policy family, `response-security`, is supported. A definition includes
schema/version identifiers, aware validity timestamps, approval TTL (1–3600s),
blocked target identifiers and 1–64 rules. Each rule has:

| Field | Meaning |
|---|---|
| `rule_id`, `actions` | Unique rule identity and explicit catalogue selectors |
| `effect` | ALLOW, DENY or HUMAN_APPROVAL |
| `max_operational_risk`, `max_security_risk` | LOW/MODERATE/HIGH ceiling; UNKNOWN always exceeds it |
| `min_evidence_refs` | Minimum distinct verified action evidence references, 1–64 |
| `required_evidence_kinds` | Required envelope categories, e.g. EVENT and INCIDENT |
| `require_corroboration` | Requires reviewed detection plus current adverse intelligence, with no contradictions |
| `require_reversible` | Requires reversible metadata; source recomputation prevents fabricated rollback claims |
| `max_evidence_age_seconds` | Oldest supporting event age, 1–86400s; missing/future timestamps fail |
| `reviewer_role` | ADMIN or ANALYST; ADMIN dominates among applicable rules |

All applicable constraints accumulate; there is no first-match rule. Results,
reason codes and applicable rules are sorted deterministically. The resolver:

1. Validates the action and explicit dependencies; exceptions become DENY with
   `EVALUATION_INVALID`.
2. Denies invalid identity, provenance, scope, incident state, evidence, missing or
   expired policy, unsupported capabilities, restricted targets, declined
   recommendations or human rejection.
3. Applies every matching rule. Explicit DENY dominates. Mixing DENY with a
   permissive/review rule adds `POLICY_CONFLICT`. No matching rule denies.
4. Denies every unmet risk, evidence, freshness, asset or reversibility requirement.
5. If no denial remains, returns HUMAN_APPROVAL when mandatory review is missing.
   ALLOW plus HUMAN_APPROVAL rules combine by requiring review; this is a stricter
   compatible restriction, not a permission bypass.
6. Returns ALLOW only when all checks and any mandatory approval are satisfied.
   ALLOW records still grant no execution mechanism.

Policies cannot define capabilities, expressions, code, scripts or SQL. Only a
live authenticated ADMIN can create/activate versions. Agents and the reasoning
pipeline have no policy-writing interface. This enforces the trusted policy
publication boundary; software cannot establish whether an administrator used an
LLM while drafting otherwise valid JSON. Human policy authorship/review remains
an operational requirement, not a claimed automated content-origin detector.

## Versioning, reproducibility and decisions

Versions are insert-only. Their SHA-256 covers normalized validated configuration,
including defaults. Rules, action selectors, required evidence categories and
blocked targets are normalized for order independence. Content hashes are
rechecked on evaluation and activation. Invalid/missing active policy denies.
Activation/deactivation requires the expected generation; every successful change
increments it. Reactivating the same version cannot revive old approvals.

`contracts/actions/policy_decision_v2.json` specifies decision/finding/proposal,
task/incident/agent identities, exact proposal and policy hashes, policy generation,
context hash, evaluation/expiry times, ordered rule results, reason codes, approval
requirements, reviewer and audit references. A denied record may already be
expired; that never extends a proposal's lifetime.

The immutable decision row also stores source hashes, incident context,
validation facts and separate effective approval facts. The context hash excludes
approval state so approving a review does not itself change the context binding.
For replay, verify the original proposal and policy hashes, reconstruct `Facts`
from `context_snapshot.facts` merged with `approval_facts`, and call `evaluate`
with the recorded timestamp. The integration test verifies exact result equality.
Replay requires the original persisted proposal/evidence; the decision table does
not duplicate sensitive proposal targets or raw evidence. New evaluation IDs and
audit timestamps are intentionally different; deterministic equality applies to
the authorization result, not storage identifiers.

Decision retrieval is explicitly historical and requires current source access.
`POST .../validate` produces a fresh decision using current policy/context; it does
not promote the historical record into a reusable authorization token.

## Human review lifecycle

A request binds the exact finding, proposal hash, policy hash, context hash and
activation generation. Its deadline is the minimum of action expiration, policy
expiration and configured approval TTL. The database enforces one review per
binding. Repeated creation returns the existing state rather than resetting it.

A reviewer supplies the three hashes and APPROVE/REJECT. JWT role alone is
insufficient: the server locks and checks the current active User, username,
required role, separation from both submitting agent and review requester, and
absence from all configured worker and ingestion service enrollment lists. A service identity cannot
become a reviewer by presenting a human-role token.

PENDING transitions once to APPROVED or REJECTED, or expires/invalidates.
APPROVED can only expire or invalidate. REJECTED, EXPIRED and INVALIDATED are
terminal; rejection remains a denial and does not become reusable after expiry.
Duplicate review submissions return `review_recorded: false`. Task/finding,
policy-state and review locks serialize concurrent submissions; locked ORM rows
are refreshed after waiting. Identity rows are share-locked and refreshed too.

The incident is share-locked before source recomputation, so a concurrent status or
severity change cannot slip between validation and the recorded context.

Current validation rejects changed proposal, context, policy generation, expired
review or disabled/demoted reviewer. Review refresh records invalidation when a
changed action can still be resolved. A removed/malformed source can return a
non-authorizing error instead; no old approval is accepted. Expiration/invalidation
is lazy on access, not a background cleanup job. New evaluations only select exact
current bindings, so stale records cannot authorize even before status refresh.

## API

All paths are under `/api/v1/policies`; existing JWT roles apply.

| Method/path | Caller and purpose |
|---|---|
| POST `/versions` | Live ADMIN creates immutable strict policy version |
| POST `/activation` | Live ADMIN activates/deactivates using expected generation |
| GET `/active`, `/versions/{version}` | Live ADMIN/ANALYST inspects definition |
| POST `/evaluations` | Owning RESPONSE agent or live human evaluates stored proposal |
| GET `/decisions/{id}` | Authorized source reader retrieves historical record |
| POST `/decisions/{id}/validate` | Revalidates current source/context into new record |
| POST `/decisions/{id}/approval` | Requests bound human review, including blocked-proposal review |
| GET `/approvals/{id}` | Authorized reader refreshes current validity/status |
| POST `/approvals/{id}/review` | Live authorized human submits hash-bound disposition |

There are no policy update/delete, execution, bulk raw-action or trusted-fact APIs.
A policy change requires a new version plus explicit activation.

## Auditing, database and failure behavior

Existing `audit_logs` records evaluation requests, validation results and decisions;
review creation, approval/rejection, expiry/invalidation; and version creation and
activation/deactivation. Decision audit references and proposal hashes link records
without copying generated prose, tokens or unnecessary network payloads. Required
audit writes share the business transaction: audit failure rolls back decision or
review persistence. Policy API mutations explicitly commit before returning success;
commit failure rolls back and returns an error. The submission hook remains in its
existing parent transaction. Invalid transport/authentication requests can fail before a
policy audit record exists; no independent audit subsystem was introduced.

Migration 0009 follows 0008 and creates `security_policy_versions`,
`security_policy_state`, `policy_decisions`, and `policy_approvals`. Foreign keys,
unique review binding and status checks support service invariants. ALWAYS triggers
block history update/delete/truncate, including replication-role bypass. Review
triggers require initially pending state, immutable binding, valid reviewer/time
for approval/rejection, one-way transitions, immutable reviewer after disposition,
and no deletion/truncation. Runtime grants exclude history mutation and review
deletion. Existing audit protections and historical migrations are unchanged.

The singleton policy-state lock serializes decisions with activation. It is a
conservative throughput tradeoff, not a high-throughput benchmark result. There is
no execution-time lock or claim: a future executor must have its own separately
reviewed authorization, freshness and idempotency boundary.

## Threat model and limitations

| Threat | Enforced boundary |
|---|---|
| Forged agent, cross-task/incident request | Current service enrollment, original audit actor, authoritative task/finding relationships |
| Target substitution or rehashed proposal | Exact request hash, original report audit hash, deterministic catalogue recomputation and source scope |
| Model confidence/injection/commands | Strict reference-only API; declarative policy; no model in resolver or executable fields |
| Evidence erasure/staleness/contradictions | Provenance validation, category/count constraints, oldest event age, corroboration requirement |
| Policy tampering/rollback | Immutable versions, checked content hash, activation CAS/generation |
| Approval theft/replay/self-approval | Exact binding, live DB reviewer checks, separation of duties, expiry and one-way state |
| Concurrent double review | Locks, refreshed locked state, unique binding and DB transition guard |
| Dependency/audit failure | Explicit non-authorizing error or DENY, transaction rollback |
| Old permissive entry point | Legacy facade always denies unverified requests |

Trusted computing base includes the Control Plane code/configuration, authentication
signing keys, database and migration owner. A database superuser or compromised
application with unrestricted SQL can subvert stored truth or grants; hashes are
not signatures against that adversary. Deployment must separate runtime and
migration identities. Incident membership snapshots scale with incident size; this phase does not claim
a new global incident-size limit. No asset/identity inventory or independently verified
malicious-intent source is invented. Event sampling/projection bounds remain the
Phase 5 bounds. There is no approval UI, periodic expiry service, external policy
service, execution integration or production performance claim.

## Configuration and deployment plan

No application database migration was applied. Tests use explicitly disposable
local PostgreSQL and separately created migration databases.

1. Back up/export the target database and verify the existing revision is 0008.
   Review 0009 and the runtime role grants with the deployment owner.
2. In a maintenance deployment, use the separate migration-owner connection to run
   `alembic upgrade 0009` from `control-plane/`. Then apply the reviewed
   `infrastructure/postgres/runtime-role.sql` and provision the runtime login as
   its member. Do not give the application migration-owner credentials.
3. Deploy the Control Plane. `POLICY_EVALUATE_ON_SUBMISSION` defaults to `false`;
   policy tables are needed for API use regardless of this flag.
4. A live ADMIN reviews the example JSON, updates its version/validity dates and
   restrictions, POSTs it to `/versions`, inspects its hash, then activates it with
   `{"version":"...","expected_generation":0}` for the initial deployment.
   The example is not loaded or activated automatically.
5. Verify explicit evaluations return the expected unsupported DENY and audit
   record. Enable `POLICY_EVALUATE_ON_SUBMISSION=true` only after schema and grants
   are installed. Automatic evaluation then shares submission rollback semantics.
6. To suspend evaluation policy, deactivate with `version: null` and the current
   generation. This makes subsequent evaluations non-authorizing. Disable the
   submission flag to remove the automatic hook without undoing stored history.

Rollback: disable the hook, stop policy writers, export the four Phase 6 tables and
retain the audit history. An owner-operated `alembic downgrade 0008` removes Phase
6 tables and their history; existing findings/tasks/audits remain. Prefer retaining
tables and reverting application configuration when history must stay queryable.
Upgrade/downgrade and runtime-role protection are tested in isolated databases.

## Verification and file inventory

Final execution results and the Phase 6-only inventory are recorded below.

- Full Control Plane regression: **353 passed** on disposable PostgreSQL. This
  run preceded the final incident-lock, service-identity and pre-response commit
  checks; all affected policy paths were then rerun in the focused suite below.
- Final Phase 6 suite: **54 passed** — 27 pure unit/invariant tests, 26 real API/DB
  integration tests and one isolated Alembic/runtime-role protection test.
- Full agent suite: **366 passed, 1 skipped**, with 6 subtests passed. The skip is
  the optional live-provider test; no paid/model service was called.
- Policy unit plus root compatibility helpers: **31 passed, 1 skipped** (27 policy
  tests plus 4 worker-environment, smoke-freshness and ML compatibility helpers;
  the skip requires optional ML assets).
- Targeted Ruff checks, changed-Python AST parsing, JSON parsing, exported-schema
  parity, example-policy validation, Phase 6 scope check and `git diff --check`
  passed. No dependency was added, and no agent/C++/React file changed in Phase 6.

The property-style tests exhaust finite boolean combinations and rule
permutations using the existing pytest stack. They check deny dominance,
identity/evidence failures, mandatory review, repeatability and expiration
boundaries without adding a property-testing dependency. Integration tests cover
real Response Agent/orchestrator submission, current DB identities, foreign task
and incident references, malformed/model-supplied fields, missing source audit or
evidence, tampered hashes/policy, self-review, wrong roles, account revocation,
duplicate/concurrent review, stale activation, reactivation replay, expiry,
rejection, source mutation, stored-result replay, audit outage and commit failure.

Testing exposed and fixed stale ORM state after a concurrent lock wait, plus an
in-process Alembic fixture that disabled unrelated security loggers. The final
lock test independently attempts an incident write lock during source validation
and verifies PostgreSQL rejects it with `55P03`. No failed test is left unresolved.

Reproduce with the Control Plane virtualenv and an explicit disposable
`TEST_DATABASE_URL`, matching `DATABASE_URL`, `APP_ENV=test`, and
`REQUIRE_EMAIL_VERIFICATION=false`:

```sh
control-plane/.venv/bin/python -m pytest control-plane/tests -q -p no:cacheprovider
control-plane/.venv/bin/python -m pytest control-plane/tests/unit/test_policy_engine.py control-plane/tests/integration/test_policy.py control-plane/tests/integration/test_policy_migration.py -q -p no:cacheprovider
control-plane/.venv/bin/python -m pytest agents/tests -q -p no:cacheprovider
```

The isolated migration fixture creates/drops its own database and runtime role;
it requires a disposable test owner with those privileges. Never point it at the
application database. The local agent virtualenv had a broken system-Python link,
so the existing Control Plane virtualenv ran the unchanged agent tests successfully.

### Phase 6-only inventory

The workspace already contained Phase 3–5 changes. This inventory compares file
hashes captured at Phase 6 entry, so those earlier files are not misattributed.
The complete current diff and all new policy files were reviewed; no commit or
reset was performed.

| Change | File |
|---|---|
| created | `contracts/actions/policy_decision_v2.json` |
| created | `contracts/actions/security_policy_v1.json` |
| created | `control-plane/alembic/versions/0009_security_policy.py` |
| created | `control-plane/config/security-policy.example.json` |
| created | `control-plane/src/intriqo/api/v1/policies.py` |
| modified | `control-plane/src/intriqo/api/v1/router.py` |
| modified | `control-plane/src/intriqo/config/__init__.py` |
| modified | `control-plane/src/intriqo/db/models/__init__.py` |
| created | `control-plane/src/intriqo/db/models/policy.py` |
| modified | `control-plane/src/intriqo/policy/__init__.py` |
| created | `control-plane/src/intriqo/policy/contracts.py` |
| created | `control-plane/src/intriqo/policy/engine.py` |
| modified | `control-plane/src/intriqo/policy/policy_engine.py` |
| modified | `control-plane/src/intriqo/schemas/response.py` |
| modified | `control-plane/src/intriqo/services/agent_task_service.py` |
| modified | `control-plane/src/intriqo/services/finding_integrity.py` |
| created | `control-plane/src/intriqo/services/policy_service.py` |
| modified | `control-plane/tests/conftest.py` |
| created | `control-plane/tests/integration/test_policy.py` |
| created | `control-plane/tests/integration/test_policy_migration.py` |
| created | `control-plane/tests/unit/test_policy_engine.py` |
| modified | `docs/agents/overview.md` |
| created | `docs/phase-6-policy-engine.md` |
| modified | `docs/security/policy-boundary.md` |
| modified | `infrastructure/postgres/runtime-role.sql` |
