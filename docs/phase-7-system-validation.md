# Phase 7 — End-to-end integration and security evaluation

Implementation/evaluation: 4 December 2026. Base revision is recorded in the
verification section. This phase adds integration and validation; it adds no
agent, executor, distributed queue, LLM default, database migration or deployment.

## Outcome and readiness assessment

The platform supports a reproducible detection → incident → authorized specialist
execution → evidence → response proposal → deterministic decision → human review
lifecycle. The dashboard now exposes the specialist and policy portions through
existing finding routes. Current actions remain unsupported and denied even after
human review. ALLOW never means executed.

This is suitable for controlled local demonstrations and further deployment
qualification, **not an assertion of production readiness**. Browser interaction
and visual QA were blocked by the desktop application's disabled local-browser
capability. PostgreSQL 18 was exercised; the Compose PostgreSQL 16 image was not
independently deployed. Live capture, live model providers, production throughput,
secret-manager installation and hardened worker containers were not exercised.

## Fresh baseline and context

Reports 0.5–6, the actual engine/parser/detector/transport path, event ingestion and
correlation, task/enrollment/lease machinery, all four specialist paths, reasoning
adapters, response catalogue, policy service, database models/migrations, dashboard
API/routes and ML worker/artifact loader informed this review. Earlier reports'
statements that later specialists were unimplemented are historical.

Git status was clean at entry. The base was `25740c0` (update docs, agent READMEs,
and tighten supporting files). No reset, clean, forced checkout, commit or push
was used. All work stays local. Test databases use a newly initialized UTF-8
PostgreSQL cluster bound to 127.0.0.1:55442, independent of the application database.
The previous phase's test counts were not used as current evidence.

Fresh baseline results:

| Suite | Actual result |
|---|---|
| Control Plane | 356 passed |
| Agents | 366 passed, 1 optional live-provider skip; 6 subtests passed |
| ML unit + integration | 630 passed, 3 skipped, 13 warnings |
| Dashboard | 21 passed across 6 files; typecheck passed |
| Initial existing C++ build | Failed: stale libpcap discovery with missing `pcap/pcap.h` |
| Fresh PCAP-disabled C++ build | 157 passed |
| Fresh PCAP-enabled C++ build | 157 passed |
| Runtime/boundary helpers | 42 passed, 4 warnings |

The C++ blocker was resolved without changing detector code or installing system
packages. The Ubuntu libpcap development package was downloaded from the configured
Ubuntu archive and extracted under the disposable test directory. A fresh CMake
build used those headers with the already installed libpcap runtime. Both offline
and PCAP-enabled builds were compiled from current source before CTest. This is
not a claim that the development host's existing build directories are repaired.

## System architecture

```mermaid
flowchart LR
    P[Packets: capture or offline fixture] --> E[C++ parser, flow state and deterministic detectors]
    E --> T[Bounded event sink]
    T --> C[JWT-authenticated FastAPI ingestion]
    E --> F[Versioned flow feature stream]
    F --> M[Optional locked ML model and worker]
    M --> C
    C --> D[PostgreSQL events, incidents and audit]
    D --> Q[Existing task queue and claims]
    Q --> O[Registry, orchestrator, heartbeat and scoped session]
    O --> I[Investigation]
    O --> TI[Threat Intelligence]
    O --> G[Correlation]
    O --> R[Response assessment]
    I --> V[Independent evidence validation and finding persistence]
    TI --> V
    G --> V
    R --> V
    V --> PE[Deterministic policy engine]
    PE --> H[Hash-bound human review]
    H --> PE
    V --> UI[React SOC dashboard]
    PE --> UI
    D --> UI
```

Deterministic events auto-correlate by event type and directional endpoints in the
existing five-minute event-time window. Authorized ingestion can dispatch an
INVESTIGATION task. ML_ANOMALY does not automatically create an incident or prove
malicious intent; an analyst promotes/links it. Multi-detector incident assembly
in the scenario test is an explicit analyst operation. No automatic cross-detector
attack-chain inference or durable specialist DAG is invented.

The dashboard can queue THREAT_INTEL, CORRELATION and RESPONSE follow-up tasks for
a finding's actual event/incident. Operators decide which specialist to request;
workers still require separate server enrollment and the existing task claim.
No worker gains another worker's permission by local registry registration.

```mermaid
sequenceDiagram
    participant IDS as C++ IDS / optional ML worker
    participant CP as Control Plane
    participant DB as PostgreSQL
    participant OP as Analyst
    participant AG as Existing orchestrator
    participant PE as Policy engine
    participant HR as Separate human reviewer
    IDS->>CP: Authenticated event
    CP->>DB: Event, deduplication, incident links, audit
    CP->>DB: Authorized deterministic investigation dispatch
    OP->>CP: Explicit specialist task with event/incident
    AG->>CP: Claim and renew with subject + proof token
    CP-->>AG: Scoped assignment and evidence
    AG->>CP: Validated specialist finding
    CP->>DB: Revalidate source, persist finding and audit
    CP->>PE: Each accepted response proposal (default enabled)
    PE->>DB: Versioned decision and required audit
    OP->>CP: Request exact-bound review
    HR->>CP: APPROVE/REJECT plus request/policy/context hashes
    CP->>DB: Live identity, role, separation and transition checks
    OP->>CP: Fresh policy evaluation
    CP-->>OP: DENY for current unsupported actions; no execution
```

## Integration changes

### Policy discovery and default routing

`GET /api/v1/policies/findings/{finding_id}/decisions` provides historical
finding-scoped decision discovery, deterministic ordering and bounded pagination
(default 25, maximum 100). Humans require a current active database account;
services require ownership and RESPONSE enrollment. Foreign service reads fail.
History remains explicitly non-authorizing.

`POST /api/v1/policies/findings/{finding_id}/evaluate` resolves the persisted report
on the server, hashes each actual proposal and calls the existing independent
policy facade. Browsers cannot supply trusted facts, capabilities or replacement
proposals through this route. All evaluations and required audit records commit
before successful response. Existing strict source/schema/ownership checks remain.

`POLICY_EVALUATE_ON_SUBMISSION` now defaults to **true**, including the example
environment. Nonfailed agent RESPONSE submissions evaluate every proposal in the
existing finding transaction; retries replay the accepted finding without extra
automatic decisions. Missing/expired/unavailable policy yields DENY, never a
bypass. No policy version is seeded or activated automatically. Human override
findings do not gain normal agent provenance or authorization. Explicitly disabling
the hook is a legacy diagnostic configuration, not a fully evaluated deployment;
the dashboard must show absent records as unavailable, never allowed.

### Dashboard integration

`SpecialistWorkflow` is mounted on the existing finding detail page and preserves
the application's styling and routes. It provides:

- Scoped specialist follow-up task creation using the existing authorized API.
- Intelligence source assertions and derived assessments, separate from observations.
- Correlation relationship edge tables and observed-event timelines, with hypotheses
  and unknown ordering kept explicit; complete graph payload remains inspectable.
- Response recommendation status, operational/security risk, unsupported execution
  status, human-review requirement and complete supporting proposal details.
- Paginated policy history, server-resolved evaluation of all proposals, bound
  review requests and live status refresh, authorized APPROVE/REJECT submissions.
- Direct decision and review links to the existing audit page.

The UI displays “Unassessed — not a threat probability” for specialist compatibility
confidence instead of converting the required zero sentinel into “0% malicious.”
There are no invented metrics or execution-success badges. Human control visibility
is role-based convenience; authorization, reviewer identity and separation of duties
remain server-side. React renders source/model text as escaped text, not HTML.

One user can request a review but cannot approve their own request. A different
eligible reviewer opens the same bound request and submits their disposition.
Expired/context-changed reviews return explicit rejection/unavailable feedback.
The UI cannot waive a denial and never adds execution routes.

## End-to-end scenarios

The new packet lifecycle test invokes the actual C++ executable and uses a real
PostgreSQL-backed FastAPI client. All four real agents run through the existing
registry/orchestrator and a synchronous HTTP transport bridge into the API.
No network scan, packet injection or external intelligence call is performed.
Synthetic frames use documentation-only addresses and are processed offline.

| Scenario | Workload and verified result |
|---|---|
| A Port scan | C++ synthetic SYNs across ports; PORT_SCAN event, dedup rejection, incident/task association, all specialists, response proposals and one decision per proposal |
| B SYN flood | Checksummed PCAP of 120 distinct initial SYN flows without replies; real SYN_FLOOD detection followed by all specialists and denied responses |
| C ML anomaly | 10,000 synthetic packets in one flow; real v2 feature export, locked IsolationForest worker and artifact validation produce one ML_ANOMALY; explicit analyst linkage, all specialists, no CONFIRMED_MALICIOUS classification, denied responses |
| D Multi-stage | Real scan and SYN-flood outputs with shared endpoints; analyst links events, correlation produces bounded relationships/timeline, response consumes upstream context, policy denies unsupported actions |
| E Benign | 120 complete handshakes in offline PCAP; no detector event, incident/task or aggressive response manufactured |
| F Insufficient | Explicit fault-injection copy of detector event with omitted details; real downstream validation preserves incompleteness, no confirmed-malicious promotion, unsupported proposals denied |

The intelligence agent in packet scenarios uses no fabricated production feed:
local extraction/history and missing-intelligence findings operate without a source.
Separate existing specialist tests cover clearly labeled mock source conflicts,
staleness, malformed intelligence and grounded hypotheses. Contradictory evidence
and prompt injection are covered by the existing independent security suites.

`test_system_workflow.py` covers the complete specialist chain with both LLM-disabled
and mocked enabled-response reasoning, policy version activation, automatic decision
coverage, dashboard reads, pagination limits, foreign service denial, review by a
separate live administrator and fresh DENY after APPROVED. Earlier specialist tests
exercise enabled/mock reasoning for the other roles and both provider adapters.

A separate loopback HTTP receiver forwards the real C++ HTTP sink to the authenticated
API. It verifies incident/task creation and rejects an invalid token. The receiver
is test transport only; it is not a new application gateway.

## Orchestration and shared reasoning evaluation

The fresh agent and Control Plane suites exercise registry ambiguity/availability,
capability resolution, typed enrollment, queue filtering, proof-token ownership,
heartbeat, lease loss/expiry, retry/reconciliation, partial results, cancellation,
duplicate dispatch, immutable replay and validated evidence handoff. Investigation
still uses its original adapter. No unrestricted agent-to-agent interface is added.

LLM configuration stays unset by default. Deterministic investigation, local
intelligence, correlation, response and policy remain usable. Mock-provider tests
cover Ollama and hosted envelopes, structured output, grounding, prompt versions,
context exclusions, injection, timeout, provider failure and fallback. Live provider
tests remain explicitly optional and were not run; no paid calls or model downloads
were made. The policy resolver has no LLM dependency or tool execution.

## Security evaluation

| Boundary / attack | Evidence and residual risk |
|---|---|
| Cross-task/incident access and impersonation | Existing enrollment, live leases, scoped source reads and independent finding checks; new policy history denies unrelated service identities |
| Lease loss, duplicate dispatch and acknowledgement loss | Existing fencing/reconciliation tests pass; cancellation remains cooperative, not hostile-code preemption |
| Malicious event/intelligence text and prompt injection | Strict bounded evidence, provider trust separation, citation checks and React escaping; model prose can still misinterpret real references |
| Evidence manipulation/hash conflict | Existing canonical identity, scope, source-row and deterministic recomputation checks; source truth is not cryptographic fact attestation |
| Invalid/expired response and policy tampering | Strict ActionRequest schema, report provenance, immutable policy versions, checked hashes and deny precedence; database owner remains trusted |
| Approval replay/duplicate/self-review | Exact proposal/policy/context/generation bindings, live identity checks, expiry and DB transitions; reviews never override unsupported DENY |
| Audit/commit outage | Required transactional writes and commit-before-response; errors remain non-authorizing, not fake success |
| SSRF/unrestricted tools | Pinned reasoning adapters, no indicator URL fetching, declared scoped read tools; trusted in-process Python is not sandboxed |
| Resource exhaustion | Existing bounded context/evidence/graphs/retries, new bounded history page; authorized repeated evaluation/task creation can still consume CPU/storage, no global quota added |
| Privilege escalation | Service identity excluded from human policy operations; role checks are enforced on the backend; runtime DB role and separate signing credentials remain deployment obligations |

No new remote execution surface or shell/SQL/model-generated command capability
was introduced. Model descriptions of attacks and source reputation labels are
observations/derived interpretation, not verified malicious ground truth.

### Residual risk register

| Priority | Risk | Required disposition |
|---|---|---|
| High | Host launcher shares an OS account and is not a sandbox | Separate worker accounts/containers, filesystem/network boundaries and distinct service tokens |
| High | Runtime owner/superuser could remove audit/policy guards | Non-owner runtime login and separate restricted migration credentials |
| High | HTTP-only C++ sink and local development topology | Protected private transport boundary/TLS termination and deployment-specific review |
| High | All execution capabilities unsupported | Remain DENY; no containment/execution readiness claim |
| Medium | Semantically wrong model/source narrative | Analyst review, source governance, live-provider evaluation before opt-in |
| Medium | Authorized request volume and large incident membership | Admission limits, monitoring and representative load evaluation before production |
| Medium | Process-local budgets/metrics and cooperative cancellation | Per-worker isolation, operator aggregate limits, external monitoring |
| Medium | Browser interactions not visually tested here | Browser QA of reviewer switching, expiry, pagination, accessibility and responsive layout |
| Medium | PostgreSQL 16 container not exercised | Deployment-version migration rehearsal and backup/restore drill |
| Medium | Old root vertical-slice test contains historical local-account/DB assumptions | Do not run against application DB; new isolated lifecycle tests are the current evidence |
| Low | Dashboard bundle over 500 kB warning and SSR router layout-effect warnings | Measure user experience; no premature bundle rewrite in this phase |

## Observability and performance

Existing engine summaries report packet/flow/drop/delivery counters. Execution
receipts carry trace/task/incident/agent identity, duration, attempts, retries and
lease-renewal failures. Shared reasoning receipts/metrics carry provider/model,
prompt version, latency, usage and error categories. Policy records bind evaluation
time, exact source/policy/context and audit reference. Existing health endpoint
checks DB connectivity; it is not a complete all-worker health monitor.

Operationally correlate event → incident → task → finding → decision/review IDs.
Audit history is persisted; process metrics reset on restart. Logs avoid adding
raw packet payloads, prompts, token strings or source report text. There is no new
metrics backend and no invented detection/approval success rate. Readiness requires
shipping sanitized logs to a protected sink and alerting on stalled leases,
failed tasks, source/provider outages, policy/audit failures and ingestion drops.

Measured synthetic results are recorded in `docs/evaluation/phase7-performance.json`.
`scripts/benchmark/phase7.py` reproduces the pure resolver and existing parsed-packet
pipeline measurements. The pipeline benchmark processes 100,000 parsed packets
with bounded flow state; it excludes capture, parsing, HTTP and PostgreSQL and must
not be advertised as production packet throughput.

The initial run measured policy resolver median 0.180 ms and p95 0.910 ms across
1,000 fail-closed evaluations. Five existing pipeline runs measured approximately
2.67–3.97 million parsed packets/s. Packet scenario subprocess startup/replay took
about 4–7 ms for small fixtures. Specialist stages including API/DB and task setup
were roughly 0.23–0.75 s for Investigation/TI/Correlation and 2.12–3.21 s for Response
including automatic policy evaluation. These are small local samples, not reliable
production percentile estimates. The real anomaly worker subprocess took about
2.09 s including startup/model loading; its recorded single inference took about
40.5 ms. A local Vite page fetch returned HTTP 200 in about 76 ms; this is not a
browser-render or authenticated dashboard-interaction latency measurement.

Repeated independent source validation per proposal and the singleton policy-state
lock favor correctness over throughput. Measure representative incident sizes and
concurrency before optimizing. No production query benchmark, live model latency,
packet-loss capacity or dashboard browser timing was executed.

## Migration, deployment and configuration plan

No new migration was needed. Revisions 0001–0009 retain their order; isolated tests
exercise existing audit data through upgrade/downgrade/re-upgrade and runtime-role
mutation restrictions. No application database was migrated.

1. Back up the intended database; rehearse 0008/0009 on a disposable copy and the
   deployment PostgreSQL version. Export Phase 6 history before any downgrade.
2. Apply Alembic through a separate migration owner under an operator-approved
   maintenance plan. Migration 0009 and reviewed `runtime-role.sql` grants are
   prerequisites for the now-default response policy hook. Never run integration
   fixtures against the application database.
3. Run the API with a non-owner runtime DB login. Keep DB and signing credentials
   away from all workers. The existing launcher environment allowlist is useful
   hygiene but not OS isolation.
4. Enroll distinct Investigation, TI, Correlation and Response service subjects;
   provision narrowly scoped AGENT tokens outside committed config. Specialist
   enrollment is empty by default. Do not share ingestion and reviewer identities.
5. Leave `INTRIQO_LLM_CONFIG` unset. Use operator-reviewed pinned local TI snapshots
   when needed; unavailable intelligence remains explicitly unknown. Hosted model
   use needs separate explicit configuration, data review and live validation.
6. A live ADMIN publishes/activates a reviewed policy version through existing
   APIs. Without an active policy, proposals still receive DENY. Never add a
   synthetic capability just to make a demonstration return ALLOW.
7. Build and serve the existing dashboard. Use separate analyst/reviewer accounts.
   Inspect event/incident/task/finding links, queue explicit follow-up tasks,
   review structured reports and inspect policy/audit records. APPROVED is only
   the review disposition; current authorization remains DENY.
8. Validate fail-closed behavior, health/log collection, account revocation,
   backup restoration and token rotation before introducing real traffic.

```mermaid
flowchart TB
    IDS[Capture account/container with required capture privileges only] --> API[Private Control Plane ingress]
    ML[Optional ML worker: pinned read-only artifacts] --> API
    W[Separate specialist worker accounts; no DB or signing key] --> API
    UI[Authenticated analyst/reviewer browser] --> API
    API --> DB[PostgreSQL non-owner runtime role]
    MIG[Restricted migration operator] --> DB
    API --> LOG[Protected audit and operational log sink]
```

The checked-in Compose file is local-development infrastructure; optional Redis,
pgAdmin and observability definitions are not required components of this tested
path. Do not start them or expose their development defaults as a production
architecture. The development launcher may migrate/start local services; it was
not invoked for this validation.

## Reproduction and verification status

Use a disposable PostgreSQL cluster with CREATE DATABASE/ROLE capability for
migration tests, and install existing project development dependencies. Do not
set either test URL to the application database. Example commands:

```sh
cmake -S . -B /tmp/intriqo-phase7-build -DCMAKE_BUILD_TYPE=Release -DINTRIQO_BUILD_TESTS=ON
cmake --build /tmp/intriqo-phase7-build -j 2
ctest --test-dir /tmp/intriqo-phase7-build --output-on-failure -j 2
# Set TEST_DATABASE_URL and DATABASE_URL to the same disposable test database.
APP_ENV=test INTRIQO_ENGINE_BINARY=/tmp/intriqo-phase7-build/engine/intriqo-engine \
  control-plane/.venv/bin/python -m pytest control-plane/tests -q -p no:cacheprovider
control-plane/.venv/bin/python -m pytest agents/tests -q -p no:cacheprovider
INTRIQO_ENGINE_BINARY=/tmp/intriqo-phase7-build/engine/intriqo-engine \
  python3 -m pytest ml/tests/unit ml/tests/integration -q -rs -p no:cacheprovider
(cd frontend/dashboard && npm test -- --run && npm run typecheck && npm run build)
control-plane/.venv/bin/python scripts/benchmark/phase7.py \
  --pipeline-benchmark /tmp/intriqo-phase7-build/engine/intriqo_engine_benchmark \
  --output /tmp/phase7-performance.json
```

Packet tests require an explicit fresh engine path; their ML scenario additionally
uses `INTRIQO_ML_TEST_PYTHON` (default `python3`) with the existing ML dependencies
and committed locked model artifacts. No interpreter/model is downloaded by the
test. Set `INTRIQO_EVALUATION_OUTPUT` to an optional JSONL path to retain scenario
stage timings. The default test suite records an explicit skip if the engine path
is absent; the Phase 7 execution supplied it and ran those scenarios.

## Complete Phase 7 change inventory

| File | Purpose |
|---|---|
| `.env.example` | Explicit default policy evaluation and separate specialist enrollment examples |
| `control-plane/src/intriqo/config/__init__.py` | Enable independent submission evaluation by default |
| `control-plane/src/intriqo/api/v1/policies.py` | Authenticated bounded history and server-derived batch evaluation routes |
| `control-plane/src/intriqo/services/policy_service.py` | Scoped history and reuse of existing authoritative evaluation |
| `control-plane/tests/integration/test_system_workflow.py` | Both reasoning modes, specialist handoff, policy discovery and human review |
| `control-plane/tests/integration/test_packet_lifecycle.py` | Real C++/ML scenarios A–F and authenticated C++ HTTP sink |
| `frontend/dashboard/src/features/pages.tsx` | Finding workflow integration and conservative specialist confidence label |
| `frontend/dashboard/src/features/SpecialistWorkflow.tsx` | Specialist queue, reports, timeline/relationships, policy and review controls |
| `frontend/dashboard/src/features/SpecialistWorkflow.test.tsx` | Server rendering, source escaping and authorization wording |
| `frontend/dashboard/src/features/policy.ts` | Typed policy/review API adapter and report extraction |
| `frontend/dashboard/src/features/policy.test.ts` | API binding and report extraction tests |
| `scripts/benchmark/phase7.py` | Reproducible local resolver/pipeline measurements |
| `docs/evaluation/phase7-performance.json` | Measured samples, worker statistics and measurement limitations |
| `docs/phase-7-system-validation.md` | Architecture, sequence, validation, security, deployment and readiness report |

No dependency lockfiles, agent implementations, detectors, model artifacts, migrations
or executors were changed. Temporary build headers, binaries, cluster and raw logs
are under `/tmp/intriqo-phase7`, outside the repository.


## Final actual verification results

| Status | Check | Actual result |
|---|---|---|
| Passed | Final complete Control Plane suite, real disposable PostgreSQL | **365 passed in 121.89 s**, no skips; includes database, policy, security, migration, both workflow modes, all six scenarios and C++ HTTP ingestion |
| Passed | Agent suite | **366 passed, 6 subtests passed in 3.37 s**; one optional live-provider test skipped |
| Passed | ML unit + integration | **630 passed in 33.33 s**, 3 explicit skips, 13 warnings |
| Passed | ML integration repeated with fresh PCAP-enabled engine | **21 passed in 3.85 s**, same 3 explicit skips; subset of ML suite, not additional unique tests |
| Passed | C++ regression | **157/157** in each fresh PCAP-disabled and enabled build; enabled run 1.95 s |
| Passed | Runtime/boundary helpers | **42 passed in 10.17 s**, 4 warnings |
| Passed | Final dashboard | **25 tests, 8 files**; TypeScript typecheck and production build pass |
| Passed | Focused Python static checks | Ruff on new integration tests, benchmark and changed policy API/service; JSON parse and `git diff --check` |
| Resolved failure | Initial C++ host build | Missing development header; isolated fresh headers/build validated both configurations |
| Resolved failure | First final Control Plane run | 364 passed / 1 failed: test forwarding bridge omitted JSON content type; preserved actual header, focused test then full 365-test suite passed |
| Resolved failure | Initial dashboard build | Test fixture cast failed TypeScript structural checking; corrected explicit partial-fixture cast, final typecheck/build pass |
| Skipped | Optional live agent provider | No live provider configured; mandatory mocked adapters tested |
| Skipped | ML external fixtures | Two capture/raw-PCAP/enrolled-replay asset requirements unavailable; one external CIC-IDS2017 dataset test opt-in |
| Blocked | Browser interaction and visual QA | Local browser use disabled in Work settings; no alternate automation used to bypass that setting |
| Not executed | Deployment and external evaluations | Live capture, paid/hosted/local live-model inference, Docker runtime-stack, PostgreSQL 16 deployment, production load and backup/restore drill |
| Not executed | Historical root vertical slice | Hardcoded historical application-DB/account assumptions; replaced as evidence by the isolated current lifecycle tests, not silently counted as passing |

The final UI checks ran after specialist queue controls were added. Expected SSR
MemoryRouter layout-effect warnings and the build's >500 kB bundle warning remain;
neither was hidden or treated as browser validation. Raw run logs are under
`/tmp/intriqo-phase7`; the measured performance artifact is retained in this repo.
The disposable preview and PostgreSQL server were stopped after validation.

The final diff and new files were reviewed for scope, access boundaries, no-execution
semantics and credential exposure. Phase 7 implementation and automated evaluation
are delivered; browser acceptance and the documented deployment qualification gates
remain open. No commit, push, application-database migration or deployment occurred.
