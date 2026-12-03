# INTRIQO Phase 0 Codebase Intelligence Audit

Audit date: 3 December 2026, Asia/Kolkata. Repository revision: `15f1c83b2069898b3a4dec35522fed432af90894`.

INTRIQO has a substantial deterministic investigation foundation worth preserving. The safest next step is to harden its existing contracts, evidence persistence and authorization boundaries, then extend the task dispatcher to additional specialists. Introducing LLM reasoning or response execution before those boundaries are established would make existing trust assumptions harder to control.

This report covers all nine requested deliverables. **Verified** means inspected in this checkout; **reproduced** means observed through an audit probe or executed test. Proposed architecture and phases are recommendations, not existing functionality. No application implementation, dependency, test, API contract or migration file was changed. The only repository addition is this report. No production/development database was used for tests.

## 1 Existing architecture

### Actual execution boundaries

```mermaid
flowchart TD
    Capture["Synthetic, PCAP or live capture"] --> Engine["C++ parser, bidirectional flows and detectors"]
    Engine --> Events["SecurityEvent JSON / HTTP sink"]
    Engine --> Features["Retired flow_features.v1 or v2 JSONL"]
    Features --> ML["Optional Python ML worker and SQLite decision ledger"]
    ML -->|ML_ANOMALY event| API["FastAPI event ingestion"]
    Events --> API
    API --> Correlator["Deterministic correlation for PORT_SCAN, UDP_SCAN, SYN_FLOOD"]
    Correlator --> Dispatch["Allowlisted AGENT ingestion can create investigation tasks"]
    API --> DB[(PostgreSQL)]
    Correlator --> DB
    Dispatch --> DB
    Poller["Agent poller and capability registry"] -->|REST list and claim| Tasks["Control Plane tasks and leases"]
    Tasks --> DB
    Poller --> Investigation["Existing InvestigationAgent"]
    Investigation -->|REST evidence reads| API
    Investigation -->|Finding and lease proof| Findings["Finding persistence and task finalization"]
    Findings --> DB
    UI["React dashboard"] -->|Authenticated REST| API
    UI --> Tasks
    UI --> Findings
```

The diagram simplifies the API surface: incident and event reads are separate routes. The Control Plane owns durable events, incident membership, tasks, findings and audit rows. Agent workers communicate with it over HTTP; they do not import its ORM or open PostgreSQL connections. The ML worker separately owns a local SQLite deduplication ledger. There is no working message bus or live WebSocket feed in this path. [API router], [event service], [agent client], [ML worker]

The C++ runtime parses packets, updates bounded flow state and evaluates registered detectors. Retirement evaluates remaining detector state, retires detector flow identity, and exports features for idle expiration, capacity eviction or shutdown. Feature-export errors are counted independently. The five executable targets are `intriqo-engine`, `intriqo-runtime-benchmark`, `intriqo-state-soak`, `intriqo_port_scan_demo`, and `intriqo_engine_benchmark`. [engine targets], [engine pipeline]

The HTTP event sink supports plain `http://` URLs and treats only 2xx responses as success. It does not implement the ML transport's duplicate-verification behavior. The queued sink is a bounded in-memory delivery mechanism, not a durable event log. Keep capture privileges and engine transport credentials outside agent workers. [engine sink], [queued sink]

The ML path validates native v2 measurements and nine projected features, checks locked model/threshold/contract hashes before deserializing the model, and applies `-model.score_samples(features) >= threshold`. A post-hoc rule classifier adds labels and severity; it does not turn the anomaly detector into a validated attack classifier. Its eight distinct output labels include `UNKNOWN_ANOMALY`. [ML inference], [ML classifier]

The ledger reserves a decision **before** event output or HTTP delivery. Restart deduplication therefore provides at-most-once decisions with best-effort delivery: a crash after reservation can permanently suppress delivery on replay. Its identity is `(engine_instance_id, flow_id, detector, model_hash)`, with a bounded, non-evicting table. This is explicitly documented by the implementation and must not be mistaken for a durable retry queue. [ML worker]

### Corrections to the supplied inventory

| Supplied description | Verified checkout |
|---|---|
| Orchestrator not yet implemented | `AgentOrchestrator`, `AgentRegistry`, polling and one-shot runners exist. Both local routing and persisted dispatch support only investigation tasks. |
| Investigation implementation approximately 1,420 lines | `investigation/agent.py` has 1,508 lines; `investigation/evidence.py` adds 456; `state/evidence.py` adds 1,188. Line counts are not a quality metric. |
| Seven database tables | Eight application tables, including `auth_tokens` and the `incident_events` association. Seven migration revisions exist. |
| Deterministic policy engine absent | A small, unwired placeholder evaluator exists. It requires approval for three network actions, allows two informational actions, and denies unknown actions. No approval/execution workflow exists. |
| 17 protected dashboard routes | Six explicit public paths; eleven protected page paths; two protected redirect aliases and a protected wildcard. There is also an outer wildcard. |
| Training corpus contains 26 flows | Repository experiment documentation describes **26 total flows**, with six benign training flows, ten validation flows and ten test flows. This audit did not independently reconstruct the corpus. |
| Passing test counts in the request | Current executed results differ, including four failures across the Control Plane and ML unit suites. See section 9. |

The three missing specialist directories, plus `llm`, `memory`, `policies` and `workflows`, contain no working implementations in the inspected source inventory. Redis has a Compose service definition but no application integration. A frontend WebSocket client class exists without a corresponding backend route or active use. Brute-force/DNS event names and design documents do not establish implemented detectors. [orchestrator], [policy placeholder], [dashboard routes], [WebSocket client], [ML experiment]

## 2 Repository map

Paths below are relative to the repository root. Linked entries point to the actual inspected sources.

| Area | Important files and responsibilities | Relationships |
|---|---|---|
| Root | `CMakeLists.txt`, `Makefile`, `README.md`, `.env.example`, `docker-compose.yml` | Build, configuration examples and local infrastructure. `.env` contents were not exposed in this audit. |
| `engine/include/intriqo/` | Interfaces for capture, packets, flows, features, detectors, runtime and sinks | Public C++ boundaries used by implementations and tests. |
| `engine/src/` | `capture/`, `packet/parser.cpp`, `flow/flow_table.cpp`, `flow/iat.cpp`, `features/`, `detection/`, `pipeline/`, `runtime/`, `transport/` | Packet-to-event and flow-export implementation. [engine pipeline] |
| `engine/tools/` | `engine_main.cpp` plus demo, benchmark and soak programs | Operator CLI; independent of Python agent execution. [engine targets] |
| `control-plane/src/intriqo/api/` | `app.py`, `v1/router.py`, six domain router modules | FastAPI app, errors, health/readiness, endpoint authorization and serialization. [API app], [API router] |
| `control-plane/src/intriqo/services/` | Event, correlation, incident, agent-task and audit services | Durable workflow rules. Findings are handled inside `agent_task_service.py`, not a separate finding service. [task service] |
| `control-plane/src/intriqo/repositories/` | Users, auth tokens, events, incidents, tasks, findings, audit repositories | SQLAlchemy queries, claims, uniqueness recovery and pagination. [task repository] |
| `control-plane/src/intriqo/db/` | `base.py`, `session.py`, `models/` | Active ORM and transaction layer. The separate `database/` directory is not the active implementation. [DB session] |
| `control-plane/src/intriqo/schemas/` | `events.py`, `agent_tasks.py`, `findings.py`, `incidents.py`, `auth.py`, `audit.py`, `common.py` | Actual HTTP request/response validation. [event schemas], [task schemas], [finding schemas] |
| `control-plane/src/intriqo/auth/` | Dependencies, JWT, bcrypt, account workflows, email and rate limits | Role checks and account recovery. [auth dependencies], [auth service] |
| `control-plane/src/intriqo/config/` | Cached Pydantic Settings | Database/JWT/CORS, verification, lease length and trusted-ingestion configuration. [settings] |
| `control-plane/src/intriqo/policy/` | `policy_engine.py` | Unwired placeholder, not an execution boundary. [policy placeholder] |
| `control-plane/src/intriqo/engine_client/` | `adapter.py` | Parser helper; the active POST route directly uses `SecurityEventCreate` and `ingest_event`, not this helper. [engine adapter], [event routes] |
| `control-plane/alembic/` | `env.py`, revisions `0001` through `0007` | Schema evolution. Existing integration fixtures use ORM `create_all`, which does not exercise this chain. [DB fixtures] |
| `agents/src/intriqo_agents/orchestrator/` | `main.py`, `orchestrator.py`, `registry.py` | CLI, serial polling, claim-before-execute and local capability lookup. [agent entry], [orchestrator] |
| `agents/src/intriqo_agents/investigation/` | `agent.py`, `evidence.py` | Existing remote and local investigation paths; normalization, deduplication and contradiction helpers. [investigator], [evidence helpers] |
| `agents/src/intriqo_agents/state/` | Task/result dataclasses and bounded evidence models | Internal task/result and grounding contracts. [agent task], [agent result], [evidence model] |
| `agents/src/intriqo_agents/tools/` | `base.py`, `control_plane.py`, `engine_event_adapter.py`, `mock_tools.py` | Tool wrappers, error envelope, event adaptation, deterministic demo/test telemetry. [tool base], [CP tools] |
| `agents/src/intriqo_agents/control_plane/` | `client.py` | Synchronous authenticated HTTP client; no database connection. [agent client] |
| `ml/src/intriqo_ml/` | Feature validators, inference, worker, transport, classifier, `models/`, `datasets/`, `native_v2_eval/` | Validation, training/evaluation utilities and separate experimental inference runtime. [flow v1], [flow v2], [ML inference] |
| `contracts/` | `events/`, `features/`, `agents/`, `actions/` JSON Schemas | Existing interchange definitions; drift is documented in section 4. |
| `frontend/dashboard/src/` | `app/App.tsx`, auth/theme providers, `api/`, `types/api.ts`, `features/pages.tsx`, workflow helpers | REST dashboard and authentication. Refresh is explicit through `useApi`; no active live event feed. [dashboard routes], [UI types], [UI queries] |
| `scripts/` | Start/stop/status/reset/logs/smoke, `intriqo-runtime.sh`, `dev/`, `lab/`, `benchmark/` | Host-process lifecycle and lab tooling. These privileged operator scripts are not agent tools. [runtime scripts] |
| `security-lab/` | Container scenarios and `controlled_v2/` capture/topology/traffic utilities | Isolated lab evaluation; not run as live attack scenarios during this audit. |
| `infrastructure/` | Dockerfiles, pgAdmin configuration, placeholder PostgreSQL/Redis/Kafka/observability directories | Mostly packaging or scaffolding; inspect before assuming readiness. [Compose], [agent Dockerfile], [CP Dockerfile], [engine Dockerfile] |
| Tests | `engine/tests/`, `control-plane/tests/{unit,integration,security}`, `agents/tests/unit/`, `ml/tests/{unit,integration}`, `tests/e2e/`, frontend `*.test.ts` | Component tests plus selective process/contract boundaries. |
| Docs and CI | `docs/adr/`, engine/ML/runtime/SOC docs, agent/architecture/security designs, `.github/workflows/` | Mixed implemented behavior and future designs. See discrepancies below. [CI], [Python CI], [frontend CI] |

Other root directories (`assets`, `datasets`, `pcaps`, `benchmarks`, `build`, local dot-directories) hold branding, data guidance, build artifacts or local tooling state. Their presence does not imply deployed services.

### Documentation and deployment findings

`agents/README.md` describes Java/Spring, old paths and zero external dependencies despite the current HTTP client dependency. Architecture/security documents depict future agents, approvals, Redis, WebSockets and policy audit behavior that are not implemented. `docs/api/openapi.yaml` lists `/api/v1/health` and event ingestion as 202; the application has `/health` and returns 201. The generated application OpenAPI was inspected directly. `contracts/README.md` claims automatic schema imports and generated frontend types, but the active boundary uses handwritten Python models/adapters and TypeScript interfaces. [legacy agent README], [static OpenAPI], [contract README]

The documented Core runtime starts PostgreSQL using Compose and application components as host processes. Bare `docker compose up` also includes Redis and pgAdmin because they lack profiles; only observability services have profiles. PostgreSQL is loopback-bound; other optional service ports are not. The engine Dockerfile's final stage copies no binary and starts Bash. Python Dockerfiles install the package before copying `src`, without installing again or setting `PYTHONPATH`; their importability is an identified packaging concern, not a successful image-build result. The agent Dockerfile also defaults to demo mode rather than `--poll`. [Compose], [runtime scripts], [engine Dockerfile], [agent Dockerfile], [CP Dockerfile]

CI definitions are not proof of working regression gates. Control-plane jobs do not provision PostgreSQL. Agent jobs invoke Ruff/Mypy without declaring them in the agent dev extras. Frontend and dependency-audit steps mask failures with `|| true`. Engine workflows configure `-S engine`, while sanitizer flags are defined in the root CMake file; the sanitizer job therefore needs verification that instrumentation is actually enabled. The engine job's “feature boundary only” step now runs the whole ML suite after installing only Pydantic/Pytest. These are static findings; GitHub Actions was not executed. [CI], [Python CI], [C++ CI], [frontend CI], [security CI]

## 3 Investigation Agent deep audit

### Entry points and lifecycle

The entry point is `python -m intriqo_agents.orchestrator.main`. With no flags it runs a mock demo. `--task-id ID` performs a one-shot claim and dispatch. `--poll` / `--poll-tasks` lists persisted investigations and runs them serially, sleeping five seconds between polls by default. SIGINT/SIGTERM sets a stop event. The poller scans all paginated investigation tasks and filters `PENDING`/`IN_PROGRESS` locally; it does not request an atomic “claim next” queue operation or order by priority. [agent entry]

For a persisted task, the lifecycle is:

1. The runner acquires a server lease and requires a nonblank `claim_token`. A failed claim never starts investigation.
2. The orchestrator fetches the task, rejects non-investigation types, resolves the `investigation` capability, and calls the specialist's `execute_task`. This remote method is not part of the abstract `Agent.execute(AgentTask)` contract.
3. The investigator fetches the task again and checks for an existing finding. Replay maps `finding_metadata` back to `AgentResult.metadata`, preserves provenance, and sets `idempotent_replay`.
4. It starts a daemon heartbeat and makes a token-bound `IN_PROGRESS` update. Claiming already set that status; this is an ownership-checked idempotent update.
5. Both `event_id` and `incident_id` must be nonempty. It fetches and normalizes those records, reads incident-linked event IDs, and retrieves only those IDs through its client.
6. It normalizes related evidence, records retrieval/relationship gaps, deduplicates records, builds a local `SecurityEvent`/`AgentTask`, and runs the grounded detector-specific branch.
7. It checks heartbeat safety, stops and joins the heartbeat, checks safety again, and submits a finding with the current claim token.
8. The Control Plane inserts the finding and finalizes the task transactionally. The agent intentionally sends no separate completion PATCH after finding submission clears the lease.
9. On ordinary failure it attempts a token-bound `FAILED` update. On heartbeat ownership loss it suppresses both finding submission and failure writes. The heartbeat joins and an owned HTTP client closes in `finally`.

Source: [investigator] lines 172–360; [orchestrator]; [agent client].

The heartbeat defaults to five seconds, accepts `INTRIQO_AGENT_HEARTBEAT_SECONDS`, and normally caps its interval to one-third of the remaining lease. A renewal must return the same token and `IN_PROGRESS`; any exception/malformed response marks the run unsafe. This is a useful fail-closed mechanism. It is not full cancellation: in-flight work continues until the final safety check, there is no overall task deadline, and `join()` has no explicit timeout. HTTP operations have a ten-second timeout, but that is not a total job budget. Initial task/finding reads occur before heartbeat startup. [investigator] lines 74–132 and 639–670; [agent client]

### Evidence pipeline and detector behavior

| Branch | Actual behavior | Interpretation |
|---|---|---|
| Persisted port scan | Accepts `PORT_SCAN`, local `PORT_SCAN_DETECTED`, `UDP_SCAN`; validates port lists/count aliases, attempts, threshold and consistency. Never manufactures individual ports in this grounded path. | Consistent complete port data starts at 0.95 confidence; count-only evidence at 0.70; metric problems become inconclusive at at most 0.50. |
| Persisted SYN flood | Validates positive attempts/rate/incomplete counts, ratio consistency, destination port and all four required threshold fields. | Missing/inconsistent metrics become inconclusive. Complete consistent metrics start at 0.95. |
| Persisted ML anomaly | Copies an allowlisted detector receipt, marks `experimental: true`, starts at 0.75, and emits **no threat conclusion**. | “Receipt reviewed” is not confirmation of an attack. This branch does not itself comprehensively validate all ML receipt fields. |
| Unsupported remote type | Returns a failed grounded result with persisted evidence and no conclusion. | No automatic fallback to mock evidence. |
| Local/demo `execute` | Port scans query default mock flows; SYN and ML use legacy detail-only paths. | Do not route production work through this path. Legacy port-detail code can synthesize ports from a count and legacy SYN logic can report success with defaulted metrics. |

`_grounded_result` caps any result with contradictions at 0.25 and `INCONCLUSIVE`; gaps cap it at 0.50 and `INCONCLUSIVE`; failures remain zero-confidence failures. Metric issues are recorded in `metadata.metric_validation.issues`, and do not necessarily become `EvidenceGap` records. Consumers must examine result/conclusion status and metric validation, not just count `grounding.gaps`. Also, the helper changes status/confidence without rewriting all positive prose supplied by the detector branch; policy must never infer permission from the summary text. [investigator] lines 715–1271 and 1273–1508

Evidence records carry stable `ev:v1:` references, source environment, observed/collection timestamps, bounded attributes and a calculated SHA-256 content hash. Hashing excludes the generated reference and known collection timestamp keys recursively. The timestamp is retained for display. Content hashes detect changes to the represented data; they are not signatures, trusted-source attestations or proof that the detector is correct. [evidence model]

Contradiction detection compares a fixed set of scalar fields across retained records, including severity, event type, status and endpoints. It is deterministic but lacks entity/time/semantic scoping. Different valid observations can therefore appear contradictory. Conversely, deduplication drops a later record with the same reference even if its hash differs, so such a conflict never reaches contradiction detection. Both behaviors were reproduced. [evidence helpers]

The nominal collection bound is 256 evidence references, with up to 254 related IDs. However, incident normalization happens before that truncation, and generic JSON arrays are limited to 128 items. An incident containing 129 linked IDs fails normalization rather than producing the intended scope gap; this was reproduced. Large detector port arrays have the same boundary concern. Pairwise contradictions can also exceed the 128-assessment-item limit. [investigator] lines 232–245 and 465–485; [evidence model]

### Interfaces, errors and reuse

| Component | Reuse decision | Conditions |
|---|---|---|
| `Agent` and `AgentRegistry` | Preserve | Keep capabilities for routing, but do not treat declarations as authorization. Registry chooses the first matching agent and overwrites duplicate names; no load balancing/liveness. |
| `ControlPlaneClient` | Extend narrowly | Retain token-bound writes and explicit methods. Add validated responses, bounded payloads, cancellation/deadline support and scoped reads before exposing it to new reasoning paths. |
| Lease-heartbeat behavior | Reuse through a tested execution wrapper later | Preserve stale-token rejection and fail-closed final writes; isolate any extraction from changes to investigation logic. |
| `EvidenceRecord`, gaps, contradictions, conclusions, canonicalization | Strong reuse candidate | Preserve v1 semantics; resolve persistence-envelope and identity-conflict issues before cross-agent interchange. External threat-intelligence provenance needs deliberate representation. |
| Evidence normalizers | Reuse for Control Plane data | Introduce explicit snapshot/scope handling; do not silently strip oversized evidence. |
| Tool/ToolResult | Preserve abstraction, strengthen validation | `validate_input` checks required presence/nonblank strings only; it does not enforce declared types, limits or additional properties. `execute(None)` raises before its try block because logging calls `.keys()`; reproduced. |
| `AgentTask`/`AgentResult` | Preserve compatibility | These older dataclasses shallow-copy nested maps. They are not recursively immutable like evidence records and are not identical to HTTP schemas. |
| Default mock tools and legacy detector branches | Keep for tests/demo compatibility | Never register them in the persisted production capability set. |

No database or shell calls were found in the agent implementation. This is good code-level separation, but the Python process still has the OS/network authority of its runtime account. Tool classes alone are not a sandbox. The current implementation directly uses the client for some lifecycle operations (finding replay and heartbeat); “all calls go through tools” is therefore too broad. [agent base], [registry], [tool base], [agent client]

Existing agent tests use `unittest`, Pytest, `httpx.MockTransport`, fake clients and slow-agent subclasses. They cover models, mock tools, adapters, malformed responses, remote evidence, missing metrics, scope helpers, claim-before-execute, replay and heartbeat safety. The `agents/tests/integration/` directory has no substantive integration suite. Mock finding submission does not reproduce the server's evidence augmentation, explaining why the persistence round-trip mismatch is currently missed. [agent boundary tests], [agent evidence tests], [agent runner tests]

## 4 Control Plane contracts and persistence

### Endpoint and permission map

`A` means `ADMIN` or `ANALYST`; `G` means `AGENT`. All paths below are actual registered application endpoints. Pagination responses are `{items, total, page, page_size, has_next}`; list pages start at 1, default to 50 and cap at 500.

| Method and path | Allowed identity | Request and response / behavior |
|---|---|---|
| `GET /health` | Public | Database probe; 200 with `ok` or `degraded`. |
| `GET /ready` | Public | Database readiness; 200 or 503. |
| `POST /api/v1/auth/register` | Public | `UserCreate` → `UserResponse`, 201; role is always ANALYST. |
| `POST /api/v1/auth/login` | Public | `{username,password}` → `{access_token,token_type}`. |
| `GET /api/v1/auth/verify-email` | Public | Token query → message. |
| `POST /api/v1/auth/verify-email` | Public | `{token}` → message. |
| `POST /api/v1/auth/resend-verification` | Public | `{email}` → generic message, 202. |
| `POST /api/v1/auth/forgot-password` | Public | `{email}` → generic message, 202. |
| `POST /api/v1/auth/reset-password` | Public | Token plus exactly one of `password` / `new_password` → message. |
| `GET /api/v1/auth/me` | Any authenticated identity | JWT-derived `user_id`, username and role; not a fresh account-state lookup. |
| `POST /api/v1/events` | A or G | `SecurityEventCreate` → response, 201; duplicate event ID → 409 `DUPLICATE_EVENT`. |
| `GET /api/v1/events` | A or G | Global filtered list by severity/type/endpoints/time. |
| `GET /api/v1/events/{event_id}` | A or G | Event with relationship IDs; 404 if missing. |
| `POST /api/v1/incidents` | A | `IncidentCreate` → response, 201; can reuse existing incident and attach events. |
| `GET /api/v1/incidents` | A | Filtered list by status/severity. |
| `GET /api/v1/incidents/{incident_id}` | A or G | Incident plus relationship IDs/counts and detection sources. |
| `PATCH /api/v1/incidents/{incident_id}` | A | `IncidentUpdate`; lifecycle transition enforced. |
| `POST /api/v1/agent-tasks` | A | `AgentTaskCreate`, optional `Idempotency-Key` header → task, 201 including replays. |
| `GET /api/v1/agent-tasks` | A or G | Global filtered list by status/priority/type/event/incident. |
| `GET /api/v1/agent-tasks/{task_id}` | A or G | Task without secret claim token. |
| `POST /api/v1/agent-tasks/{task_id}/claim` | G only | No body; optional `X-Claim-Token` for renewal → task plus token. |
| `PATCH /api/v1/agent-tasks/{task_id}` | G with live lease; A with `override=true` | `{status}` → task; ownership/transition conflicts → 409, missing human override → 403. |
| `POST /api/v1/findings` | G with live lease or permitted replay; A with `override=true` | `FindingCreate` → finding, 201; new result closes task. |
| `GET /api/v1/findings` | A or G | Global filtered list by status/task/agent label. |
| `GET /api/v1/findings/{finding_id}` | A or G | Finding; 404 if missing. |
| `GET /api/v1/audit` | A | Filtered audit list; no public create/update/delete route. |

Permission sources: [auth dependencies], [task routes], [event routes], [incident routes], [finding routes], [audit routes], [auth routes]. There are no registered action-proposal, approval, policy-decision, agent-registration, task-dependency, cancellation-specific or WebSocket endpoints. This report does not invent names for future endpoints.

### Task creation and idempotency

The service accepts `INVESTIGATION`, `CORRELATION`, `THREAT_INTEL`, `RESPONSE`; accepting a type does not mean a worker exists. For investigation tasks with an event ID, it holds `pg_advisory_xact_lock(hashtextextended(...))` and returns the existing investigation for that event, even if the caller supplied another idempotency key. Otherwise, the header takes precedence over the body key; absent a key, event/incident-backed tasks use `TYPE|event:ID` or `TYPE|incident:ID`. Caller-supplied task IDs and durable keys can replay existing tasks. A partial unique index is the final idempotency-key boundary. [task service] lines 311–393; [task model]

Payload equivalence is not checked on replay, and keys are not scoped by principal/workflow version. A failed investigation also occupies its one-per-event identity. There is no separate attempt model, backoff schedule, max-attempt counter or re-investigation version. Future workflow retries must distinguish retrying the same operation from requesting a new investigation. Invalid priority values currently pass request validation and persistence; an in-memory probe confirmed `priority='INVALID'` is accepted by `AgentTaskCreate`. [task schemas], [task service]

### Lease and result state machine

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> IN_PROGRESS: atomic claim
    IN_PROGRESS --> IN_PROGRESS: token-bound renewal or fresh claim after expiry
    IN_PROGRESS --> COMPLETED: SUCCESS or INCONCLUSIVE finding / permitted status update
    IN_PROGRESS --> FAILED: FAILED finding / permitted status update
    PENDING --> FAILED: explicit human override
```

The actual PATCH transition map is `PENDING → IN_PROGRESS|FAILED`, `IN_PROGRESS → COMPLETED|FAILED`; same-state writes are idempotent after authorization. `CANCELLED` appears in schemas/constants but has no permitted transition into it. Terminal tasks cannot be claimed. Manual completion can occur without a finding, so downstream orchestration must not equate `COMPLETED` with “valid evidence available.” [task service]

Claiming uses a single conditional PostgreSQL UPDATE. Tokenless requests acquire unclaimed or expired work; renewal requires the same JWT subject, the current token and an unexpired lease. Fresh claims generate `secrets.token_urlsafe(32)`; renewals retain the token. The default lease is 300 seconds, configurable from 1 to 86,400. Claim responses alone include the token. [task repository], [settings]

Status/finding writes lock the task row and check JWT subject against `claimed_by`, application-clock expiration and constant-time token equality. Claim eligibility/expiry is calculated with database `now()`, while write checks use Python UTC time; clock skew and transaction-start time deserve testing. No task execution occurs while a claim transaction is held open. [task service] lines 106–189; [task repository]

Finding uniqueness is `(task_id, agent_name)` plus `(task_id, submitted_by)` where submitter is not NULL. `agent_name` is a label; `submitted_by` comes from the authenticated JWT subject. A terminal replay by the same submitter and label returns the existing record without lease proof or mutation; legacy NULL-submitter records have a compatibility replay path. These exceptions do not authorize new results. Humans require `override=true`; overrides use required audit writes in a savepoint. [finding model], [task service] lines 571–705

### Ingestion, correlation and incident lifecycle

Event ingestion stores the raw JSON and indexed core fields, catches duplicate inserts within a savepoint, correlates supported deterministic event types, optionally creates an investigation, and audits in the request transaction. Auto-dispatch requires both `role=AGENT` and an exact configured trusted subject (default `ids-engine-local`). It does **not** apply to ML anomalies, even from a trusted subject. [event service]

The deterministic key is normalized event type plus directional source/destination strings. Candidates must be OPEN, INVESTIGATING or CONTAINED with last-event time within ±300 seconds of the incoming event. Severity is excluded from the key and escalates to the maximum seen. An advisory lock serializes the same key. An analyst-created ML-linked incident can be reused for matching endpoints/time; analyst promotion also looks for an existing deterministic incident. This is not multi-stage attack correlation. These ML/manual paths do not uniformly share a situation-level lock, so cross-type promotion races remain an architectural risk, not a reproduced failure. [correlation service], [incident service]

Incident transitions are OPEN → INVESTIGATING → CONTAINED → RESOLVED → CLOSED; FALSE_POSITIVE is available from the first three states. The incident service enforces these transitions. Manual creation may reuse an existing incident associated with any supplied event and add links; it is not a general concurrent merge engine. [incident service]

### Existing field contracts

| Contract | Fields and actual validation | Version / differences |
|---|---|---|
| Engine event / `SecurityEventCreate` | Required nonblank strings `event_id`, `event_type`, `source_address`, `destination_address`; severity enum LOW/MEDIUM/HIGH/CRITICAL; parsed `timestamp`; optional nullable API `description`; `details: dict[str,Any]` default `{}`; extra top-level fields forbidden. IDs are not validated as UUIDs; addresses are not validated as IPs; no timezone-awareness requirement or nested metadata budget. | Filename `security_event_v1.json`, no payload version tag. JSON Schema permits an optional string description, whereas API accepts null. |
| Event response | Above plus `ingested_at`, `linked_incident_ids`, `linked_task_ids`, `linked_finding_ids`. | Not identical to the strict producer JSON Schema because it adds relationship fields. |
| Internal agent event | `id: str`, `timestamp: datetime`, `event_type`, severity, `source`, `target`, `metadata: dict`. Constructor checks nonblank core strings and severity; map copied shallowly. | Adapter maps `event_id→id`, addresses→source/target, details→metadata; maps deterministic event names. ML adapter requires `details.detection_source='ML'`, but Control Plane ingestion does not. |
| Flow v1 | `schema_version`, `metadata`, `features`. Metadata: `engine_instance_id`, `flow_id`, `first_seen`, `timestamp`, `export_reason`, `network{src_ip,dst_ip,src_port,dst_port,protocol}`. Measurements: packet/byte totals, duration, bytes/packet, packets/second, bytes/second, forward/reverse totals, SYN/FIN/RST/initial-SYN/SYN-ACK/ACK counts and three handshake booleans. | Explicit `flow_features.v1`; strict typed, extra-forbidden models; canonical UUID/IPv4/port/timestamp and transport/counter/handshake invariants. |
| Flow v2 | `schema_version`, same metadata, `measurements` containing v1 counters, `timing{policy,gap_count}`, `features` containing nine model inputs. | `flow_features.v2`; timing policy `capture_order_nondecreasing_population.v1`; v1 parser remains v1-only. |
| Nine v2 feature inputs | `duration_seconds`, `packet_count`, `packets_per_second`, `minor_direction_packet_fraction`, `mean_ipv4_packet_bytes`, `ipv4_direction_byte_imbalance`, `syn_packet_fraction`, `fin_packet_fraction`, `flow_iat_std_seconds`. | Finite nonnegative values, integer packet count, fractions bounded; minor fraction ≤0.5. Projection consistency uses `rtol=1e-12`, `atol=1e-15`; gap count equals `max(packet_count-1,0)`. |
| ML result receipt | Serialized `detector`, `model_version`, `engine_instance_id`, `flow_id`, `anomaly_score`, `threshold`, `is_anomaly`, `feature_schema_version`, `inference_timestamp`, `model_sha256`, `threshold_sha256`. | Dataclass, no separate top-level JSON Schema. Wrapped in `ML_ANOMALY.details.result`; `details` also carries ML provenance and post-hoc attack type/confidence. Event severity/description come from classifier. |
| Task create API | Required `task_type: str`, `description: str` length ≥1; priority string default MEDIUM; optional task ID, idempotency key ≤256, event ID, incident ID; `context: dict`. | Extra fields forbidden. Service enforces type; priority enum is described but not enforced. Source IDs may be absent although remote investigation requires both. |
| Task response | `task_id`, type, description, priority, status, `claimed_by?`, `claim_expires_at?`, `idempotency_key?`, nullable event/incident IDs, context, created/updated/completed timestamps, finding IDs. Claim response adds token. | No inline event. HTTP `/api/v1` version, no task envelope version field. |
| Internal `AgentTask` | Required task ID/type/description and `security_event`; priority enum; context; created timestamp. | `agent_task_v1.json` instead references the **engine** event shape for `security_event`; internal serialization uses the **agent** event shape. Neither matches persisted task responses directly. |
| `AgentResult` | Task ID, agent name, status SUCCESS/FAILED/INCONCLUSIVE; tuple findings/evidence, confidence [0,1], metadata, created timestamp, optional summary/error. | `agent_result_v1.json`; older dataclass allows coercions, including boolean confidence to float. Evidence is arbitrary dicts. |
| `FindingCreate` | Required task ID/name/status/confidence; optional severity/source/event/incident; lists of strings and evidence dicts; summary/error; `finding_metadata`, `provenance`. Severity/status validated; confidence bounded; extra top-level fields forbidden. | Uses `finding_metadata`, not result `metadata`; rejects result `created_at`. No strict nested grounding validator at API boundary. |
| Finding response | Create fields plus `finding_id`, authenticated nullable `submitted_by`, server `created_at`. | Server stamps `finding_provenance.v1`; duplicates return existing rows. |
| Evidence record | `evidence_ref`, kind, source environment, attributes, optional observed/collection timestamps and calculated/verified hash. | Refs `ev:v1:cp:event:ID`, `ev:v1:cp:incident:ID`, `ev:v1:tool:NAME:REQUEST_HASH`, test-fixture form. Kinds EVENT/INCIDENT/RELATED_EVENT/TOOL_RESULT/OBSERVATION; environments CONTROL_PLANE/DETERMINISTIC_TOOL/TEST_FIXTURE. |
| Grounding assessment | `schema_version`, `evidence_refs`, `conclusions`, `gaps`, `contradictions`, `deduplicated_evidence_count`, `input_evidence_count`, `duplicate_evidence_count`. | `investigation_evidence.v1`; conclusions/gaps/conflicts must reference retained evidence; counts consistent. Stored under `finding_metadata.grounding`. |
| Conclusion / gap / contradiction | Conclusion: ID/kind/statement/refs/rationale/confidence/severity/status. Gap: ID/kind/description/refs/status/severity. Contradiction: ID/kind/statement/refs/rationale/severity/status, at least two refs. | Validated literal sets in existing evidence model. Confidence finite and excludes bool; evidence severities additionally allow INFO. No replacement contract needed. |
| Incident | Create: title 1–256 chars, description default empty, severity, event IDs, metadata. Response: identity/status/timestamps, metadata, correlation key/window, related IDs/counts and detection sources. | API models; update validators enforce status/severity, but title-update bounds are weaker than create. |
| Audit | `id`, `actor`, `action`, `resource_type`, `resource_id`, `outcome`, optional detail, `extra`, created timestamp. | API response and DB model, no independent payload schema version. |
| Proposed action contract already in repo | Required action type, target, requesting agent, justification, confidence; optional parameters and task ID. Types BLOCK_IP/ISOLATE_HOST/QUARANTINE/CREATE_TICKET/NOTIFY_ANALYST/ENRICH_IOC. | `action_request_v1.json`; unused evaluator dataclass lacks `task_id` and runtime validation. `ENRICH_IOC` is denied by placeholder fallback. |
| Policy decision contract already in repo | Decision ALLOW/DENY/HUMAN_APPROVAL, reason, conditions, optional approval role. | `policy_decision_v1.json`; no persisted policy version, approval binding or execution record. |

Contract sources: [event schemas], [task schemas], [finding schemas], [incident schemas], [agent event], [agent task], [agent result], [task JSON Schema], [result JSON Schema], [event JSON Schema], [flow v1], [flow v2], [ML inference], [evidence model], [evidence JSON Schema], [action JSON Schema], [decision JSON Schema].

Flow parsing limits records to 8,192 bytes, checks container depth (16), duplicate keys, non-finite values, numeric token types and native consistency. Evidence canonicalization uses depth 12, at most 128 entries per JSON container, 128-character keys, 4,096-character values, signed 64-bit integers and 64 KiB canonical JSON. Reference lists allow 256 entries; conclusions/gaps/contradictions allow 128 each. Those differing limits need coherent whole-request budgeting. [flow v1], [flow v2], [evidence model]

Versioning currently mixes versioned filenames/IDs, `/api/v1`, explicit flow/grounding tags and unversioned API DTOs. Preserve existing wire shapes and introduce explicit adapters/compatibility tests. A breaking replacement of the engine event or internal investigator models is unnecessary.

### Persistence and migrations

| Table | Durable meaning and constraints |
|---|---|
| `users` | Unique username/email, password hash, role, active flag, full name and verification timestamp. |
| `auth_tokens` | Hashed verification/reset token, type/user/expiry/used timestamps; unique hash and partial uniqueness per user/type while `used_at IS NULL`. |
| `security_events` | Event ID primary key, indexed event fields and JSONB raw payload. |
| `incidents` | Incident identity/lifecycle, JSONB metadata, correlation key/last event time. |
| `incident_events` | Composite incident/event primary key; association timestamps; cascading foreign keys. |
| `agent_tasks` | Task ID, partial unique idempotency key, event/incident FKs, JSONB context, lifecycle/lease timestamps and current claim token. |
| `findings` | Task FK, optional event/incident FKs, status/confidence, JSONB findings/evidence/metadata/error/provenance and submitter. Two uniqueness boundaries described above. |
| `audit_logs` | Append-oriented actor/action/resource/outcome/extra/timestamp rows; no database immutability rule in inspected models/migrations. |

`0001` creates the original seven tables; `0002` adds email verification and auth tokens; `0003` adds full name; `0004` adds one-active-token uniqueness; `0005` adds SOC correlation/idempotency/finding traceability; `0006` adds claims and finding submitter; `0007` adds claim tokens and submitter uniqueness. Existing historical rows are explicitly accommodated through nullable claim/submitter fields. No migration was edited or applied during this audit. [migrations]

Normal requests commit/rollback in `get_db`. Repository methods typically flush/refresh, leaving commit ownership to the request. Account email workflows deliberately commit token state before delivery. Most audit writes catch exceptions; required override audit writes rethrow. A database flush failure can still leave the surrounding SQLAlchemy transaction unusable despite a swallowed exception, so ordinary audit failure behavior is neither uniformly fail-open nor a guaranteed fail-closed audit boundary. [DB session], [audit service], [auth service]

### Authentication and actual agent authority

JWTs carry subject, role, issued/expiry time and optional user ID; default signing is HS256. Runtime request authorization trusts those claims without checking the user row, active state, current role or password-reset revocation. Missing role defaults to ANALYST. Registration ignores requested elevated roles and creates ANALYST users, which prevents direct AGENT/ADMIN registration but still grants significant operator permissions to any registrant. This needs an explicit local-only/invitation deployment policy before broader exposure. [JWT], [auth dependencies], [auth schemas], [auth service]

Bcrypt registration/reset passwords are 8–72 characters and at most 72 UTF-8 bytes. Recovery tokens are random, stored as SHA-256 hashes and consumed atomically. Email sending is optional and failures are logged without dumping token/email bodies. Rate limiting is process-local: registration 60/minute, login 20/minute, email requests 8/minute and token consumption 20/minute per constructed key, with bounded key storage. It is not a cluster-wide quota. [passwords], [auth schemas], [auth service], [rate limiter]

The existing G role can ingest events, list all events/tasks/findings, fetch any incident by ID, and claim any available task regardless of specialist capability. It cannot directly create tasks/incidents, list incidents, mutate incidents or read audit logs. Trusted event ingestion is an additional subject allowlist for automatic task dispatch, not an ingestion permission boundary. An untrusted G can still create deterministic events that correlate into incidents. Agent tool behavior is narrower than API authority. [auth dependencies], [event service], [task routes]

The launcher validates production JWT configuration, but the application Settings itself permits the placeholder secret and does not enforce production validation at app startup. Direct Uvicorn launches therefore bypass launcher safeguards. Database connections force `ssl=False` and strip URL query options, consistent with the local deployment but unsuitable as-is for a remote database. No configured secret value is included in this report. [settings], [DB session], [runtime scripts]

## 5 Gap analysis

Risk denotes consequence if the feature is added without addressing its dependencies.

| Missing functionality or gap | Existing related implementation | Required change | Dependencies | Risk | Phase |
|---|---|---|---|---|---|
| Reproducible green baseline | Existing suites; four observed failures | Resolve behavior/test-environment discrepancies while retaining all assertions; isolated DB test configuration and enforceable CI | Agreed runtime versions | High | 1 |
| Finding scope enforcement | Live claim identity/token checks | Bind submitted event/incident/evidence to task scope; derive trusted detector provenance server-side | Existing task/event relationships | High | 1 |
| Compatible evidence persistence | Strict evidence objects; generic finding JSON | Define lossless envelope/adapter; validate stored grounding; detect same-ref/different-hash conflicts | Existing v1 schemas | High | 1 |
| Coherent evidence limits | JSON/ref limits and scope-gap helper | Bound before normalization; handle truncation explicitly; budget total response and contradictions | Evidence contract characterization | High | 1 |
| Specialist identities and permissions | AGENT role, trusted-ingestion subjects | Separate ingestion/worker/workflow/execution authority; scope reads and claims | Existing JWT and RBAC | High | 1–2 |
| General persisted dispatcher | Existing registry/orchestrator/poller | Explicit task-type handler mapping and shared leased-execution protocol | Stable investigation baseline | High | 2 |
| Durable workflow coordination | Task/result persistence and idempotency | Persist dependency/version/attempt state; transactional successor scheduling; bounded DAG/fanout | Scoped service authority; later reviewed migration | High | 2 |
| Cancellation and retry policy | Lease reclaim and terminal statuses | Real cancellation transitions, deadlines, error categories, max attempts/backoff and recovery rules | Task state compatibility | High | 2 |
| Threat Intelligence Agent | Stub directory; tool and evidence interfaces | Bounded IOC enrichment through local cache/allowlisted providers; freshness/source receipts | Scoped reads/tools and external provenance | Medium–High | 3 |
| Correlation Agent | Deterministic incident correlator | Cross-event hypotheses/timeline findings; serialized application of approved relationship changes | Evidence identity and workflow joins | High | 4 |
| Shared LLM reasoning | Empty `llm/`; deterministic investigator | Provider-neutral bounded structured reasoning, schema checks, grounding validation and deterministic fallback | Stable tool/evidence trust boundary | High | 5 |
| Response Agent | Empty response directory; ActionRequest schema | Produce scoped proposals only; no execution credentials | Grounded findings and typed action parameters | Critical | 6 |
| Production deterministic policy | Unwired hardcoded evaluator | Independent versioned policy evaluation, protected assets, scope, freshness and approval conditions | Proposal identity, audit and authority design | Critical | 6 |
| Approval/execution/reconciliation | Design docs only | Bind approval to exact proposal/decision; narrow executor, idempotency, expiry, verification/rollback | Policy gate and protected audit persistence | Critical | 7 |
| Durable audit guarantees | Append-oriented table; required override writes | Database least privilege/immutability protections, mandatory security-decision audit, retention/integrity strategy | Later reviewed migrations/roles | High | 1 and 6–7 |
| Structured observability | Python logs, audit rows, engine/ML counters | Correlation IDs, attempt/tool/provider metrics, redaction and actionable health | Shared execution wrapper | Medium | 2 onward |
| Live dashboard | REST query hook and unused WS client | Authenticated resumable feeds with backpressure after durable state is reliable | Delivery need demonstrated | Medium | 8 |
| Redis integration | Compose definition only | Introduce only for measured coordination/cache needs; retain database ownership | Workload evidence | Low/deferred | 8 |
| Brute-force and DNS detectors | Names/docs, no implementations | New detector inputs/contracts and validation corpus in separate work | Relevant telemetry capture | Medium | Separate detector track |
| ML operational validity | Hash-locked controlled experiment | Broader labeled evaluation, calibration, artifact-runtime compatibility and classifier tests | Representative corpus | High for automated action | Separate ML track |
| Deployable artifacts | Host scripts and incomplete Dockerfiles | Valid images, narrowly scoped process privileges, reproducible dependencies | Supported topology | High | 1 and 8 |

## 6 Recommended target architecture

### Preserve the existing persistence boundary

Retain PostgreSQL and the Control Plane as the authoritative workflow state. Extend the existing orchestrator/registry instead of replacing them. Begin with HTTP polling and bounded worker processes; no broker, Redis, vector store or general agent framework is needed to prove the architecture. Use one task per specialist execution, each producing one terminal finding. Coordinate several tasks through explicit workflow state rather than allowing several agents to compete to append results to one leased task.

```mermaid
flowchart TD
    CP["Control Plane: auth, scope, durable state and transactions"] --> Coordinator["Durable workflow coordinator"]
    Coordinator --> Queue["Typed task records and leases"]
    Queue --> I["Existing Investigation Agent"]
    Queue --> T["Threat Intelligence Agent"]
    Queue --> C["Correlation Agent"]
    Queue --> R["Response Agent"]
    I --> Shared["Evidence validation and bounded reasoning interfaces"]
    T --> Shared
    C --> Shared
    R --> Shared
    Shared -->|validated finding| CP
    Shared --> OptionalLLM["Optional LLM provider adapter"]
    OptionalLLM -->|untrusted structured candidate| Shared
    R --> Proposal["Persisted structured response proposal"]
    Proposal --> Policy["Independent deterministic policy engine"]
    Policy --> Deny["DENY and audit"]
    Policy --> Review["HUMAN_APPROVAL bound to exact proposal"]
    Policy --> Allow["ALLOW with scope and expiry"]
    Review --> Recheck["Recheck authorization and current policy"]
    Allow --> Executor["Narrow privileged executor"]
    Recheck --> Executor
    Executor --> Receipt["Execution receipt, verification and reconciliation"]
    Receipt --> CP
```

All new boxes/edges beyond current investigation/task persistence are recommendations. Shared evidence/reasoning is a set of explicit interfaces, not a required synchronous stage or universal mutable memory. The workflow can run independent enrichment/investigation tasks concurrently and join their results before correlation or response.

### Responsibility and authority allocation

| Component | Owns | Must not own |
|---|---|---|
| Control Plane | Authentication, authorization, contracts, durable state, scoped evidence APIs, audit persistence | LLM-driven permission decisions |
| Workflow coordinator | Deterministic dispatch rules, dependencies, budgets, successors and recovery | Packet capture, general shell, firewall credentials, unrestricted “create task” tools exposed to models |
| Investigation Agent | Existing deterministic detector review and evidence gaps | Threat-intelligence truth, incident merging authority, response execution |
| Threat Intelligence Agent | IOC enrichment with source, collection time, expiry and reliability | Arbitrary URL fetching, credential-bearing probes, declaring unknown reputation benign |
| Correlation Agent | Candidate relationships, timelines and hypotheses | Direct SQL or silent mutation of deterministic correlation rules |
| Response Agent | Evidence-backed proposals using known action types | Policy overrides, approvals, direct side effects |
| LLM adapter | Bounded inference requests and typed candidate output | Claim tokens, signing keys, database credentials, executors or unbounded tools |
| Policy service | Deterministic allow/deny/approval decision against current trusted context | Delegating authorization to model prose/confidence |
| Executor | Registered operation adapters and verified execution receipts | Arbitrary shell commands, model-provided URLs or generic SQL |

The coordinator may initially be a bounded Control Plane background component using application services. If deployed separately, it needs a dedicated narrow service identity/API capability; do not give an ordinary worker ANALYST credentials merely to create successor tasks. Durable scheduling must be atomic with result acceptance, or use a database-backed outbox/reconciliation mechanism. Polling may deliver work at least once; idempotency belongs at each durable effect boundary.

### Contract evolution and reasoning controls

Reuse current event, task type, finding and evidence concepts. First document adapters among engine wire events, internal agent models and API DTOs. Then add a versioned workflow envelope/metadata namespace with workflow identity/version, parent/dependency IDs, attempt/deadline/budget, evidence references/hashes, tool capability scope and trace context. Exact new fields and storage must be reviewed in the implementation phase; arbitrary `context` JSON alone must not become authoritative authorization state.

Existing strict action v1 uses `additionalProperties:false`, so adding mandatory proposal/evidence/expiry fields requires a deliberate new envelope or schema version and coexistence strategy. Preserve v1 readers. Use typed per-action parameters and a canonical proposal hash. The actor is derived from authentication, never from `requesting_agent` text.

For an LLM call, the trusted execution wrapper builds the task/evidence bundle, limits input bytes, output tokens, provider timeout, reasoning steps, tool calls and retries, and requires an explicit output schema. Tool results, detector descriptions, intelligence text and previous model output remain untrusted data. No data string may redefine tools, budget, task scope or policy. Validate references against the supplied bundle, reject unknown actions/fields and fabricated citations, and preserve unresolved contradictions. Local-first must be the default deployment choice; external transmission of evidence needs explicit operator configuration and data minimization.

The model may produce a hypothesis with confidence and cited facts. It must not rewrite a locked ML decision, relabel missing evidence as observed, choose its own authorization context or execute returned code. On provider failure, the existing investigator continues deterministically; new enrichment/correlation tasks return an explicit unavailable/inconclusive result when needed. LLM unavailability must never grant an action.

### Response authorization

Before any executor call, independently validate the proposal's action type/typed parameters, caller capability, task/incident membership, evidence hashes/freshness, current asset criticality and protected-target rules. Experimental ML-only evidence must not authorize disruptive operations. Policy decisions need a policy version/hash, proposal hash, decision expiry and explicit conditions. Human approval is a separate authenticated record bound to that exact proposal and decision; any change or expiry requires reevaluation.

Persist policy/approval/dispatch receipts before executing side effects. The executor must enforce authorization itself, use operation-specific adapters and an idempotency key, constrain targets/duration/blast radius, and verify the outcome. Crash recovery needs reconciliation of “sent but outcome unknown”; exactly-once external effects cannot be assumed from a task lease. Start with dry-run proposals and simulated effects. Real containment remains gated by these controls and explicit operator policy.

## 7 Independently testable implementation roadmap

These phases begin only after this audit. Each phase preserves existing behavior through compatibility fixtures and the baseline suites; none requires rewriting the Investigation Agent.

| Phase | Scope | Acceptance criteria |
|---|---|---|
| **1 Foundation and contract hardening** | Record supported runtime versions; resolve baseline failures; clarify source/API contracts; finding scope/provenance validation; lossless evidence persistence; coherent bounds and audit guarantees; safe test database defaults and CI. | All current assertions retained; all four observed failing cases resolved with explicit rationale. An actual investigator result survives POST/GET/reparse. Mismatched task/event/incident and fabricated evidence references are rejected. Same-ref/different-content is surfaced. Oversized incidents produce a bounded gap/result, not an uncontrolled failure. Claim-token non-disclosure remains tested. Fresh migration-chain validation runs on a disposable DB. |
| **2 Generalized execution and durable coordination** | Extend existing registry/dispatcher; introduce tested shared leased-task runner and explicit specialist mapping; workflow dependencies, attempt policy, cancellation, budgets and structured telemetry. | Existing persisted investigation output remains compatible. Two workers racing produce one accepted effect. Expired/stale tokens cannot renew/write. A crash at claim, result commit and successor scheduling recovers without duplicate logical tasks. Unsupported types do not execute. Terminal failures do not retry indefinitely. Cancellation/deadline stops tool/provider work within documented bounds. Human overrides remain auditable. |
| **3 Threat intelligence** | Local cache first; allowlisted provider adapters; typed IOC inputs; source/freshness/trust evidence and explicit unavailable outcomes. | No arbitrary host/URL access; private/internal identifiers are not externally disclosed by default. Cache expiry/provider failure is tested. Malformed/malicious feed text cannot change scope or tools. Every enrichment cites its source and observation time. |
| **4 Correlation agent** | Deterministic-first timeline/relationship findings and bounded workflow joins; Control Plane validates and applies relationship changes. | Existing five-minute deterministic correlator remains compatible. Out-of-order, different-type/severity, duplicate and concurrent manual/automatic promotion cases behave deterministically. Proposed merges reference existing scoped evidence. Different entities/times are not treated as contradictions merely because fields differ. |
| **5 Shared LLM infrastructure** | Provider-neutral interface, structured candidate outputs, budgets/timeouts/redaction, replayable evaluation fixtures and deterministic fallback. | Tests run without a provider. Unknown fields/actions, invalid JSON, forged refs, oversized output and injection attempts fail closed. Exhausted budgets/timeout/provider outage yield bounded outcomes. No claim tokens or privileged credentials enter model input. Investigator deterministic results remain available with the LLM disabled. |
| **6 Response proposals and independent policy** | Preserve/extend ActionRequest and PolicyDecision contracts explicitly; proposal-only response agent; policy versioning and mandatory audit. | Table-driven policy tests cover allow/deny/approval, unknown actions, protected assets, stale/tampered evidence, ML-only evidence and insufficient confidence/context. Same proposal/context/policy has deterministic outcome. Audit failure prevents authorization. No real side effects. |
| **7 Human approval and controlled execution** | Approval identity, expiry and proposal binding; idempotent narrow adapters; dry-run, cancellation, outcome verification and rollback/reconciliation. | Approval cannot be replayed against another target or changed proposal. Executor independently checks policy and scope. Duplicate/late jobs do not duplicate effects. Crash-after-dispatch is reconciled. Kill switch, failed verification and rollback cases tested in an isolated lab before enabling any real response. |
| **8 Operational rollout** | Deployable images, least-privilege identities/networking, telemetry, load/soak/recovery tests and dashboard proposal/approval visibility. Add feeds or Redis only when justified. | Fresh documented deployment works; no agent DB/shell/firewall authority; token expiry/rotation recovers predictably; bounded queue/backpressure and storage growth measured. Authenticated live feeds resume safely if introduced. Existing C++/ML ingestion and REST dashboard continue working. |

Phase 1 should begin with characterization tests at the actual HTTP boundary, particularly findings and evidence round trips. Keep compatibility adapters explicit and preserve existing tests; do not “fix” the baseline by weakening expected behavior. The three Control Plane exception tests need a deliberate transport/assertion strategy that still verifies rollback. The ML output mismatch needs a decision about the intended event fields and a corresponding strict contract test, not an assertion deletion.

## 8 Architectural risks and verified findings

Severity is architectural impact, not a claim of remote exploitability. “Reproduced” probes used in-memory objects or the isolated audit database.

| ID / severity | Finding and evidence | Consequence / recommended treatment |
|---|---|---|
| **R01 High — reproduced** | A claimed task for event/incident A accepted a 201 finding specifying event/incident B and CRITICAL severity. `_create_finding` prefers caller event/incident/severity/source values. [task service] lines 418–464 | Lease ownership protects the task but not evidence scope or provenance. Enforce membership and trusted-derived fields before any downstream policy consumes findings. |
| **R02 High — reproduced** | Server adds top-level source/severity/event/incident fields to evidence. A valid `EvidenceRecord` retrieved from a finding fails `from_dict` on added event/incident/severity keys. [task service] lines 457–464; [evidence model] | Cross-agent evidence reuse breaks despite agent mock tests passing. Preserve the record and use a separate envelope/compatible parser with explicit semantics. |
| **R03 High — verified** | G role has global event/task/finding reads, arbitrary incident-by-ID reads, ingestion and any-type task claiming. No specialist/task-read scope is checked. [auth dependencies], [task routes], [event routes] | Compromised reasoning worker can read unrelated evidence, claim unsuitable work and inject incident-producing events. Separate capabilities and enforce them server-side. |
| **R04 High — reproduced** | Same reference with changed content is dropped as duplicate; different events' severities are flagged as conflicts. [evidence helpers] lines 252–376 | Evidence integrity and corroboration semantics are not adequate for cross-agent reasoning. Detect identity collisions; compare assertions only within explicit entity/time/claim scope. |
| **R05 High — reproduced** | Incident normalization rejects 129 linked IDs before related-ID trimming. [investigator] lines 232–245; [evidence model] | Routine incident growth can fail all investigations referencing it. Bound/snapshot relationship data before normalization and retain explicit omitted-evidence counts. |
| **R06 High — verified** | Audit table/repository is append-oriented by convention; ordinary `record` catches errors. Only overrides use required transactional auditing. [audit service], [audit model], [migrations] | “Immutable audit” and mandatory audit-before-effect are not yet enforceable guarantees. Add database/runtime boundaries and required policy/execution auditing. |
| **R07 High — verified** | Action evaluator is unwired, unvalidated and only action-name based; no approval persistence/executor. [policy placeholder] | It must never be mistaken for a production authorization system. Build proposal/decision/approval/execution separation before granting response credentials. |
| **R08 High — verified** | Claims renew indefinitely while work runs; no overall timeout/cancellation; CANCELLED unreachable. Heartbeat stops before terminal submission. [investigator], [task service] | Hung work may monopolize a task; long final submission can outlast lease. Add deadlines/cooperative cancellation and a documented final-write budget, retaining server stale-token enforcement. |
| **R09 Medium–High — verified** | Poller enumerates all investigations, newest-first repository order, filters locally and executes serially. No per-type quotas, fair queue or pagination snapshot. [agent entry], [task repository] | Queue scans grow with history; no priority guarantee; long jobs delay others and concurrent insertions can shift offset pages. Add bounded selection and fair dispatch as demand requires. |
| **R10 High — verified** | One investigation per event regardless of new key, no attempts/version; ordinary FAILED tasks are not recoverable. Other idempotency replays do not compare payloads. [task service] | Reinvestigation and workflow retries can silently reuse the wrong logical result. Define operation identity, attempts and workflow version without breaking existing replay semantics. |
| **R11 Medium–High — inferred from verified flow** | Task/event/incident/related reads occur in separate requests; incident membership and severity may change. Same-ref dedup can hide different snapshots. | Preserve evidence hash plus retrieval/snapshot version and avoid treating a mutable incident summary as an independent detector observation. Test concurrent incident growth. |
| **R12 High — verified** | API nested evidence/metadata is arbitrary JSON; tool schema types/limits are not enforced. A non-dict tool input raises before wrapper handling. [finding schemas], [tool base] | Before adding LLMs, malformed or injected data can bypass advertised validation or exhaust resources. Add deterministic typed validators and request/result budgets. |
| **R13 High for response — verified** | ML hash checks authenticate artifact bytes, not statistical validity; corpus documentation is small; rule classifier describes some attack properties not directly proven by its nine features. [ML inference], [ML classifier], [ML experiment] | Keep anomaly receipt, inferred label and verified threat fact separate. Require corroboration and broader evaluation before automated containment. |
| **R14 Medium–High — verified** | ML decision reservation precedes output/delivery; transport retries are bounded and not durable. Engine queue is also in memory. [ML worker], [ML transport], [queued sink] | A deduplicated decision may never reach the SOC. Retain current semantics explicitly; any durable delivery addition needs distinct decision and delivery state. |
| **R15 High when exposed — verified** | Public registration creates powerful ANALYST users; JWT request checks lack revocation/account-state refresh; app accepts default secret when launcher bypassed. [auth service], [auth dependencies], [settings] | Deployment boundary must be explicit. Harden service identities, startup configuration, enrollment and token lifecycle before network exposure or response permissions. |
| **R16 Medium — verified** | Agent client holds one token for its lifetime and has no refresh path. Runtime bootstrap refreshes launcher-owned development tokens at bootstrap; that is not in-process renewal. [agent client], [runtime scripts] | Long-lived workers can enter repeated 401 failures. Define service token rotation/reload and test it separately from task heartbeat. |
| **R17 High — verified static** | Stale docs/schema differences, incomplete images and ineffective/misconfigured CI gates. [legacy agent README], [static OpenAPI], [CI], [engine Dockerfile] | Future engineers may implement against nonexistent guarantees. Make source-derived contract documentation and executable deployment checks part of Phase 1. |
| **R18 High — future threat** | LLM/provider/tools are not implemented, so prompt-injection defenses cannot currently be demonstrated. | Treat all external text as data; enforce scope outside models, prohibit generic shell/SQL/fetch tools, bound recursion/fanout and red-team provider/tool failure paths. |
| **R19 Medium — verified** | Transport/failure ToolResults lose some structured error detail; the investigator's attempted FAILED update result is not checked. An accepted finding with lost HTTP acknowledgement can yield a local FAILED result while server task is completed. [CP tools], [investigator] | Distinguish uncertainty from failure, reconcile accepted results, and classify transient/permanent/ownership errors without logging secrets. |

Additional concurrency review is needed for manual incident creation and ML-first reuse: deterministic per-type advisory locks do not serialize all endpoint-situation mutations. This is a source-derived risk; the audit did not demonstrate duplicate incident creation under those races. No measured throughput, production readiness or complete vulnerability absence is claimed.

## 9 Executed test baseline

### Environment and isolation

The working tree was clean at audit start. Existing C++ release binaries were used from `build/intriqo-runtime-release`; they were **not rebuilt**, so these results validate the available binaries rather than independently proving source-to-binary freshness. No dependency was installed or upgraded.

Agent/ML/helper tests used the available `python3` (Anaconda Python 3.14.6, Pytest 9.0.3, HTTPX 0.28.1, Pydantic 2.13.5, NumPy 2.2.6, scikit-learn 1.9.0). `agents/.venv/bin/python` points at a missing interpreter and could not launch; there is no `ml/.venv/bin/python`.

Control-plane tests used its existing `.venv/bin/python` (Python 3.14.4, SQLAlchemy 2.1.3, FastAPI 0.142.2, Starlette 1.7.0, HTTPX 0.28.1, Pytest 9.1.1, asyncpg 0.31.0). An initial global-Python attempt failed during ORM import with SQLAlchemy 2.0.36/Python 3.14 typing incompatibility; no test ran in that attempt.

A new temporary PostgreSQL 18 cluster was initialized under `/tmp/intriqo-audit-pg.F69Vk2`, listening only on `127.0.0.1:55439`, with database `intriqo_audit`. Both `TEST_DATABASE_URL` and `DATABASE_URL` pointed to it. This differs from the Compose PostgreSQL 16 deployment and is a baseline limitation. The cluster was stopped after tests/probes. The existing `run_tests.sh` was not used because it migrates/configures the normal development database; the test fixture deletes all application rows after each DB test.

### Actual results

| Executed check | Result | Scope |
|---|---|---|
| Agent suite: `python3 -m pytest -q -p no:cacheprovider` from `agents` | **136 passed** in 0.89s | Existing model/tool/adapter/orchestrator/remote-client/evidence/heartbeat tests. |
| C++: `ctest --test-dir build/intriqo-runtime-release --output-on-failure -j 2` | **157 passed** in 1.90s | 154 GoogleTest cases plus RuntimeCLI, ReliabilityHarness and StateSoakShort. 19 C++ test source files plus Python harnesses. Existing release binaries only. |
| Control Plane: `.venv/bin/python -m pytest -q -p no:cacheprovider` from `control-plane`, isolated DB environment | **182 passed, 3 failed** in 42.78s | Full unit, integration and security directories; real PostgreSQL with ORM-created schema. |
| ML unit: `python3 -m pytest tests/unit -q -p no:cacheprovider` from `ml` | **608 passed, 1 failed** in 29.09s | All existing ML unit tests, not just worker tests. |
| ML integration: `python3 -m pytest tests/integration -q -rs -p no:cacheprovider` from `ml`, explicit existing engine binary | **21 passed, 3 skipped** in 4.13s | Two replay tests skipped for unavailable completed capture/raw-PCAP/enrolled-replay artifacts; external CIC-IDS2017 smoke is opt-in and skipped. |
| Dashboard: `npm test -- --run` from `frontend/dashboard` | **21 passed across 6 files** | API/auth/workflow/format/SOC helper tests. |
| Dashboard: `npm run typecheck` | **Passed**, exit 0 | TypeScript check; no browser visual or full production build verification. |
| Selected root boundary/helper suite, command below | **41 passed** in 10.57s | Engine→feature parser, static/demo topology, runtime-token refresh, mocked smoke freshness. |

Selected helper command, run from the repository root:

```bash
PYTHONPATH=ml/src:engine/tests/fixtures \
INTRIQO_ENGINE_BINARY=/run/media/rayan/Workspace/01_Projects/intriqo/build/intriqo-runtime-release/engine/intriqo-engine \
python3 -m pytest -q -p no:cacheprovider \
  tests/e2e/test_flow_feature_boundary.py \
  tests/e2e/test_demo_lab_scripts.py \
  tests/e2e/test_demo_topology.py \
  tests/e2e/test_runtime_token_refresh.py \
  tests/e2e/test_smoke_freshness.py --tb=short
```

Control-plane test environment was `APP_ENV=test`, `REQUIRE_EMAIL_VERIFICATION=false`, and both DB URLs `postgresql+asyncpg://audit_user@127.0.0.1:55439/intriqo_audit`. ML integration used the same explicit engine-binary path shown above. The database must be disposable when reproducing these tests.

### Failures and their interpretation

1. `tests/integration/test_agent_task_claims.py::test_override_audit_failure_rolls_back_status_mutation` fails because injected `RuntimeError('audit store unavailable')` propagates through `ASGITransport` before the expected HTTP-500 assertion.
2. `tests/integration/test_agent_task_claims.py::test_override_audit_failure_rolls_back_finding_mutation` fails for the same reason.
3. `tests/integration/test_soc_workflow.py::test_automatic_dispatch_failure_rolls_back_event_and_incident` propagates injected `RuntimeError('simulated task persistence failure')` before expected HTTP-500/rollback assertions.

The fixture constructs `ASGITransport(app=app)` with default exception propagation. These failures do **not** prove rollback failed; the rollback assertions were not reached. They also do **not** establish rollback success. The tests were left unchanged. [DB fixtures], [claim tests], [SOC tests]

4. `ml/tests/unit/test_ml_worker.py::test_malformed_inference_and_minimal_event` expects an exact event-key set without `description`; `_event_payload` now includes `description` from the post-hoc classifier. This is a reproduced test/implementation mismatch. The existing event JSON Schema permits a description, but that alone does not resolve the test's intended worker contract. [ML worker], [ML worker tests]

ML tests also emitted estimator-version warnings: locked estimators were serialized with scikit-learn 1.9.1 and loaded with 1.9.0. Hash success is not runtime-version equivalence. Other observed warnings concern Pytest async fixture-loop defaults, an intentionally malformed Pydantic model serializer, and deprecated JWT datetime handling. No assertion was weakened and no failing test was hidden.

### Additional audit probes

Separate from the existing test counts, direct probes reproduced:

- Acceptance of an invalid task priority by the request model.
- Same-reference/different-hash deduplication retaining one record and reporting zero conflicts.
- A conflict between distinct-event severity values.
- Incident normalization failure at 129 linked IDs.
- `Tool.execute(None)` raising `AttributeError` outside its protective try block.
- A 201 finding submission with event/incident references outside the claimed task and caller-selected CRITICAL severity.
- Failure to reparse a persisted evidence record through the strict evidence model after server augmentation.
- A 200 global event-list response for an ordinary AGENT identity.

The API probes used the same isolated database, fresh synthetic audit records and locally minted test identities. They did not touch the user's running system.

### Coverage and unverified boundaries

Control Plane fixtures create a fresh engine/session per test and use real PostgreSQL; the standard HTTP fixture shares a session without production commit behavior, while the isolated-client fixture provides separate sessions and commits for races. Tests cover claim races, stale-token fencing, submitter uniqueness, public-registration role escalation prevention, trusted-ingestion role/name separation and SOC transitions. Migration upgrades and production database privileges remain untested by that setup. [DB fixtures], [claim tests], [SOC tests]

Agent tests primarily validate in-memory/fake HTTP behavior. Contract tests in `test_contracts.py` assert agent-model shape and round trips, rather than validating every producer against canonical JSON Schemas. Flow tests provide stronger C++→Python boundary validation. Frontend tests cover helpers/API behavior but do not establish route-level UI rendering, accessibility or production authorization correctness.

Not executed: live packet-capture/network-namespace scenarios, full runtime-stack takeover, the root real-process vertical slice/ML API integration suite, fresh Docker image builds, migration-chain upgrade/downgrade, ASan/TSan reruns, load/soak beyond the existing short CTest harness, coverage measurement, dependency vulnerability scanning, remote provider calls, and browser visual QA. These are explicit limits, not passing checks.

The report supports beginning Phase 1, but the present baseline is **not fully green** and the agentic response boundary is **not production-ready**. The existing investigator should remain the deterministic reference implementation while its surrounding contracts and authority checks are hardened.

[API app]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/app.py
[API router]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/router.py
[event service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/event_service.py:44
[task service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/agent_task_service.py
[correlation service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/correlation_service.py:66
[incident service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/incident_service.py
[audit service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/services/audit_service.py
[task repository]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/repositories/agent_tasks.py:70
[DB session]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/db/session.py:76
[task model]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/db/models/agent_task.py
[finding model]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/db/models/finding.py
[audit model]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/db/models/audit_log.py
[migrations]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/alembic/versions
[auth dependencies]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/auth/dependencies.py:32
[auth service]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/auth/service.py
[JWT]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/auth/tokens.py
[passwords]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/auth/passwords.py
[rate limiter]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/auth/rate_limit.py
[settings]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/config/__init__.py
[auth schemas]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/auth.py
[event schemas]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/events.py
[task schemas]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/agent_tasks.py
[finding schemas]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/findings.py
[incident schemas]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/schemas/incidents.py
[task routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/agent_tasks.py
[event routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/events.py
[incident routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/incidents.py
[finding routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/findings.py
[audit routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/audit.py
[auth routes]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/api/v1/auth.py
[policy placeholder]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/policy/policy_engine.py
[engine adapter]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/src/intriqo/engine_client/adapter.py
[investigator]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/investigation/agent.py
[evidence helpers]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/investigation/evidence.py
[evidence model]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/state/evidence.py
[agent task]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/state/task.py
[agent result]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/state/result.py
[agent event]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/contracts/security_event.py
[agent entry]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/main.py
[orchestrator]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/orchestrator.py
[registry]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/orchestrator/registry.py
[agent base]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/core/agent.py
[agent client]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/control_plane/client.py
[tool base]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/tools/base.py:90
[CP tools]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/src/intriqo_agents/tools/control_plane.py
[engine targets]: /run/media/rayan/Workspace/01_Projects/intriqo/engine/CMakeLists.txt
[engine pipeline]: /run/media/rayan/Workspace/01_Projects/intriqo/engine/src/pipeline/pipeline_impl.cpp
[engine sink]: /run/media/rayan/Workspace/01_Projects/intriqo/engine/src/transport/event_sink.cpp:102
[queued sink]: /run/media/rayan/Workspace/01_Projects/intriqo/engine/src/transport/queued_event_sink.cpp
[flow v1]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/flow_features.py
[flow v2]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/flow_features_v2.py
[ML worker]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/ml_worker.py
[ML inference]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/inference_v2.py
[ML transport]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/ml_transport.py
[ML classifier]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/src/intriqo_ml/attack_classifier.py
[ML experiment]: /run/media/rayan/Workspace/01_Projects/intriqo/docs/ml-isolation-forest-v2.md
[dashboard routes]: /run/media/rayan/Workspace/01_Projects/intriqo/frontend/dashboard/src/app/App.tsx
[UI types]: /run/media/rayan/Workspace/01_Projects/intriqo/frontend/dashboard/src/types/api.ts
[UI queries]: /run/media/rayan/Workspace/01_Projects/intriqo/frontend/dashboard/src/hooks/useApi.ts
[WebSocket client]: /run/media/rayan/Workspace/01_Projects/intriqo/frontend/dashboard/src/services/websocket.ts
[runtime scripts]: /run/media/rayan/Workspace/01_Projects/intriqo/scripts/intriqo-runtime.sh
[Compose]: /run/media/rayan/Workspace/01_Projects/intriqo/docker-compose.yml
[agent Dockerfile]: /run/media/rayan/Workspace/01_Projects/intriqo/infrastructure/docker/Dockerfile.agents
[CP Dockerfile]: /run/media/rayan/Workspace/01_Projects/intriqo/infrastructure/docker/Dockerfile.control-plane
[engine Dockerfile]: /run/media/rayan/Workspace/01_Projects/intriqo/infrastructure/docker/Dockerfile.engine
[CI]: /run/media/rayan/Workspace/01_Projects/intriqo/.github/workflows/ci.yml
[Python CI]: /run/media/rayan/Workspace/01_Projects/intriqo/.github/workflows/python.yml
[C++ CI]: /run/media/rayan/Workspace/01_Projects/intriqo/.github/workflows/cpp.yml
[frontend CI]: /run/media/rayan/Workspace/01_Projects/intriqo/.github/workflows/frontend.yml
[security CI]: /run/media/rayan/Workspace/01_Projects/intriqo/.github/workflows/security.yml
[legacy agent README]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/README.md
[static OpenAPI]: /run/media/rayan/Workspace/01_Projects/intriqo/docs/api/openapi.yaml
[contract README]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/README.md
[event JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/events/security_event_v1.json
[task JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/agents/agent_task_v1.json
[result JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/agents/agent_result_v1.json
[evidence JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/agents/investigation_evidence_v1.json
[action JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/actions/action_request_v1.json
[decision JSON Schema]: /run/media/rayan/Workspace/01_Projects/intriqo/contracts/actions/policy_decision_v1.json
[DB fixtures]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/tests/conftest.py
[claim tests]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/tests/integration/test_agent_task_claims.py
[SOC tests]: /run/media/rayan/Workspace/01_Projects/intriqo/control-plane/tests/integration/test_soc_workflow.py
[agent boundary tests]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/tests/unit/test_control_plane_client.py
[agent evidence tests]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/tests/unit/test_evidence.py
[agent runner tests]: /run/media/rayan/Workspace/01_Projects/intriqo/agents/tests/unit/test_main.py
[ML worker tests]: /run/media/rayan/Workspace/01_Projects/intriqo/ml/tests/unit/test_ml_worker.py:138
