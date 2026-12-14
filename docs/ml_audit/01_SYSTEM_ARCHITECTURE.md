# Verified system architecture

Audit date: 2026-12-14 (Asia/Kolkata). Commit: `c488c2979a9677c6d1159c4d176f756d86878bb8`. Initial tracked working tree: clean.

## Runtime graph

```mermaid
flowchart TD
  NIC[Live NIC / operator-provided TAP or SPAN] --> LC[LiveCaptureSource / libpcap]
  PC[Classic PCAP] --> PR[PcapReplaySource]
  SY[SyntheticCaptureSource] --> ENG[EngineImpl receive_packet]
  LC --> ENG
  PR --> ENG
  ENG --> PAR[IPv4Parser]
  PAR --> PIPE[PipelineImpl / FlowTable]
  PIPE --> REG[DetectorRegistry]
  REG --> SC[TCP scan / UDP scan / optional SYN flood]
  SC --> EV[SecurityEvent JSON]
  EV --> ES[File or HTTP sink / optional bounded event queue]
  ES --> FILE[JSONL event spool]
  FILE --> SP[Python spool delivery]
  SP --> API[FastAPI authenticated REST]
  ES --> API
  PIPE -->|retirement only| FS[Bounded file feature sink]
  FS --> FF[flow_features.v1 or v2 JSONL]
  FF -->|v2 only| ML[Separate ML worker / pinned Isolation Forest]
  ML --> LED[SQLite reservation ledger]
  ML --> MO[ML_ANOMALY JSONL]
  ML -->|optional authenticated POST| API
  API --> DB[(PostgreSQL / JSONB)]
  API -->|rule events only| INC[Incident correlation / automatic investigation]
  UI[React dashboard] -->|analyst ML promotion| API
  UI <-->|REST polling| API
  INC --> WF[Persisted four-stage workflow]
  WF <-->|leases / findings / HTTP| AG[Investigation / TI / Correlation / Response workers]
  AG --> RE[Optional shared reasoning]
  RE --> LLM[OpenAI or Ollama]
  AG --> PROP[Evidence-bound response proposals]
  PROP --> POL[Deterministic policy service]
  POL --> APR[Human review records]
  POL --> DENY[No operational executor capabilities]
```

Entry points: `engine/tools/engine_main.cpp:583` constructs sources, registry, pipeline and sinks; `control-plane/src/intriqo/api/app.py:63` builds FastAPI; `agents/src/intriqo_agents/orchestrator/main.py:81,174` runs claimed tasks/polling; `ml/src/intriqo_ml/ml_worker.py:769` defines CLI; `frontend/dashboard/src/main.tsx` mounts the application. `scripts/start-intriqo.sh:89–129` launches host processes. These are separate processes, not one embedded ML engine.

## Repository and dependencies

`engine/`: C++ headers, sources, CLI, synthetic fixtures, unit/integration tests and benchmark tools. C++20, CMake >=3.24, Threads; libpcap optional for live capture. Offline classic-PCAP decoding remains available without libpcap (`engine/CMakeLists.txt`). `engine/src/engine_stub.cpp` is not in the active library source list.

`control-plane/`: Python >=3.10 declaration, FastAPI >=0.110, Uvicorn >=0.29, SQLAlchemy >=2, Alembic >=1.13, asyncpg >=0.29, Pydantic >=2, python-jose, bcrypt; runtime and lock specifications also exist. Actual use of `asyncio.timeout` in `api/app.py:28` requires Python 3.11+, so the declared 3.10 floor is not sufficient for that path.

`agents/`: Python >=3.10, httpx >=0.27, Pydantic >=2.7,<3; no LangChain/vector database dependency is required by the active implementation. `ml/`: NumPy, pandas, pyarrow, sklearn, joblib, matplotlib, httpx and Pydantic; optional torch/ONNX dependencies do not constitute LSTM implementation. Runtime specifies sklearn==1.9.1; saved metadata records Python 3.14.4, NumPy 2.5.3, joblib 1.6.0. These are repository declarations/receipts, not installed-environment verification.

`frontend/dashboard/`: React ^18.3.1, TypeScript ^5.4.5, Vite ^5.2.12, react-router-dom ^6.23.1, Vitest ^1.6.0, graph/visual libraries. Dependency ranges and lockfile differ in purpose; see the evidence index dependency inventory for exact declarations.

`contracts/`: versioned feature/event/agent/action JSON schemas. `security-lab/`: explicitly operated lab and controlled-capture generators; no lab was run. `scripts/`: development, deployment, lifecycle, benchmark, lab and validation entry points. `docs/archive/`: legacy Java build/container material, not the current runtime. `datasets/` and `pcaps/` top-level directories are documentation/placeholders; meaningful local ML receipts reside under `ml/artifacts/`.

## Deployment

Root Compose defines postgres:16-alpine, redis:7-alpine, pgAdmin, and optional Prometheus/Grafana on `intriqo-network`, with named database/admin/Grafana volumes. Local launcher starts PostgreSQL and host application processes. Redis is not a verified runtime dependency. A plain unqualified `docker compose up` also starts Redis/pgAdmin because they lack optional profiles; several optional service ports bind beyond loopback. Root postgres binds loopback. Treat these as development definitions, not an approved production topology.

Systemd packaging has separate API, agent workers, engine, spool, renewal, proxy and backup units. `infrastructure/systemd/intriqo-engine.service` actually hardcodes `--synthetic --sink file`; changing a mode variable alone does not change its ExecStart. Network capture privileges require a reviewed unit configuration. The engine Dockerfile builds but its final image copies no executable and starts `/bin/bash`: **placeholder runtime image**. Agents Dockerfile installs the project before copying source: package inclusion/entry-point operation needs verification. No claim that these images build or work was made.

Nginx configuration, PostgreSQL runtime-role SQL, backup/restore/upgrade scripts exist. Database and filesystem state is intentionally not inspected via running services. No verified Kubernetes, Kafka, Redis task broker or vector retrieval service is in the traced Core path.

## Configuration and security boundaries

Use `.env.example` and `control-plane/src/intriqo/config/__init__.py` for settings, not real `.env` secrets. Required domains include database URL/transport/CA; JWT signing and service identities; trusted hosts/CORS; ingestion actor allowlists; workflow settings; engine interface/mode/sink/timeouts; ML enabled flag, artifact/input/output/ledger paths; optional reasoning/TI configuration. Startup scripts parse KEY=VALUE rather than source shell code (`scripts/intriqo-runtime.sh:45–74`). Production API enforces security contract/readiness (`api/app.py:36–53`), database identity revocation, bounded admission and host restrictions. DB session commits/rolls back per request (`db/session.py:78–87`).

## Control plane

REST groups under `/api/v1`: auth registration/login/email verification/recovery/me; event POST/list/detail; incident create/list/detail/PATCH; agent task create/list/detail/claim/PATCH/correlation-context/response-context; findings submit/list/detail; audit list; workflow list/detail/cancel; policy version/activation/evaluation/decision/approval/review/finding-decision endpoints. `/live`, `/health`, `/ready` distinguish liveness and dependency checks. Exact method/path inventory is appended in report 09.

JWT bearer dependencies support ADMIN, ANALYST, AGENT, with claim limited to AGENT and production DB identity/auth_version/scope checks (`auth/dependencies.py:36–104`). Password hashing and recovery live in `auth/passwords.py`, `auth/service.py`, `auth/tokens.py`. Public signup is not authority to act as an ingestion service.

ORM entities: users, auth tokens, events, incidents and links, tasks, findings, audit logs, workflow/stages/transitions, policy versions/state/decisions/approvals. Alembic 0001–0011 includes account recovery, traceability, claims, uniqueness, append-only audit, policy, workflow and identity revocation. `SecurityEvent.raw_payload` stores ML details as JSONB; no dedicated model registry/prediction table. Event dedup is event-ID based, with nested transaction handling (`services/event_service.py:45–90`). Correlation keys use event type + directional endpoints and a five-minute event-time window; only PORT_SCAN/UDP_SCAN/SYN_FLOOD auto-correlate (`correlation_service.py:21–80`). Incident transitions are checked by `incident_service`; findings must match claimed task/event/incident and evidence provenance. Task claims use atomic SQL conditions, expirations and separate claim tokens (`repositories/agent_tasks.py:65–125`).

Audit mutation is blocked by ALWAYS triggers, not cryptographic tamper proof; DB owners can remove protection (`alembic/versions/0008_audit_append_only.py:1–44`). Production role separation matters.

## Agents, policy and UI

Four registered specialist implementations are routed by typed capabilities. Persisted Investigation fetches actual task/event/incident/related events and validates hashes, gaps and contradictions (`investigation/agent.py:112–230`). Local/demo construction supplies mock network/host/history tools (`:100–106`); this is distinct from persisted evidence. Threat intelligence uses bounded local, hash-verified feeds, not an implemented remote live threat-intelligence service (`threat_intel/runtime.py:26–62`). Correlation builds evidence graphs/timelines via bounded tools. Response builds reviewable deterministic proposals and returns INCONCLUSIVE, without execution (`response/agent.py:49–150`). Shared reasoning can enrich via OpenAI/Ollama, with bounded context, structured output, proposal validation, retry/circuit breaker and credential redaction (`reasoning/engine.py:124–306`). LLM output cannot grant capability. There is no verified persistent vector-memory/retrieval subsystem; persisted evidence and findings provide context.

Policy action catalogue includes review/notification and containment proposals; server constructs trusted facts, requires identity/source/target/evidence/incident/policy validity, checks TTL, conflicts, risk, corroboration, scope and approval. Unknown/error paths DENY. `policy/engine.py:16` has zero execution capabilities, used by `policy_service.py:353`. Legacy `policy/policy_engine.py:36–38` always denies. Review records bind request, policy and context hashes, roles and expiry; approval does not provide an executor.

Dashboard routes include landing/auth/recovery, dashboard, events/detail, incidents/detail, agents/tasks/detail, findings/detail, audit, settings and health. API client and polling are active; a websocket helper is present but not a traced server push path. Findings have evidence/provenance and policy controls (`SpecialistWorkflow.tsx`); approval review is contextual rather than proof of a global operational approval queue. ML anomaly details show score, threshold, version/hash, flow/engine IDs and heuristic label/confidence. There is no implemented calibrated-probability, ensemble disagreement or SHAP view. Landing diagrams/animations describe the product and are not implementation evidence.

## Additional control-plane and action details

Incident progression is OPEN → INVESTIGATING → CONTAINED → RESOLVED → CLOSED; FALSE_POSITIVE can terminate the first three states (`services/incident_service.py:35–55`). Agent visibility is task/lease scoped by `auth/agent_scope.py:25–91`, beyond role checking. Server finding validation and DB scope trigger constrain event/incident references. Workflow order is Investigation → Threat Intel → Correlation → Response, with stored prerequisites, retry limits and cancellation on closed incidents.

Action request v2 catalogue: REVIEW_INCIDENT, PRESERVE_EVIDENCE, INCREASE_MONITORING, NOTIFY_ANALYST, BLOCK_IP, RESTRICT_CONNECTION, TEMPORARY_NETWORK_RULE, RATE_LIMIT_SOURCE, ISOLATE_HOST, INVESTIGATE_ENDPOINT, REVIEW_CREDENTIALS, ESCALATE_SEVERITY, WATCHLIST_INDICATOR, ADDITIONAL_LOGGING (`contracts/actions/action_request_v2.json:70–86`). All remain proposals because operational capabilities are empty. Human review rejects stale/changed context and requires independently authenticated reviewer role; no execution endpoint was established.

The legacy `frontend/dashboard/src/services/api.ts:12` calls `/api/v1/health`, whereas active API health is `/health`; active dashboard uses the separate `src/api/` client. Treat this as duplicate/legacy helper inconsistency, not proof that current health UI fails.
