# INTRIQO Phase 8.0 — pre-deployment readiness audit

Audit date: **4 December 2026 (Asia/Kolkata)**. Repository:
`/run/media/rayan/Workspace/01_Projects/intriqo`.
Revision: **`a577d8eabcaaeb66e176546034de96911e5bd048`**.

## 1. Executive decision

**Do not install the current development launcher unchanged beside the existing
Dell application.** The detection/investigation/decision-support components work,
but the repository does not yet provide a complete, isolated, supervised,
reproducible production deployment. There is no automatic security execution.

| Use | Decision | Conditions / acceptance gate |
|---|---|---|
| A. Local development | **GO** for an isolated development environment | Existing dependencies, explicit disposable DB, private ports and reviewed local settings; does not authorize shared-server deployment |
| B. Controlled isolated demonstration | **CONDITIONAL GO** | PCAP/synthetic demonstration can use verified components; real-wire demonstration additionally requires capture privilege/interface/visibility acceptance. Explicit analyst specialist steps must be disclosed. Pin ML runtime or disable experimental ML. |
| C. Continuous operation alongside existing Dell application | **NO-GO** | Target not inspected; service packaging, identities, token renewal, supervision, retention, restart behavior, capacity and collision checks are incomplete |
| D. Public internet-facing production | **NO-GO** | All C blockers plus startup-secret enforcement, enrollment/access policy, transport/proxy hardening, request admission limits and independent deployment security qualification |

The smallest safe next step is a private deployment package and acceptance run,
not another agent or a response executor. Phase 8.1 is recommended, **not started**.
The supplied Dell i7-3770/14 GB/Radeon HD 7570/Gigabit specifications describe
hardware, not measured free resources. No target-server login was attempted.

Key verified findings:

- Actual C++ HTTP ingestion creates an incident and an INVESTIGATION task. A real
  poller completes investigation. TI, Correlation and Response need explicit
  tasks; their successful execution in integration tests does not establish an
  automatic production chain.
- A disposable real HTTP/process run used four different worker subjects and a
  non-owner API database login. It produced four findings, five DENY decisions
  and 37 audit rows before browser sign-in. API/worker restart preserved findings.
- Fresh builds support offline parsing and optionally Linux libpcap. This host's
  default configure silently fell back to offline-only because headers were absent.
  Temporary extracted headers enabled a second build. Live capture then failed
  explicitly for missing `CAP_NET_RAW`; live traffic remains unverified.
- The Docker engine runtime contains no engine binary. Python Dockerfiles install
  before copying source/README and have no later installation or `PYTHONPATH`.
  The agent image starts demo mode. Compose defines infrastructure, not the app.
- Direct `Settings(app_env='production', _env_file=None)` accepts the placeholder
  JWT signing secret. The launcher guard does not protect direct Uvicorn/image startup.
- The API DB driver forces TLS off. The C++ sink uses HTTP only, has no persistent
  retry spool, and sink failure stops capture. Do not expose either boundary publicly.
- Remote Ollama LAN addresses are rejected by the loopback-only provider policy.
  An operator-managed SSH local forward is compatible in principle, but untested.
- Browser QA was available this time: real sign-in, route protection, specialist
  findings, DENY history, audit navigation and sign-out worked. Stale Agents and
  landing-page claims remain; this audit did not fix them.

## 2. Evidence, baseline and scope

`git status --short` was empty at entry. Phase 7 is committed; the 14-file change
from its earlier base is now history. Application code, tests, dependencies,
Dockerfiles, migrations and existing application data remain unchanged.

Reviewed reports: Phase 0 codebase audit; 0.5 security hardening; 1 foundation;
2 shared reasoning; 3 threat intelligence; 4 correlation; 5 response; 6 policy;
7 integration. Reviewed actual capture/parser/flow/detector/sink code, CLI/builds,
API/config/auth/DB/migrations, event dispatch, worker runner/orchestrator/scoping,
reasoning providers, TI/ML/policy implementations, dashboard routes/API and
packaging/launcher/CI. Historical statements about absent later-phase features
are not current evidence. Current behavior below takes precedence.

Evidence terminology:

- **Executed:** observed in this audit, with logs under `/tmp/intriqo-phase8-audit`.
- **Source-verified:** inspected implementation; not a claim of deployed behavior.
- **Historical:** prior reports or committed model evaluation; not freshly rerun accuracy.
- **Proposed:** operator acceptance/configuration work, not installed here.
- **Not verified:** unavailable target, privileges, environment or deliberately unrun scope.

Temporary PostgreSQL 18 ran at `127.0.0.1:55443` with its socket/data under the
audit temp directory. Separate databases were used for tests, process validation
and restore. It uses local test trust authentication only; this is **not** a
production authentication recommendation. API/UI ports were 58081/58082, bound
only to loopback. Runtime signing keys were generated in memory. No existing
`.env` secrets were printed, no Docker stack was started, and no target services
were changed. Retained sanitized measurements: [measurements](evaluation/phase8/measurements.json).

## 3. Deployment inventory

Paths are repository-relative. Grouped rows enumerate files with the same purpose
and readiness limitation. No inspected path is assumed production-ready merely
because it exists.

| Paths | Purpose / implementation | Suitability and missing requirements |
|---|---|---|
| `docker-compose.yml` | PostgreSQL 16, Redis, pgAdmin, optional observability | Development only. No API/engine/agent/ML/UI services. Fixed names/network, fixed host DB port 5432, default credentials. Bare `up` also starts Redis and pgAdmin with all-interface published ports; do not use on Dell unchanged. |
| `infrastructure/docker/Dockerfile.engine` | C++ builder, Ubuntu runtime | NOT READY: runtime copies no executable and runs Bash; root default; no narrow capture capability configuration. |
| `infrastructure/docker/Dockerfile.control-plane` | Python image with Uvicorn command | NOT READY packaging: installs only pyproject before copying source; README absent at install; source not installed afterward. No migration assets, non-root USER, health/resource configuration. Image build not executed. |
| `infrastructure/docker/Dockerfile.agents` | Python agent image | Same packaging defects; no `--poll`, default runs mock demo; no per-specialist identities, resources or filesystem boundaries. |
| `infrastructure/docker/Dockerfile.frontend` | Node build to stock nginx | Build command exists; `npm ci || npm install` weakens lockfile guarantee. No API reverse proxy, SPA fallback, private TLS or security-header config. No immutable base digest. |
| `.env.example` | Host runtime example | Useful inventory, not secret provisioning. Policy hook true; specialist enrollments empty. Requires separate production values and token lifecycle. Local `.env` files exist but are untracked; their contents were not disclosed. |
| `scripts/start-intriqo.sh`, `scripts/intriqo-runtime.sh` | Host-process startup, token bootstrap, PID/log handling | Development launcher: always starts Compose postgres and runs migrations; one agent poller, Vite dev server, same OS account, no sustained supervisor/resource quotas. Production-mode bootstrap requires supplied service tokens; it does not renew running engine tokens. |
| `scripts/stop-intriqo.sh`, `scripts/status-intriqo.sh`, `scripts/logs-intriqo.sh`, `scripts/smoke-intriqo.sh` | Local lifecycle and smoke inspection | Useful local tools; fixed stack ownership assumptions. Stop may stop postgres unless told otherwise; must not target an existing application's service. |
| `scripts/reset-intriqo.sh` | Destructive local reset | Never an operational recovery/backup tool. Do not run on a shared production host. |
| `scripts/run-agent.py` | Allowlisted worker environment and existing Python runner | Removes DB/signing/ingester secrets from child env; same UID/filesystem/network remain. Four-role deployment must provision four subjects/processes. |
| `scripts/start-demo.sh`, `scripts/dev/{setup,start-dev,stop-dev}.sh` | Development wrappers/setup | Developer convenience; no production supervision or isolation. |
| `scripts/lab/{setup,up,down,status,reset,replay-pcap,port-scan,udp-port-scan,syn-flood,generate-traffic}.sh` | Existing lab/traffic operations | Authorized isolated lab only. Not run against Dell or public targets. Reset/topology scripts can mutate networking. |
| `scripts/lab/{intriqo-demo,demo-profile,setup-intriqo-demo,up-intriqo-demo,down-intriqo-demo,status-intriqo-demo,reset-intriqo-demo,generate-demo-traffic}.sh` | Controlled demo namespace/topology wrappers | Require separate lab network ownership and review; not a shared-host installer. |
| `security-lab/docker-compose.yml`, `security-lab/setup.sh`, `security-lab/scenarios/*.sh`, `security-lab/controlled_v2/run_isolated.sh` | Attack/benign lab and data-generation configuration | Testing assets, not management-plane production services. No intrusive scenario executed here. |
| `security-lab/docker/{attacker,victim,monitor}/Dockerfile`, victim `entrypoint.sh`, monitor `monitor.sh` | Lab-only containers | Never deploy these privileged/traffic-generation roles alongside the existing app without an isolated lab plan. |
| `CMakeLists.txt`, `engine/CMakeLists.txt`, `engine/cmake/*`, `Makefile` | C++20 build/test and developer orchestration | Fresh release builds succeeded. PCAP option ON is not a guarantee of linked PCAP; configure permits fallback. Builds fetch GoogleTest; toolchain/dependency pinning remains a deployment task. |
| `{control-plane,agents,ml}/pyproject.toml` | Python packaging and broad version constraints | No tracked Python dependency lockfile; mixed interpreter/library versions affect reproducibility. ML inference extra is not separated from larger analysis dependencies. |
| `frontend/dashboard/package.json`, `package-lock.json`, `vite.config.ts` | Locked JS dependencies and frontend build | Current installed dependencies passed tests/build. Clean-room `npm ci` not rerun; sourcemaps enabled; Vite proxy is development-only. |
| `control-plane/alembic.ini`, `alembic/env.py`, revisions `0001`–`0009` | Ordered actual schema migration chain | Executed on disposable DB; production owner/runtime separation and existing-revision checks required. |
| `infrastructure/postgres/runtime-role.sql` | NOLOGIN privilege group, explicit DML grants | Executed on disposable runtime DB; provision separate LOGIN, never ownership/superuser membership. Run after 0009. |
| `infrastructure/postgres/{migrations,seed}/.gitkeep`, `infrastructure/compose/.gitkeep` | Placeholder folders | Do not mistake Compose's mounted init directory for the real Alembic chain. |
| `control-plane/config/security-policy.example.json` | Declarative example | Not loaded/activated automatically; operator must review validity dates, scope and publish with live ADMIN. |
| `agents/config/reasoning.example.json` | Explicit opt-in model/profile example | All models/profiles disabled; no remote endpoint authorization or model installation implied. |
| `agents/src/intriqo_agents/threat_intel/{runtime,sources,analysis}.py` | Local feed configuration, SHA pinning and small ATT&CK catalogue | No curated operational reputation feed or external HTTP provider supplied. |
| `ml/artifacts/models/controlled-v2/isolation-forest-v2/*` | Joblib model, schema, thresholds, manifests, locks, evaluation | Available (~572 KiB whole directory); experimental tiny corpus, runtime mismatch observed. Trusted read-only artifacts required. |
| `ml/artifacts/models/cicids2017/*` | Baseline/experiment assets and statuses | Not proof that an external dataset or production-validated native-v2 classifier is installed. |
| `infrastructure/pgadmin/servers.json` | Local database UI registration | Development management convenience; no reason to expose it for the demo. |
| `infrastructure/{redis/config,kafka/config,kafka/topics,observability/prometheus,observability/grafana}/.gitkeep` | Scaffolding | No working metrics pipeline or Kafka runtime integration established. Omit these services. |
| `.github/workflows/{ci,cpp,python,frontend,security}.yml` | CI definitions | Not deployed here. CP job lacks explicit disposable PG URL; tests can skip. Frontend test/typecheck/lint and dependency audits mask failures with `|| true`. Agent dev extras omit Ruff/Mypy invoked by CI. C++ workflow configures `-S engine`, bypassing root sanitizer options. |
| `docs/architecture/deployment-architecture.md`, `docs/runtime-recovery.md`, README and Phase reports | Design and operations guidance | Mixed historical/planned/current claims; not executable production configuration. Recovery guide is explicitly local. |
| `docs/archive/java-dockerfiles/*`, `docs/archive/phase3-java-integration/*` | Historical Java artifacts | Not current deployment inputs. |
| systemd, reverse proxy, backup/restore automation | No tracked deployable service units, production proxy config or backup scripts found | Must supply supervised services, private ingress, retention, backup schedule and restore drill. Temporary audit probes do not fill this gap. |

## 4. Live capture and traffic visibility

Source: `engine/src/capture/live_source.cpp`, `capture_internal.hpp`,
`engine/src/packet/parser.cpp`, `engine/src/flow/flow_table.cpp`,
`engine/src/runtime/engine_impl.cpp`, `engine/tools/engine_main.cpp`.

| Check | Verified behavior / operational implication |
|---|---|
| Release support | Linux live source compiled only with `INTRIQO_HAS_PCAP`. CMake defaults PCAP ON but succeeds without it. Deployment must assert enabled configure output and linked library. |
| Library | Default fresh build was offline-only. Second fresh build used extracted Ubuntu libpcap 1.10.6 development headers and existing runtime library; `ldd` confirms linkage. No system package install. |
| Interface | Explicit `--interface IFACE`; optional BPF `--filter`, snaplen, buffer, timeout, immediate mode and `--no-promiscuous`. Default snaplen 65535, buffer 16 MiB, timeout 100 ms. |
| Permissions | No intrinsic requirement to run the whole stack as root. Unprivileged loopback probe failed at packet socket creation, exit 1, with explicit capability error. |
| Directions | No inbound-only pcap direction selection; receives what selected device supplies, then canonical bidirectional flow key and directional handshake counters. Asymmetric observation reduces correctness. |
| Protocols | IPv4 parser handles TCP/UDP/ICMP; IPv6 not parsed. TI's IPv6 indicator normalization is unrelated to capture support. No VLAN decapsulation, fragment reassembly or tunnel payload parser was found in the IPv4 parser; do not claim support. Fragment flags are not comprehensively validated before L4 interpretation: evasion/false-classification qualification remains necessary. |
| Datalinks | Capture normalizes supported Ethernet/raw/cooked framing; unsupported datalinks fail explicitly. Ethernet parser requires IPv4 EtherType. Device/driver/link type must be tested on Dell. |
| Drops | `pcap_stats` receive/drop/interface-drop counters with availability/error flags; zero is not proof of hardware-counter support or zero loss. Samples and shutdown metrics are not a deployed alerting backend. |
| Bounds | Flow table default 100,000 entries, idle expiry 60 s, oldest-flow eviction; detector limits below. Counts bounded, but this does not impose total process or disk quota. Active traffic can keep a flow alive; no universal absolute lifetime is established. |
| Idle/stop | Nonblocking pcap + poll/eventfd, idle callbacks, SIGINT/SIGTERM stop, flow flush and sink draining implemented. Abrupt kill cannot flush in-memory events. No automatic host service restart is installed. |
| Delivery | Default CLI file sink; HTTP must be explicitly selected. HTTP sink uses 3 s deadline after DNS, treats only 2xx as success; DNS lookup itself precedes deadline. No TLS, persistent spool or duplicate-409 reconciliation. |
| Queue | Default event queue capacity 0 means synchronous delivery. Optional bounded in-memory queue rejects overflow; failed sink is observable and stops capture. Queue is not durable replay protection. |
| API outage | Events can be lost, acknowledged-status loss is ambiguous, queued unsent data does not survive process death. Restart does not reconstruct missed packets. File sink alone does not ingest events into API. |

Recommended boundary: dedicated host capture service under a dedicated UID, with
only the required packet-socket capability, configured interface/BPF and bounded
writable spool/log directories. Start with `CAP_NET_RAW` and non-promiscuous mode;
verify device-specific needs before considering `CAP_NET_ADMIN`. Never grant
blanket privileged mode or Docker socket access to API/ML/agents. Linux packet
sockets require `CAP_NET_RAW` in the governing network namespace; this is a
capability with packet-transmission risk, not a read-only permission.
[Linux packet socket reference](https://man7.org/linux/man-pages/man7/packet.7.html).

A bridge-network container sees its own namespace traffic; it does not gain host
NIC visibility. Host networking gives the engine host interfaces but reduces
network isolation; keep it engine-only if chosen. A dedicated host capture unit
is simpler to review here. Avoid running all services with host networking.

On switched Ethernet the Dell sees its own inbound/outbound packets, relevant
broadcast/multicast and explicitly mirrored/TAP traffic. Promiscuous mode cannot
make a switch forward other hosts' unicast. Capturing a host bridge/veth can expose
container traffic at that location, with NAT changing addresses before/after the
hook; duplicate observations across interfaces must be assessed. A physical NIC
may show only encrypted tunnel envelopes while the authorized tunnel interface
shows inner packets. TLS/HTTPS exposes connection metadata, not SQL requests,
credentials or ransomware content. No LAN-wide or decrypted-application visibility
claim is justified. Mirror/TAP setup is an operator prerequisite, not performed.

## 5. Detection capability audit

| Detection | Method, thresholds and evidence | Limits / false positives / validation |
|---|---|---|
| `PORT_SCAN` | Real registered TCP detector; source-keyed fixed 10 s window; at least 10 distinct destination ports and 10 distinct flow attempts. Carries ports/counts/window/threshold evidence. | Counts aggregate by source, not a proof of one attacker or successful access. NAT/shared clients, legitimate discovery and monitoring can trigger. Slow scans/small scans missed. Source cap 4096, retained observations 100,000. CTest and real synthetic/API scenario passed; wire validation unverified. |
| `UDP_SCAN` | Same implemented detector registered with UDP protocol; same configurable scan thresholds. | No application DNS inspection and no confirmed open-port conclusion. Normal UDP fan-out may trigger. Unit/runtime tests cover UDP; not independently exercised on live wire here. |
| `SYN_FLOOD` | Real source/destination/destination-port bucket. Defaults: 10 s window, 100 distinct initial SYN flows, 50/s minimum rate, 50 incomplete, >=0.90 incomplete ratio, >=1 s span; 10 s cooldown, 60 s retained flow expiry; 4096 keys/100,000 identities. | Not an aggregate distributed-DDoS detector. Retransmission identities suppressed; asymmetric capture, packet loss, new connection bursts and low visibility can resemble incompletion. PCAP/integration/handshake tests passed; real-wire thresholds uncalibrated. |
| `ML_ANOMALY` | Optional IsolationForest, locked native v2 nine-feature projection, `-score_samples >= threshold`; emits model/schema hashes and anomaly receipt. | Experimental anomaly, not verified malicious activity. Threshold/data distribution dependent. Software/real inference tests pass with version warning; accuracy not validated for Dell traffic. |
| Post-hoc ML labels | `ml/src/intriqo_ml/attack_classifier.py` feature heuristics add descriptive categories, including traffic-shape interpretations. | Not separate trained or independently validated attack detectors. No basis to market their names as reliable attack coverage. |
| Correlation hypotheses | Bounded shared-entity, temporal and scan-followed-by-observation relationships; one conservative T1046 mapping. | Analyst interpretation after events, not new packet signatures; temporal adjacency is not causality. |
| Brute-force/DNS abuse/SQL injection/ransomware/endpoint compromise | No corresponding implemented packet/application detector in the active registry | Names in designs, ML narrative or enums do not establish support. No credential/HTTP/TLS decryption or endpoint sensor added. |

Thresholds are CLI/environment-controlled in `engine/tools/engine_main.cpp` and
config structs; inspect actual startup summary for deployed values. Tests include
`engine/tests/unit/test_{flow,packet,syn_flood_detector,transport}.cpp` and integration
capture/pipeline/runtime/queued-delivery/feature tests. The synthetic source uses
fixed historical timestamps; its detections are reproducible but not fresh live
observations. Do not hide this when demonstrating evidence-age policy restrictions.

## 6. Automatic workflow assessment

```mermaid
flowchart TD
  Capture[Authorized live capture or offline fixture] --> Detector[C++ deterministic detector]
  Detector -->|HTTP configured and delivery succeeds| API[Authenticated event ingestion]
  API --> Group[Five-minute directional detector incident grouping]
  Group -->|trusted enrolled ingester| Task[Automatic INVESTIGATION task]
  Task --> Poll[Enrolled poller claims task]
  Poll --> Finding[Investigation finding]
  Finding -. analyst explicitly queues .-> TI[THREAT_INTEL task and finding]
  TI -. analyst explicitly queues .-> Cor[CORRELATION task and finding]
  Cor -. analyst explicitly queues .-> Resp[RESPONSE task and proposals]
  Resp --> Policy[Default independent policy evaluation]
  Policy --> Deny[Current unsupported actions DENY]
  Deny --> UI[Dashboard REST reads and manual refresh]
```

`event_service.ingest_event` automatically dispatches only for enrolled/trusted
AGENT ingestion of `PORT_SCAN`, `UDP_SCAN`, `SYN_FLOOD`; the default flag is true.
Event-ID duplicates return 409; investigation idempotency key is
`INVESTIGATION|event:<id>`. Distinct detections can correctly create separate tasks
in one correlated incident. Temporal grouping is bounded event-time logic, not a
complete attack DAG; late/out-of-order events do not guarantee the same grouping
as chronological ingestion. `ML_ANOMALY` needs analyst incident association.

No finding handler automatically creates the next specialist task. Phase 7 tests
explicitly create/claim specialists; they are integration evidence, not runtime
wiring. Dashboard buttons now provide explicit operator task creation. The normal
launcher starts **one poller with all four implementations registered and one JWT**.
Only Investigation is enrolled by default. Other subject allowlists are empty.
Registration confers no server authority; multi-enrolling one subject works but
sacrifices the proposed identity separation.

The ordinary poller lists each registered task type, receives server-filtered
queues, and executes tasks serially. Unavailable workers leave PENDING tasks;
expired claims can be reclaimed. FAILED tasks are not automatically re-run as a
new attempt. A crashed process needs external supervision. Queue enumeration scans
historical pages; sustained queue growth is an operational scaling concern.

Explicit `context.execution.prerequisites` are validated by execution contracts.
`execute_tasks` can enforce ordered successful envelopes within a caller-managed
batch. The normal poll loop calls single-task `execute_task` without those upstream
envelopes; it is not a durable dependency scheduler. Missing prerequisites reject
execution, rather than creating/awaiting the missing tasks. Specialist persisted
context reads independently validate source findings and disclose unavailable
upstream results; an analyst may request a specialist without every predecessor,
which yields limited/inconclusive evidence, not safe permission to act.

Executed process test: four separate scoped subjects/pollers (same host UID for
this temporary test), C++ HTTP event, one automatically completed investigation;
only INVESTIGATION existed before manual follow-up. Explicit TI/Correlation/Response
requests yielded INCONCLUSIVE findings and five DENYs. These are honest supported
outcomes. No extra enrollment or orchestration was installed in the repository.

## 7. API, database and migrations

Source: `control-plane/src/intriqo/{api/app.py,config/__init__.py,db/session.py,
auth/dependencies.py,auth/rate_limit.py}`, migrations and runtime-role SQL.

- Uvicorn is available; launcher uses one process, configurable bind/port and
  optional reload. No production process manager, worker/concurrency budget,
  request-body limit, proxy allowlist/TLS configuration or restart policy is shipped.
  Development HTTP must stay private. Configure reverse-proxy forwarding narrowly;
  never trust arbitrary client-supplied forwarding headers.
- SQLAlchemy pool is 10 + 20 overflow **per API process**, pre-ping enabled. More
  ASGI workers multiply connection demand. Connection args force `ssl=False` and
  strip URL query parameters; a remote DB TLS URL alone will not secure this path.
- CORS defaults to localhost:5173, credentialed, all methods/headers. Set exact
  private dashboard origins; CORS is not authentication or a network firewall.
- HS256 bearer JWTs default to 30 minutes. Startup accepts a built-in secret in
  direct production mode (executed settings probe). No continuous service-token
  renewal is wired into running engine/poller processes. A valid demo ending before
  expiry does not validate unattended operation.
- Ordinary role dependencies trust signed role/subject until expiry. Policy review
  additionally checks live active user/role and excludes enrolled service identities.
  Do not generalize that stronger policy check to all event/task/incident APIs.
  Public analyst signup policy and revocation/refresh need deployment review.
- Auth endpoints have process-local bounded rate limits; there is no general
  ingestion/task/policy admission quota. Event `details` is an unrestricted object
  at the transport schema; bounded agent evidence does not bound the HTTP body.
- Exceptions return generic 500 envelopes and DB rollback; logging can include
  exception diagnostics. `hide_parameters=True` protects SQL parameters, but no
  comprehensive operational-log privacy guarantee or external protected sink exists.
- `/health` checks DB and may return HTTP 200 with `degraded`; `/ready` returns 503
  when DB fails. Neither checks schema head, runtime grants, worker liveness, model
  health, token lifetime, capture readiness or disk headroom. Lifespan logs startup/
  shutdown; a production graceful deadline and explicit pool lifecycle need review.

Migrations are linear:

| Revision | Purpose |
|---|---|
| 0001 | Initial application schema |
| 0002–0004 | Email/account tokens, full name, one-active-token constraint |
| 0005 | Workflow traceability |
| 0006–0007 | Claims, proof tokens and finding/submitter uniqueness |
| 0008 | Audit append-only ALWAYS trigger, finding scope trigger, wider audit identifiers |
| 0009 | Immutable policy versions/decisions, activation state and bound review transitions |

No target revision is known. 0008/0009 are repository migrations, **not proven
pending on Dell**. Fresh upgrade to head and non-owner runtime grants worked in
this audit. The complete test suite includes existing upgrade/downgrade/re-upgrade
and audit/runtime-role protection tests on disposable databases. PostgreSQL 18 was
used; Compose specifies 16. Minimum supported production PostgreSQL version is not
certified by this run; rehearse the actual target version, preferably the declared
16 baseline before claiming compatibility.

0008 downgrade removes protections but retains widened audit IDs; 0009 downgrade
drops policy/history tables. Neither is a lossless production rollback. Prefer
forward repair or restoring an approved backup; export decision/review history
before any destructive downgrade. Restrict migration-owner access.

Use a separate database and a dedicated restricted login within an existing
PostgreSQL instance **if** the operator confirms capacity, version, backups,
connection budget and administrative trust. A separate instance is not inherently
required, but offers resource/upgrade isolation at extra cost. Never share the
existing application's schema, credentials or migration owner. The NOLOGIN group
`intriqo_runtime` is cluster-wide; check its name/privileges before creating it.
Use owner credentials only for reviewed maintenance, then the restricted runtime
login for the API; workers receive no DB credentials.

Backup/restore was executed only on the disposable cluster: custom-format pg_dump,
new restore database, pg_restore `--exit-on-error`, then counts of 4 findings,
5 policy decisions and 38 audit rows (one login audit added after the earlier 37).
This does not validate encrypted off-host storage, target RPO/RTO, roles on a new
cluster or disaster recovery. Schedule backups and retention, protect role/global
metadata separately, and test restore on the deployment version. Custom archives
use pg_restore, with roles/ownership available or deliberately remapped.
[PostgreSQL 16 backup documentation](https://www.postgresql.org/docs/16/backup-dump.html).

## 8. Worker isolation and secrets

`scripts/run-agent.py` allows only the worker API token/URL, heartbeat, approved
reasoning/TI/correlation config and dedicated provider key plus basic runtime vars.
It removes signing keys, DB URLs and ingester/operator tokens from child env.
This is useful hygiene, **not an OS sandbox**. Workers otherwise share UID,
filesystem/process permissions, network routes and installed Python code. In the
normal launcher, engine/ML/API/frontend also inherit broader parent environments;
per-service least-secret inheritance is not universally established.

Required deployment boundaries: dedicated non-root service identities; distinct
AGENT JWT subjects enrolled only for their role; read-only code/model/feed mounts;
explicit writable work/log/ledger directories; no Docker socket or host-root mounts;
no capture capabilities for API/ML/agents; restricted egress to the private API and
optional local provider tunnel; memory/CPU/process limits and log rotation. Keep
JWT signing and migration keys accessible only to the API/operator respectively.
Application scoped tools, hashes and leases remain effective against protocol
misuse; they do not prevent hostile Python running under the same UID from reading
other secrets or making network calls. Hard cancellation requires process isolation.

## 9. Optional remote Ollama

Source: `agents/src/intriqo_agents/reasoning/{config,providers,engine,runtime}.py`.
Provider endpoint/model and budgets are configured, but Ollama validation accepts
only HTTP `127.0.0.1`, `localhost`, `::1`, no credentials/query/path. **A direct
`http://VICTUS_LAN_IP:11434` is unsupported.** Do not weaken this silently.

A compatible proposed path is a dedicated, host-key-verified SSH local forward
from Dell loopback to Victus loopback:

```sh
# Proposed operator command; NOT executed in this audit.
ssh -N -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 -L 127.0.0.1:11435:127.0.0.1:11434 \
  ollama-tunnel@VICTUS_PRIVATE_ADDRESS
```

Keep Ollama itself loopback-bound, use a least-privilege forwarding-only SSH account,
protect keys and supervise the tunnel separately. Set worker provider base URL to
`http://127.0.0.1:11435`. Containers have their own loopback: this example assumes
host workers; a container design needs an explicitly reviewed tunnel namespace.
Do not publish 11434/11435. Tunnel establishment failure checks do not prove the
ultimate Ollama destination is healthy.
[OpenSSH forwarding](https://man.openbsd.org/ssh),
[forward-failure and keepalive semantics](https://man.openbsd.org/OpenBSD-current/man5/ssh_config).

No model was downloaded or invoked. Exact model identity, schema support and context
capacity must be operator verified; no GPU/VRAM-based model fit claim is made.
Default request timeout is 30 s, configurable >0..300 s; HTTPX operation timeouts
plus cooperative overall checkpoints are not hard process preemption. Input budget
default 16,384 bytes, output 2,048 tokens; byte budgeting is conservative. Up to three
attempts configurable (default two), limited transient retries, circuit/rate controls
are process-local. Redirects/environment proxies disabled. `health()` reflects last
observed outcomes, not an independent active service health probe.

LLM remains off unless explicitly configured. Refusal, malformed/ungrounded output,
timeout and disconnect preserve deterministic work and a failure receipt, subject
to a still-valid task lease. Mocks cover these paths; no live laptop-off/disconnect
experiment was performed. The Dell must pass the deterministic demonstration with
the laptop absent before optional reasoning is enabled.

## 10. Threat intelligence

Only the real LocalFeed adapter and explicit unavailable-source behavior ship.
`INTRIQO_TI_CONFIG` selects operator-owned paths/digests; no event/model chooses
URLs or filesystem paths. Feed size <=1 MiB, <=512 observations, <=4 observations
per indicator; source registry <=4. Hash/identity/schema checks, temporal freshness,
source independence and bounded cache/rate limits are implemented. A feed reload
requires worker restart. No curated active reputation dataset was found in tracked
configuration; test feeds are not operational intelligence.

The small embedded reference catalogue includes T1046 service discovery with
version/reference metadata, not a full MITRE ATT&CK STIX distribution or update
service. Offline operation still provides normalized indicators, incident-scoped
history, conservative mappings and missing-intelligence findings. It cannot invent
reputation. External provider adapters/credentials are not implemented as live
services; no indicator requests were sent externally. Optional hosted reasoning
would transmit permitted redacted context and needs separate data approval.

## 11. ML readiness and restart semantics

The controlled-v2 joblib model, threshold, feature schema, metadata and experiment
locks exist. The loader checks SHA-256 and feature/model bindings before trusted
artifact deserialization. Checksums do not make an attacker-supplied pickle safe;
protect both expected hashes and artifacts. Schema mismatch/invalid config fails
closed while deterministic capture can continue without ML.

The committed experiment has six benign training flows, ten validation flows and
ten test flows (nine attacks, one benign). Its perfect small-test metrics are
historical descriptive results, not a production false-positive estimate. Native
features measure flow shape; neither software pass counts nor anomaly scores prove
intrusion classification accuracy. Dell Gigabit traffic remains unevaluated.

Executed: real v2 feature export and model inference in scenario tests and a
separate process probe. The measurement input had two records from two synthetic
runs, because feature files append; both yielded anomalies. First-run load ~67.8 ms,
mean inference ~20.7 ms, whole Python startup/run 2.78 s and peak RSS 219,404 KiB.
These tiny samples are not sustained inference capacity. No GPU used.

The installed sklearn runtime is **1.9.0**, while the saved estimator reports
**1.9.1**; loading emits `InconsistentVersionWarning`. It runs, but cross-version
pickle compatibility is unsupported. Pin the trained Python/numpy/scipy/sklearn/
joblib environment and verify manifests before using ML in a deployment.
[scikit-learn persistence guidance](https://scikit-learn.org/stable/model_persistence).

The ML worker has a bounded queue (default 256), a persistent SQLite reservation
ledger (default cap 100,000, non-evicting), payload-free stats/status and separate
output paths. Ledger key binds engine instance/flow/detector/model. Reservation
precedes output/delivery: crash or delivery loss can permanently suppress a replay.
It provides at-most-once decisions and best-effort delivery, not an outbox. HTTP
transport can verify duplicate 409 identity; default one attempt, configurable up
to five, default 5 s timeout. Ledger saturation drops further decisions and needs
operator attention. File growth is not bounded by queue length.

Two executed startup failures exposed required deployment layout rather than
justifying source fixes: outputs inside the input directory are rejected, and
reusing existing output/stat files on restart is rejected. With **new output/stat
paths and the same ledger**, replay succeeded: two duplicates, zero new inference
and zero anomalies written. The normal launcher creates a new per-run ledger,
so it does not automatically preserve cross-launch dedup state. Phase 8.1 must
separate a persistent ledger from per-run outputs, define rotation/retention and
explicitly accept or remediate the delivery-loss window. Do not delete user ledgers
as a restart workaround.

## 12. Policy and approval readiness

Source: `control-plane/src/intriqo/{policy,services/policy_service.py}` and 0009.
Default `POLICY_EVALUATE_ON_SUBMISSION=true` independently evaluates accepted normal
Response findings in their transaction. Current source/audit/report hashes, task/
incident scope, immutable version hash, generation, validity, evidence/risk and
live identity checks remain authoritative. Policy is published/activated by ADMIN;
an example file is not automatically active. No active/valid policy means DENY.

Reviews persist exact proposal/policy/context/generation bindings; requester cannot
self-approve, reviewer must have live required role and not be a service identity.
Expiry/invalidation is lazy on access; stale approval is not reusable authority.
Required audit failure rolls back policy operations. Current action capabilities
are all unsupported, so human approval cannot turn them into executable permission.
ALLOW is a resolver result, never an execution receipt. No firewall, network rule,
endpoint, notification or rollback executor exists or was added.

The process run deliberately had no active policy and persisted five DENYs with
UNAVAILABLE/EVALUATION_INVALID. Configured-policy and two-human review paths are
covered by fresh API/DB regression tests, not by that no-policy process probe.
Before a review demo, publish a reviewed current policy, use two real human accounts,
and explain why APPROVED review still leaves current unsupported actions DENY.

## 13. Dashboard readiness and actual browser QA

`npm test -- --run`, typecheck and production build succeeded using installed
locked-project dependencies. `VITE_API_BASE_URL` is a **build-time** setting;
otherwise API uses same-origin `/api/v1`. Vite's proxy is not an nginx production
proxy. Stock frontend image lacks `/api` routing and SPA deep-link fallback.
A custom private proxy/static-serving configuration is required.

JWT lives in sessionStorage, auth provider validates session and API 401 clears
it; no silent refresh mechanism was found. Protected routes redirect to login.
JWT expiry is observed on an authenticated request, not guaranteed immediate
background removal. 403/network errors are surfaced, and stale-read status is
available. Server authorization remains necessary; hiding a button is not security.

New events appear on initial/key-change REST fetch or **manual Refresh**. `useApi`
explicitly has no polling loop. WebSocket scaffolding/Vite `/ws` proxy does not
establish a live backend stream. Do not call the dashboard real-time.

This audit's browser used Vite at loopback 58082 against the isolated real API;
it did not validate production nginx. Verified protected-dashboard redirect,
login with disposable account, all four findings in the list, response risk/action
content, “Unassessed—not a threat probability,” five DENYs, no-execution wording,
decision audit links and sign-out. Screenshot inspected:
[response detail](evaluation/phase8/dashboard-response.png).

Discrepancies requiring remediation:

- `features/pages.tsx` Agents page still labels TI, Correlation and Response
  **COMING LATER** and lists only Investigation tasks.
- `features/landing/PacketToFindings.tsx` claims **zero packet drops** and
  sub-millisecond detection without workload evidence. Landing architecture
  coverage is a static catalogue, not readiness telemetry.
- Response detail's old generic Recommendation card says “No recommendation
  provided” while structured proposals are visible above. Finding type can show
  unavailable; this is display metadata, not absence of a response finding.
- Phase 6 text says policy hook false/no approval UI; Phase 7/current code has true
  and controls. Older deployment diagrams mention WebSockets/gRPC/mTLS/non-root
  isolation that current shipped configuration does not implement.

Browser coverage is limited: second-reviewer switching, self-review rejection in
UI, expiry, pagination beyond one page, correlation detail expansion, mobile/
keyboard accessibility and actual production deep-link reload remain acceptance
items. Backend review/security tests are not substituted for those UI checks.

## 14. Resource/capacity assessment

Measured development host: Linux 7.0.0-44, Core 5 210H, 12 logical CPUs reported,
23,138 MiB RAM, about 11,265 MiB available at inspection; these are **not Dell
measurements**. Build/tests ran concurrently, so timing noise is expected.

| Measurement | Actual observation | Limit |
|---|---|---|
| API process RSS | 131,040 KiB (~128 MiB) | One small workload, one Uvicorn process, no saturation |
| Four pollers RSS | 48,964–49,384 KiB each (~48 MiB) | No LLM/feed corpus, one-at-a-time tasks; RSS includes shared pages |
| ML process | 219,404 KiB peak (~214 MiB), 2.78 s process elapsed | Two records, output-only delivery, version warning |
| C++ synthetic export | 6,280 KiB peak RSS, ~0.02 s for 10,000 packets | One flow, no capture or network submission |
| C++ bounded soak | 3 s, 1,801,389 raw synthetic packets; ~599k offered/s, ~100% one CPU, 13,944 KiB process high-water RSS | 10k flow cap, 128 source cap, 10k observations, logical time jumps; 550,880 state admission rejections, not zero-loss production capacity |
| DB sample | 9,303,743 bytes total; mean finding row ~8,300 bytes, mean audit row ~406 bytes | Four findings/38 audits; indexes/TOAST/WAL/backup growth not represented by row means |
| PostgreSQL / capture idle | No stable dedicated idle/shared-memory capacity profile measured | Cannot infer continuous Dell RAM/CPU or live idle performance |
| Frontend | Production bundle build passed; >500 kB chunk warning | Browser runs on analyst device; Vite QA is not a production serving benchmark |

No Gigabit line-rate claim follows from synthetic throughput. Packet size, flow
churn, parser limitations, HTTP backpressure, kernel drops and existing-app load
must be measured. The 3-second soak proves bounded counters on its fixture, not a
long-run memory plateau. No raw packet retention is enabled by the core engine;
lab PCAPs and optional feature/event JSONL still need controlled retention.

Proposed **initial** Dell budget, contingent on inspection; these are ceilings/
reservations to tune, not observed needs or committed configuration:

| Service | Starting RAM budget | Starting CPU/concurrency policy |
|---|---|---|
| Capture engine | 256–512 MiB | Up to one core; begin 10k active flows, 128–512 source buckets, 10k observations, event queue 256 only with accepted loss behavior; monitor rejection counters |
| API | 512–768 MiB | One worker initially; total DB connection budget <=30 unless code/proxy configuration changes; bound HTTP/body/concurrency at ingress |
| PostgreSQL | 1–1.5 GiB total budget | Shared buffers ~256 MiB starting point, modest work_mem and reviewed max connections; avoid assuming a cgroup limit alone safely sizes all backends |
| Four specialists | 128–256 MiB each | One task per process; initially one specialist task at a time across the demo, up to two CPU cores aggregate after measurement |
| ML inference | 512–768 MiB | One consumer, queue <=256, model immutable; no training or local LLM on Dell |
| Static frontend/proxy/logging | 128–256 MiB | Static server only; no production Vite, Redis, Kafka, Grafana or pgAdmin required |

Reserve approximately **4–5 GiB** for INTRIQO initially, **>=3 GiB** OS/cache/emergency
headroom, and preserve the existing application's measured peak plus at least 25%
margin. If those sums do not fit actual available RAM, **NO-GO**, even if nominal
hardware says 14 GB. Limit build/training work to the laptop, not the shared server.
Retain disk headroom >=20%, start with an explicit 10–20 GiB application data/log
budget only if free space permits, rotate feature/event/application logs daily and
on size, and alert before caps. Audit retention must preserve append-only semantics;
do not add ad-hoc DELETE/TRUNCATE cleanup.

Growth estimate formula: daily data ~= events/day × event+index bytes + findings/day
× actual serialized finding bytes + audit rows/day × audit+index bytes, plus WAL,
SQLite, logs and backups. At 1,000 events/day, four ~8 KiB findings/event alone are
~32 MiB/day before indexes/TOAST; 100,000 events/day is ~3.2 GiB/day for findings alone.
These illustrative rates are not measured traffic forecasts. Measure actual
`pg_total_relation_size` and WAL growth during the target rehearsal.

## 15. Coexistence and recommended architecture

```mermaid
flowchart LR
  Wire[Chosen Dell NIC or approved mirror/TAP] --> Capture[Dedicated capture UID; minimum packet capability]
  Capture --> API[Loopback/private API; non-root UID]
  Capture --> Features[Bounded-retention feature directory]
  Features --> ML[Optional isolated CPU ML process]
  ML --> API
  W[Four separately credentialed supervised worker processes] --> API
  API --> DB[Separate INTRIQO database; non-owner runtime login]
  Analyst[Trusted private analyst access] --> Proxy[Reviewed private HTTPS proxy and static UI]
  Proxy --> API
  W -. optional loopback forward .-> Tunnel[Restricted SSH tunnel]
  Tunnel -. private encrypted connection .-> Victus[Victus Ollama bound to loopback]
  Existing[Existing application; unchanged resources and routes]
```

Proposed, not deployed. Do not install another reverse proxy on occupied ports.
Integrate a private route into the existing proxy only in a later approved change,
or use a separate private bound port. Check `intriqo-postgres`, `intriqo-network`,
Compose project prefix and volumes for collision. Current host DB mapping is
literal 5432; changing `INTRIQO_POSTGRES_PORT` alone does not update Compose's map.
Default app ports 8000/5173, optional 6379/5050/9090/3000 and lab subnets/namespaces
all require conflict review. Avoid bare `docker compose up`, `down` or reset on a
shared project. Do not assume Docker group membership is a least-privilege boundary.

## 16. Target-server read-only inspection procedure

**Not executed on Dell.** An authorized operator should run these locally there,
review/redact hostnames, addresses and paths before sharing, and keep outputs in a
restricted audit location. Commands inspect state; they do not change firewall,
networking, proxy, application or containers. `sudo -n` commands may fail when not
preauthorized; do not elevate merely to complete a checklist.

```sh
# Identity, OS, CPU, memory, storage
cat /etc/os-release
uname -srmo
lscpu
free -h
vmstat 1 5
uptime
lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS
findmnt -rn -o TARGET,SOURCE,FSTYPE
 df -hT
 df -ih
# No command-line args or environments: avoid dumping application secrets.
ps -eo user,pid,ppid,comm,%cpu,%mem,rss --sort=-rss | head -n 35
systemctl list-units --type=service --state=running --no-pager
systemctl --failed --no-pager
systemctl list-unit-files --type=service --no-pager
# Network observation points and conflicts; topology can be sensitive.
ip -brief address
ip -details link show
ip route show
ip -6 route show
ip rule show
ip netns list
ss -lntup
sudo -n ss -lntup
sudo -n nft list ruleset
sudo -n iptables-save
sudo -n ufw status verbose
# Container metadata only; do NOT dump docker inspect Config.Env.
docker version --format '{{.Server.Version}}'
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}'
docker compose ls
docker network ls
docker network inspect --format '{{.Name}} {{json .IPAM.Config}}' $(docker network ls -q)
docker volume ls
docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.BlockIO}}'
docker system df
# Existing proxy/database/VPN identity; do not dump secrets/config contents.
systemctl status nginx apache2 caddy postgresql --no-pager
ps -eo user,pid,comm | rg 'nginx|apache|caddy|postgres|ollama|tailscale|wireguard|openvpn'
sudo -n find /etc/nginx /etc/apache2 /etc/caddy -maxdepth 3 -type f -print
command -v pg_lsclusters >/dev/null && pg_lsclusters
command -v wg >/dev/null && sudo -n wg show interfaces
command -v tailscale >/dev/null && tailscale status
# Capabilities and monitored interface statistics, after selecting IFACE.
getcap /approved/path/to/intriqo-engine
ip -s link show dev IFACE
ethtool -i IFACE
ethtool -S IFACE
```

For each identified existing application unit, use
`systemctl show UNIT -p User -p Group -p MainPID -p ActiveState -p MemoryCurrent -p CPUUsageNSec -p MemoryMax -p CPUQuotaPerSecUSec -p Restart`
and `systemctl cat UNIT` **only after operator review** because unit files may
contain secrets. Likewise avoid sharing raw `nginx -T`, Docker inspect or full
environment dumps. Occupied ports + proxy route inventory + app owner confirmation
must precede changes. Observe existing application's representative peak period,
not only a quiet instantaneous sample.

If authorized for local DB metadata inspection:

```sh
sudo -n -u postgres psql -X -d postgres -c 'SHOW server_version;'
sudo -n -u postgres psql -X -d postgres -c 'SHOW max_connections;'
sudo -n -u postgres psql -X -d postgres -c 'SHOW shared_buffers;'
sudo -n -u postgres psql -X -d postgres -c 'SELECT datname,pg_database_size(oid) FROM pg_database;'
sudo -n -u postgres psql -X -d postgres -c 'SELECT rolname,rolsuper,rolcreatedb,rolcreaterole,rolcanlogin FROM pg_roles;'
sudo -n -u postgres psql -X -d postgres -c 'SELECT datname,count(*) FROM pg_stat_activity GROUP BY datname;'
```

Do not select query text, password hashes or application tables. If an INTRIQO DB
already exists, inspect its Alembic revision with its operator's read-only login;
do not assume the unrelated existing app DB has INTRIQO tables.

## 17. Security risk register and remediation priorities

| ID | Priority | Finding / exposure | Smallest required remediation / acceptance |
|---|---|---|---|
| R1 | P0 | Dell state and existing application capacity unknown | Execute approved read-only inventory; allocate unique ports/names/accounts/storage and measured resource budget before deployment |
| R2 | P0 | No complete working deployment package; engine/Python image defects | Choose host systemd or corrected images, pin builds, prove each entry point under non-root identities and rehearse startup/stop/rollback |
| R3 | P0 | Direct API permits default JWT secret; dev credentials/optional public services | Enforce production config validation in API startup; provision strong per-environment secrets, private bind, omit extras; reject defaults in acceptance |
| R4 | P0 | Runtime owner/shared UID can bypass intended isolation | Separate DB owner/runtime credentials and service UIDs/credentials; no capture privilege outside engine; deny cross-worker secret reads |
| R5 | P0 for live demo | No verified capture privilege/interface/path; IPv4-only visibility | Approve narrow capability, prove actual observable traffic and counters; do not claim LAN-wide or IPv6 inspection |
| R6 | P1 | Token expiry, no service supervisor or live renewal | Supervised processes, bounded restart/backoff, scoped token issuance/rotation/reload; run beyond token expiry during soak |
| R7 | P1 | HTTP sink failure stops capture; no durable delivery | Define/implement minimal bounded durable outbox and verified idempotent retry if continuity is required; otherwise explicit loss SLO and outage alarm, no reliability claim |
| R8 | P1 | ML reservation-before-send, per-run ledger, same-output restart failure | Persistent ledger, unique output rotation, capacity alerts and an explicit delivery/replay contract; test crash/outage windows |
| R9 | P1 | No automatic downstream task chain | Either explicitly scope demo to analyst-driven specialists or add a small idempotent persisted successor scheduler with prerequisites/retry/cancellation; no unrestricted agent messaging |
| R10 | P1 | No retention/backup/supervisor observability package | Define RPO/RTO, rotate logs/features, back up DB/ledger/artifact metadata, restore on actual version, alert on missing capture/worker and disk growth |
| R11 | P1 | No general API body/rate/concurrency limits, large incident/task growth | Private proxy admission limits, bounded operational queue policy and representative load tests; preserve legitimate evidence sizes |
| R12 | P1 | DB TLS forced off and C++ HTTP only | Same-host loopback/private protected boundaries initially; explicit encrypted transport design before any remote management/database exposure |
| R13 | P1 | Fragment/VLAN/IPv6/tunnel gaps and asymmetric capture | State limitations prominently, reject unsupported parsing safely and test actual expected encapsulations before broad intrusion claims |
| R14 | P1 if ML enabled | sklearn artifact/runtime mismatch; tiny corpus | Reproducible pinned inference environment; label experimental and validate on representative benign traffic; disable ML until compatible environment available |
| R15 | P1 | CI can skip DB tests/mask failures; no Python lockfiles | Disposable PG integration CI, fail on checks, correct sanitizer invocation, dependency/image pinning and real packaging smoke tests |
| R16 | P1 before public access | Ordinary JWT role staleness, signup policy, management exposure | Explicit user admission/revocation policy, short-lived scoped tokens and private access; broaden live identity checks as reviewed, no public deployment now |
| R17 | P2 | Static nginx lacks SPA/API configuration; stale UI claims | Private proxy/static config; revise labels and unsupported performance claims; run full browser acceptance on served build |
| R18 | P2 optional feature | Remote Ollama direct LAN unsupported | Keep off by default; supervised least-privilege private tunnel, model contract and failure-mode test |
| R19 | P2 | No supplied reputation feed | Use reviewed local snapshots or openly demonstrate missing intelligence; no fabricated reputation |
| R20 | P3 | Heavy JS chunk, richer graphs, distributed metrics | Measure before splitting/adding infrastructure; not a reason to add Redis/Kafka/GPU workloads on Dell |

P0 means a blocker to the proposed deployment category, not proof of an exploited
vulnerability. Private disposable validation does not waive P0 requirements for a
shared permanent server. No numeric readiness percentage is used.

## 18. Deployment readiness matrix

| Component | Implementation | Fresh automated evidence | Runtime evidence | Deploy/security status | Status and next gate |
|---|---|---|---|---|---|
| Offline C++ detectors | Implemented | 157 CTest passes per build; packet scenarios | Real synthetic HTTP event and PCAP scenarios | Reproducible source build, image incomplete | **READY WITH CONDITIONS** for private replay; fix package |
| Live capture | Implemented conditional libpcap | Capture regressions pass | Permission-denied probe, zero packets | Interface/capability/device unqualified | **NOT VERIFIED** on target; live acceptance required |
| API | Implemented | Full suite result below | Real Uvicorn + non-owner DB, health/restart | Default-secret startup and no production supervisor | **NOT READY** for unattended/public deployment |
| PostgreSQL migrations | Implemented 0001–0009 | Migration/security tests in full suite | Fresh upgrade, restricted login, dump/restore | Target version/owner/backup controls unknown | **READY WITH CONDITIONS** on tested PG18; target rehearsal |
| Agent contracts/orchestrator | Four implementations | 366 passes +6 subtests | Four real pollers, scoped identities | Application scope works, OS sandbox absent | **READY WITH CONDITIONS** as trusted isolated processes |
| Automatic specialist chain | Not wired | Explicit helper chains only | Only Investigation before manual tasks | No durable successor scheduler | **NOT READY** for automatic full-chain claim |
| ML | Experimental but implemented | 630 passes; three skips | Inference and ledger replay; same-path restart fails | Library mismatch, output/ledger lifecycle, delivery gap | **READY WITH CONDITIONS** for pinned experimental demo; not validated intrusion classifier |
| TI | Local feed implemented | Agent/CP source-validation tests | No-feed INCONCLUSIVE real finding | No operational reputation source supplied | **READY WITH CONDITIONS** as offline analysis, not live reputation |
| Correlation / Response | Implemented conservative analysis | Agent/CP tests | Real INCONCLUSIVE findings and proposals | Explicit tasks, bounded context, no executor | **READY WITH CONDITIONS** for analyst decision support |
| Policy/approval | Implemented, fail-closed | Pure/security/DB review tests | Five no-policy DENYs | Needs 0009/current policy/real reviewers | **READY WITH CONDITIONS**; unsupported remains DENY |
| Dashboard | Implemented REST workflow | 25 tests + typecheck/build | Login, findings, policy/audit, logout | Stale labels, production proxy absent | **READY WITH CONDITIONS** for local QA; deployment config required |
| Remote Ollama | Loopback adapter only | Mandatory provider mocks | No live provider/tunnel tested | Direct LAN rejected; opt-in disabled | **NOT VERIFIED** for laptop topology |
| Backup/restore | No automation | Migration tests | Disposable dump/restore pass | Target retention/RPO/RTO unknown | **NOT READY** operationally |
| Continuous coexistence | No complete package | Unit counts cannot establish it | Dell untouched | Capacity/ports/OS/firewall unknown | **NOT VERIFIED**, decision NO-GO |

## 19. Recommended Phase 8.1 scope

1. First inspect Dell with explicit authorization; select a private host-service
   deployment and reserve names/ports/resources without altering the existing app.
2. Package current components correctly; add non-root per-service systemd units
   (or equivalent corrected containers), isolated environment files, minimal engine
   capability, restricted API DB login, restart policy and production startup checks.
3. Serve built UI through a reviewed private proxy with SPA/API routes, exact CORS,
   request limits and secure transport; correct stale labels and exaggerated claims.
4. Provision four worker credentials/enrollments and token renewal. Choose explicitly
   between an analyst-driven demo and the smallest durable idempotent successor
   scheduler; implement the latter only if automatic operation is required.
5. Add retention/log rotation/health aggregation, DB+ledger backups and restore
   rehearsal. Resolve engine/ML delivery and restart semantics appropriate to agreed
   loss requirements; do not promise durable delivery from an in-memory queue.
6. Pin inference dependencies/model integrity; keep ML and LLM opt-in. Test remote
   reasoning only after deterministic operation passes with Victus unavailable.
7. Run controlled actual-interface acceptance, a multi-hour resource/expiry/outage
   soak on the chosen server, and a rollback/coexistence check before continuous use.

Excluded: new detectors/agents, Kubernetes, Redis/Kafka, local Dell LLM training,
firewall/IP-blocking/endpoint execution, public management exposure and arbitrary
model downloads. These are not needed to demonstrate current decision support.

## 20. Controlled live demonstration acceptance checklist

All items below are pending on the actual Dell unless explicitly marked as an
executed local check above. Use an isolated authorized traffic source/victim, never
the existing hosted app as an attack target.

- Confirm server owner, baseline app health/latency, free resources and rollback owner.
- Select monitored interface and document topology/visible hosts/NAT/tunnels. Verify
  compiled PCAP linkage, narrow capability, BPF and IPv4 encapsulation expectations.
- Start restricted DB/API/workers/static UI; verify schema/grants/private bindings,
  real health, distinct subjects and absence of DB/signing keys in worker access.
- With LLM disabled and Victus off, send a bounded approved scan fixture and SYN
  scenario; show actual capture/parse/drop counters and genuine event evidence.
- Confirm event dedup, incident association, automatic investigation and no duplicate
  accepted finding after restart; do not equate INCONCLUSIVE with worker failure.
- Explicitly demonstrate TI/Correlation/Response operator steps until a durable
  scheduler is implemented. Show missing feeds, hypotheses and evidence gaps honestly.
- Show all proposals independently evaluated; no policy or unsupported action DENY.
  Activate reviewed current policy only under authorized ADMIN control.
- Use separate requester/reviewer accounts: reject self-approval, wrong-role and
  stale/modified/replayed review; approved disposition still cannot execute/block.
- Browser: verify event→incident→task→all specialist findings→timeline/relationships→
  proposals→policy→audit; refresh to see new events, session expiry/401, 403, API
  outage, review expiry, paging, deep-link reload, narrow viewport and keyboard use.
- Stop/restart API and workers; test DB outage, capture sink failure, token rotation,
  ML restart with preserved ledger/new outputs, ledger full and low disk. Confirm
  no false healthy state and agreed data-loss/duplicate behavior.
- Optional Ollama: verify protected tunnel/model/limits, then disconnect laptop during
  a task and confirm bounded fallback; no public Ollama port and no paid calls.
- Run representative benign traffic and report false positives and unsupported
  protocol gaps; do not derive accuracy from the tiny training corpus.
- Verify resource peaks and growth under existing-app peak load, restore a backup
  in isolation, and demonstrate rollback without stopping the original application.

## 21. Fresh validation results and executed commands

These results are from this audit, not copied Phase 7 results. Logs are retained
in `/tmp/intriqo-phase8-audit`; durable summarized evidence is in
`docs/evaluation/phase8/measurements.json`.

| Check | Result | Evidence log |
|---|---|---|
| Control Plane, including actual engine packet scenarios and disposable DB tests | **365 passed**, 335.79 s; no skips | `control-plane.log` |
| Agents | **366 passed, 1 skipped**, 6 subtests passed | `agents.log` |
| ML unit/integration | **630 passed, 3 skipped**, 13 warnings | `ml.log` |
| C++ Release, initial offline-only configuration | **157 passed**, 1.60 s | `cpp-tests.log` |
| C++ Release, explicitly linked libpcap build | **157 passed**, 2.12 s | `cpp-pcap-tests.log` |
| Runtime/boundary helpers | **42 passed**, 4 warnings | `helpers.log` |
| Dashboard | **25 passed**, 8 test files | `dashboard-tests.log` |
| TypeScript / production assets | Both passed; bundle-size warning | `dashboard-types.log`, `dashboard-build.log` |
| Real HTTP/process workflow, restricted DB role, controlled restarts | Passed assertions; specialist tasks explicitly submitted | `runtime-probe.log`, `runtime-results.json` |
| Real model load/inference and persistent-ledger replay | Two inferences; replay skipped two duplicates with new output paths | `ml-measure.log`, `ml-restart-corrected.log` |
| Database dump/isolated restore | 4 findings, 5 decisions, 38 audit rows restored | `restore-result.log` |
| Browser QA | Login, protected routing, findings/proposals/DENY/audit and logout observed | `docs/evaluation/phase8/dashboard-response.png` |
| Live capture attempt | **Blocked**, missing packet socket privilege; no captured packets | `live-capture.log` |

Commands below record the validation invocations and concrete paths. Output
redirections are omitted for readability. They are an execution ledger, not a
production installation script. Re-running requires fresh disposable directories
and databases; several checks deliberately reject existing outputs.

```bash
# From repository root, existing dependencies only.
cmake -S . -B /tmp/intriqo-phase8-audit/build -DCMAKE_BUILD_TYPE=Release -DINTRIQO_BUILD_TESTS=ON
cmake --build /tmp/intriqo-phase8-audit/build -j 2
ctest --test-dir /tmp/intriqo-phase8-audit/build --output-on-failure -j 2

# Download/extract only, from the audit temporary directory; no package installation.
apt download libpcap0.8-dev
dpkg-deb -x libpcap0.8-dev_1.10.6-1ubuntu1.2_amd64.deb pcap-headers
# From repository root:
cmake -S . -B /tmp/intriqo-phase8-audit/build-pcap -DCMAKE_BUILD_TYPE=Release -DINTRIQO_BUILD_TESTS=ON -DINTRIQO_ENABLE_PCAP=ON -DPCAP_INCLUDE_DIR=/tmp/intriqo-phase8-audit/pcap-headers/usr/include -DPCAP_LIBRARY=/usr/lib/x86_64-linux-gnu/libpcap.so.0.8
cmake --build /tmp/intriqo-phase8-audit/build-pcap -j 2
ctest --test-dir /tmp/intriqo-phase8-audit/build-pcap --output-on-failure -j 2
ldd /tmp/intriqo-phase8-audit/build-pcap/engine/intriqo-engine
timeout 3 /tmp/intriqo-phase8-audit/build-pcap/engine/intriqo-engine --interface lo --no-promiscuous --filter 'tcp port 58081' --output /tmp/intriqo-phase8-audit/live-events.jsonl

/usr/lib/postgresql/18/bin/initdb -D /tmp/intriqo-phase8-audit/pg -U phase8_audit -A trust --encoding=UTF8 --no-locale
/usr/lib/postgresql/18/bin/pg_ctl -D /tmp/intriqo-phase8-audit/pg -l /tmp/intriqo-phase8-audit/postgres.log -o '-p 55443 -h 127.0.0.1 -k /tmp/intriqo-phase8-audit' start
/usr/lib/postgresql/18/bin/createdb -h 127.0.0.1 -p 55443 -U phase8_audit intriqo_phase8_tests

INTRIQO_ENGINE_BINARY=/tmp/intriqo-phase8-audit/build/engine/intriqo-engine TEST_DATABASE_URL=postgresql+asyncpg://phase8_audit@127.0.0.1:55443/intriqo_phase8_tests DATABASE_URL=postgresql+asyncpg://phase8_audit@127.0.0.1:55443/intriqo_phase8_tests APP_ENV=test control-plane/.venv/bin/python -m pytest control-plane/tests -q -rs -p no:cacheprovider --tb=short
control-plane/.venv/bin/python -m pytest agents/tests -q -rs -p no:cacheprovider
INTRIQO_ENGINE_BINARY=/tmp/intriqo-phase8-audit/build/engine/intriqo-engine python3 -m pytest ml/tests/unit ml/tests/integration -q -rs -p no:cacheprovider
PYTHONPATH=ml/src:engine/tests/fixtures INTRIQO_ENGINE_BINARY=/tmp/intriqo-phase8-audit/build/engine/intriqo-engine python3 -m pytest tests/e2e/test_agent_environment.py tests/e2e/test_demo_lab_scripts.py tests/e2e/test_demo_topology.py tests/e2e/test_flow_feature_boundary.py tests/e2e/test_runtime_token_refresh.py tests/e2e/test_smoke_freshness.py -q -rs -p no:cacheprovider
# From frontend/dashboard:
npm test -- --run
npm run typecheck
npm run build

# From repository root; isolated audit harnesses, not product launchers.
control-plane/.venv/bin/python /tmp/intriqo-phase8-audit/runtime_probe.py
python3 /tmp/intriqo-phase8-audit/measure.py
python3 /tmp/intriqo-phase8-audit/ml_restart.py
/tmp/intriqo-phase8-audit/build/engine/intriqo-state-soak --duration-seconds 3 --rate 0 --max-active-flows 10000 --max-tracked-sources 128 --max-tracked-observations 10000 --output /tmp/intriqo-phase8-audit/soak.jsonl

/usr/lib/postgresql/18/bin/pg_dump -h 127.0.0.1 -p 55443 -U phase8_audit -Fc -f /tmp/intriqo-phase8-audit/runtime.dump intriqo_phase8_runtime
/usr/lib/postgresql/18/bin/createdb -h 127.0.0.1 -p 55443 -U phase8_audit intriqo_phase8_restore
/usr/lib/postgresql/18/bin/pg_restore -h 127.0.0.1 -p 55443 -U phase8_audit -d intriqo_phase8_restore --exit-on-error /tmp/intriqo-phase8-audit/runtime.dump
/usr/lib/postgresql/18/bin/pg_ctl -D /tmp/intriqo-phase8-audit/pg stop -m fast
```

The runtime harness invoked `alembic -c control-plane/alembic.ini upgrade head`
using only the disposable runtime database, applied
`infrastructure/postgres/runtime-role.sql`, and created its restricted test login.
It started Uvicorn on loopback 58081 and four separately enrolled
`scripts/run-agent.py --poll --poll-interval 0.2` subprocesses. It used actual
HTTP ingestion and explicit specialist task submissions, not an ASGI test client.
The temporary browser harness used the same disposable DB, a new signing key,
email-disabled test authentication and loopback Vite port 58082. See sections 6
and 13 for the precise observed scope; this is not proof the ordinary launcher
provides that wiring.

A final helper-command reproduction initially failed collection because its
`PYTHONPATH` omitted `engine/tests/fixtures`; the command above records the
corrected fixture/ML paths and explicit freshly built engine.

The measurement harness used `/usr/bin/time -v`, the committed controlled-v2
Isolation Forest, explicit `INTRIQO_ML_ENABLED=true`, model/threshold/schema paths,
and `PYTHONPATH=ml/src`. Engine export used `--synthetic --synthetic-packets 10000
--synthetic-unique-ports 1 --feature-schema flow_features.v2`. The first temporary
ML layout placed outputs under its input directory and was rejected. Separating
input/output directories permitted inference. Reusing existing output filenames
was also rejected; the corrected restart used new output files with the same
SQLite ledger. These rejected probes are not counted as successful restarts.

## 22. Verification limits, cleanup and change inventory

- Dell OS, available capacity, deployed application, ports, services, network
  topology, DB schema/version and permissions remain **NOT VERIFIED**. The
  read-only commands in section 16 were prepared, not run remotely.
- Live capture failed before receiving packets. No live scan/SYN demonstration,
  Gigabit performance, real capture drop measurement, or continuous-load endurance
  result is claimed. The short synthetic soak does not establish those properties.
- The live LLM test was skipped by its explicit opt-in guard. Two ML replay tests
  lacked the capture/PCAP/enrollment prerequisites; the external CIC-IDS2017 test
  was also skipped. No provider/model download or paid API call was made.
- Existing Python environments were reused; dependencies were not clean-installed.
  ML emitted a scikit-learn artifact/runtime version warning. Container builds,
  PostgreSQL 16 runtime compatibility, a clean offline deployment, supply-chain
  vulnerability qualification, and CI execution were not verified by this run.
- Browser QA covered the recorded paths, not every role/viewport/review/outage
  scenario. Approval protections also have automated coverage; the full human
  reviewer browser acceptance sequence remains on the checklist.
- Real runtime specialists returned INCONCLUSIVE on sparse evidence. They were
  explicitly queued and no active production policy was configured. Persisted
  DENY decisions prove that observed fail-closed path, not a deployed ALLOW or
  automatic response capability.
- API, worker and browser development processes created by this audit were stopped;
  the disposable PostgreSQL cluster was stopped cleanly. Temporary build products,
  scripts, logs, synthetic data and the stopped test cluster remain under
  `/tmp/intriqo-phase8-audit` for review; none are configured to auto-start.
  No target or pre-existing application service was stopped or modified.

Repository additions are this report, the sanitized measurements JSON and the
browser screenshot under `docs/evaluation/phase8/`. Application code, configuration,
existing reports, migrations and tests remain unchanged. No commit, push,
deployment or Phase 8.1 implementation was performed.
