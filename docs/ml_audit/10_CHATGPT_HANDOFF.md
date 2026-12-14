# ChatGPT technical handoff: Intriqo ML research supervision

## Read this first

This is an inspection handoff, not authorisation to implement, train, download data, deploy or alter policy. Audit date 2026-12-14; repository `/run/media/rayan/Workspace/01_Projects/intriqo`; commit `c488c2979a9677c6d1159c4d176f756d86878bb8`. Initial tracked working tree clean. Audit adds eleven files under `docs/ml_audit/`; no existing source/configuration/database modified. Local ML artifacts exist but are untracked, so a clean clone is insufficient to reproduce them.

**Verified facts** below are grounded in source or explicitly identified local receipts/hash checks. **Inferences** describe implications of those paths, not observed runtime failures. **Recommendations** are future requirements, not completed work. No current test execution, model deserialisation or training was performed.

## Core decision for the next assistant

The production boundary already supports native nine-feature retired-flow anomaly scoring. It does not implement RF/XGB/LSTM or a supervised ensemble. Do not start by training arbitrary public CSV columns or reshaping rows into sequences. First define the causal prediction unit and qualify a native-compatible independently labelled corpus. Existing engine/control-plane/agents can remain architectural boundaries, but the pinned IF loader and possibly observation export need scoped versioned extensions. Do not alter policy capability or automatic ML incident admission as a side effect.


## Verified architecture and service behavior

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


## Complete native feature and lifecycle contract

## Packet-to-event execution

`engine_main::run` → `LiveCaptureSource` / `PcapReplaySource` / `SyntheticCaptureSource` → `EngineImpl::receive_packet` → `IPv4Parser::parse` → `PipelineImpl::ingest` → `FlowTable::update` → `FlowFeatures::from_flow` → `DetectorRegistry::evaluate` → detector events → `EngineImpl::receive_event` → file/HTTP sink (optionally queued). Flow retirement separately invokes `FlowFeatureRecord[V2]::from_flow` and file sink submission. Sources: `engine/tools/engine_main.cpp:583–624`, `engine/src/runtime/engine_impl.cpp:220–329`, `engine/src/pipeline/pipeline_impl.cpp:32–129`.

Live capture configures libpcap snaplen/buffer/promiscuity/BPF/nonblocking dispatch and timestamp precision, polls a wake descriptor, publishes capture-drop metrics and idle callbacks (`engine/src/capture/live_source.cpp:88–285`). Classic PCAP parsing supports byte order and micro/nanosecond timestamps; normalises supported link types and retains file timestamps (`pcap_source.cpp`). PCAP replay configuration supports pacing, but normal CLI constructs `realtime=false` (`engine_main.cpp:587`). No PCAPNG reader is implemented. Capture normalisation handles Ethernet, raw IP, Linux cooked v1/v2, BSD loopback; accepting raw IPv6 link type does not implement IPv6 parsing (`capture_internal.hpp:139–201`).

Parser accepts IPv4 TCP/UDP/ICMP/OTHER, validates header/total/transport lengths, reads TCP flags and ports, sets ICMP/OTHER ports to zero. IPv4 total length is bytes including IP header, excluding link header. `payload_length` is IP payload, including transport header. No IPv6, VLAN decapsulation, checksum validation, TCP stream reassembly, fragment reassembly or fragment-offset rejection (`packet/parser.cpp:9–30`). This last omission is a concrete misparsing risk, not a demonstrated exploit.

## Flow semantics and concurrency

Key is `(src_ip,dst_ip,src_port,dst_port,protocol)`; reverse lookup joins bidirectional packets. First observed direction is forward, not guaranteed initiator/client/attacker. IDs are per-engine incrementing integers; exported identity pairs engine UUID and decimal-string flow ID. Default idle timeout 60 seconds, cap 100000 (`include/intriqo/flow/flow.hpp:78–103`). Hash table plus ordered idle index bounds storage and permits oldest eviction. FIN/RST counters do not trigger retirement; `FlowState::FINISHED` is not used by update. `first_seen` stays creation timestamp; `last_seen=max(last_seen,t)`; older packets add counters. V2 invalidates IAT on time reversal, dropping export rather than imputing (`flow_table.cpp:38–181`, `iat.cpp:7–38`).

Runtime/pipeline processing mutexes serialise mutations; detectors have their own mutexes; sink worker threads isolate I/O. This is not a verified parallel packet-processing architecture. Feature queue overflow drops records and increments counters without disabling deterministic IDS; event queue overflow/delivery failure stops capture (`runtime/engine_impl.cpp:177–236`; `transport/flow_feature_sink.cpp:232–262`; `queued_event_sink.cpp:214–245`). Regular-file writes can block; feature flush joins its writer and is not a strict shutdown-latency guarantee.

## Windows and detectors

Scan detector uses source-IP keyed fixed windows anchored to first admitted flow, default 10 s, 10 distinct destination ports and 10 flow attempts. Each FlowId counts once; one event per source window; ports aggregate across targets, while event destination is the triggering flow's destination. UDPScan is the same class with protocol UDP; TCP scan does not require SYN. State defaults: 4096 sources/100000 retained flow IDs. Watermark prevents time reversal reopening old windows (`port_scan_detector.cpp:41–147`, header:12–27).

SYN flood uses source/destination/destination-port fixed windows, unique initial-SYN FlowIds, directional SYN→SYN-ACK→ACK evidence, incomplete count and ratio. Defaults: window 10 s, attempts >=100, rate >=50/s, incomplete >=50 and ratio >=0.9, minimum elapsed 1 s, cooldown 10 s, state expiry 60 s, caps 4096 buckets/100000 identities (`syn_flood_detector.hpp:19–42`, `.cpp:138–399`). These are configurable rules, not validated statistical operating points. Registry freezes registration after evaluation starts, evaluates detectors sequentially and aggregates errors/statistics (`detector_registry.cpp:8–110`). There is no sliding feature-window sequence implementation; fixed detector windows must not be confused with flow aggregates.

## Feature conventions applying to every row below

All native flow counters are cumulative since flow creation, updated on each parsed packet; derived values are computed when a flow snapshot is extracted. Internally they are available during capture, but the external ML worker receives **only retired aggregates**, including eviction/shutdown partial lifetimes. “Completion” means engine retirement, not necessarily TCP close. No missing-value imputation: required fields absent/malformed are rejected; C++ counters start at zero and booleans false. Zero denominators produce zero. Numerical features must be finite/nonnegative. Counts are uint64 unless stated; flags uint32; rates/durations/fractions are double; booleans are JSON bool. UInt64/uint32 storage can wrap under extreme accumulation; no saturating-counter guarantee was found. First/last timestamps use system-clock capture time and serialize nine fractional digits in feature records.

Let N=Nf+Nr, B=Bf+Br, D=(last_seen-first_seen) seconds; B sums parsed IPv4 total lengths. These features do not contain labels, but using their final values for an earlier decision leaks future observations. Split by capture/session before deriving sequences or related samples. Metadata IDs/IPs/ports/export reason must remain provenance unless a justified deployment-valid feature experiment explicitly selects them.

| Exact native field | Type/unit/range | Definition/formula; direction | Default/missing | Source |
|---|---|---|---|---|
| packet_count | uint64 packets, 0..2^64−1 | N=sum 1, both | 0/reject missing | flow_table.cpp:110–112 |
| byte_count | uint64 bytes | B=sum IPv4 total_length, both | 0/reject | flow_table.cpp:112 |
| fwd_packet_count | uint64 packets | Nf=sum forward indicators | 0/reject | flow_table.cpp:138–140 |
| rev_packet_count | uint64 packets | Nr=sum reverse indicators | 0/reject | flow_table.cpp:141–143 |
| fwd_byte_count | uint64 bytes | Bf=sum forward IP lengths | 0/reject | flow_table.cpp:140 |
| rev_byte_count | uint64 bytes | Br=sum reverse IP lengths | 0/reject | flow_table.cpp:143 |
| duration_seconds | double seconds, >=0 | D; capture creation to maximum timestamp | 0/reject | flow_table.cpp:184–185 |
| bytes_per_packet | double bytes/packet, >=0; actual parsed mean <=65535 | B/N if N>0 else 0 | 0/reject | flow_table.cpp:188–189 |
| packets_per_second | double packets/s, >=0 | N/D if D>0 else 0 | 0/reject | flow_table.cpp:192–194 |
| bytes_per_second | double bytes/s, >=0 | B/D if D>0 else 0 | 0/reject | features/extractor.cpp:4 |
| syn_count | uint32 packets, <=N | packets with SYN bit, both directions | 0 (also non-TCP)/reject | flow_table.cpp:118 |
| fin_count | uint32 packets, <=N | packets with FIN bit | 0/reject | flow_table.cpp:125 |
| rst_count | uint32 packets, <=N | packets with RST bit | 0/reject | flow_table.cpp:126 |
| initial_syn_count | uint32 packets, <=syn_count | SYN=1, ACK/FIN/RST=0 (other bits permitted) | 0/reject | flow_table.cpp:119–120 |
| syn_ack_count | uint32 packets, <=syn_count | SYN+ACK=1, FIN/RST=0 | 0/reject | flow_table.cpp:121–122 |
| ack_count | uint32 packets, <=N | ACK=1, SYN/FIN/RST=0 | 0/reject | flow_table.cpp:123–124 |
| tcp_handshake_started | bool | first packet clean initial SYN, forward origin | false/reject | flow_table.cpp:64–66 |
| tcp_syn_ack_seen | bool | started AND reverse SYN+ACK without FIN/RST observed | false/reject | flow_table.cpp:127–130 |
| tcp_handshake_completed | bool | SYN-ACK seen then forward ACK without SYN/FIN/RST | false/reject | flow_table.cpp:132–135 |
| connection_attempts (internal only) | uint32 count | static_cast<uint32_t>(N), **not actual handshakes**; not serialized | 0 | features/extractor.cpp:4 |

Paths in the table beginning `flow_table.cpp` resolve to `engine/src/flow/flow_table.cpp`; other relative paths resolve under `engine/src/`. Handshake logic does not validate TCP sequence/acknowledgement numbers. Its booleans are observation evidence, not proof of an accepted connection.

## Frozen nine-dimensional v2 model order

V2 retains the 19 native serialized fields under `measurements`; adds `timing.policy`, `timing.gap_count`; and supplies exactly these model inputs (`ml/src/intriqo_ml/flow_features_v2.py:29–108`; `engine/src/features/flow_feature_record_v2.cpp:13–27`):

| Position/name | Type/unit/range | Formula and directionality | Availability/default/leakage |
|---|---|---|---|
| 1 duration_seconds | double s, >=0 | D, both | retirement; 0 if same-time; future leakage if used before retirement |
| 2 packet_count | uint64 packets | N, both | retirement; 0 initializer; projector rejects >2^53 |
| 3 packets_per_second | double packets/s | N/D else 0 | retirement; 0 at D=0 |
| 4 minor_direction_packet_fraction | double [0,0.5] | min(Nf,Nr)/N else 0; direction invariant | retirement; 0 at N=0 |
| 5 mean_ipv4_packet_bytes | double bytes/packet >=0 | B/N else 0; direction invariant | retirement; 0 at N=0 |
| 6 ipv4_direction_byte_imbalance | double [0,1] | abs(Bf−Br)/B else 0; direction invariant | retirement; 0 at B=0 |
| 7 syn_packet_fraction | double [0,1] | syn_count/N else 0; both | retirement; non-TCP 0 |
| 8 fin_packet_fraction | double [0,1] | fin_count/N else 0; both | retirement; non-TCP 0 |
| 9 flow_iat_std_seconds | double s, [0,D] | sqrt(sum((gap−mean_gap)^2)/K); K=N−1; population std over capture-order gaps | retirement; 0 for K<2; disabled/reversed/nonfinite timing rejects record |

IAT uses Welford updates over widened clock ticks (`engine/src/flow/iat.cpp:7–38`); not sample standard deviation and not directional IAT. Stored mean/M2/previous timestamp are internal state, not a packet sequence export. All nine fields are required; no nullable or learned imputation path. Python checks projections with rtol=1e−12, atol=1e−15. JSON parser limits 8192 bytes and 16 containers, rejects duplicate keys/nonfinite values and wrong schema. Inference projects float64-compatible values then casts to float32 `(1,9)`.

## Other exposed measurements

Parsed packet fields: timestamp, src/dst IPv4, src/dst port, protocol, total_length, payload_length, tcp_flags. These are internal packet observations, not all model inputs. Feature metadata: engine_instance_id, flow_id, first_seen, timestamp, export_reason, directional network tuple. Export reasons: idle_expired, capacity_evicted, shutdown_flush. `timing.gap_count=max(N−1,0)` is diagnostic.

Detector event statistics include unique_destination_ports, connection_attempts, observed window_seconds, threshold; SYN events also destination_port, initial_syn_attempts, syn_ack_count, completed/incomplete_handshakes, incomplete_ratio=I/A, rate_per_second=A/elapsed, and configured threshold/minimum/cooldown context. They belong to source/bucket windows, not a single flow vector (`engine/src/events/security_event.cpp:18–43`; `syn_flood_detector.cpp:188–219`). Runtime metrics include packet parsed/rejected/unsupported/truncated/drop/error counts, active/created/expired/evicted flows, detector state/rejections/errors, event queue/sink counters and feature generation/drop/timing counters (`engine/include/intriqo/metrics/metrics.hpp`). They measure health, not preselected network classification features.

## Compatibility and missing features

| Feature family | Status | Production compatibility |
|---|---|---|
| Native counts, durations, rates, flags, coarse handshake state | Implemented | Same parser/flow/extractor used for replay/live; lifecycle/capture differences remain |
| v2 direction fractions and IAT std | Implemented with explicit v2 measurement enabled | Causal at retirement; late timestamps invalidate timing |
| Directional rates, RST fraction, mean directional IP size | Calculable from exported counters | New versioned projection, not current frozen model |
| IAT mean/min/max/directional distribution | Partially calculable internally / missing export | Mean exists internally; broader statistics require changes |
| Packet length variance/min/max, TCP window, payload content/application features | Missing aggregate/export | Requires engine changes/new contract |
| DNS/HTTP/TLS semantic features, IPv6, TCP reassembly | Missing | Cannot be inferred from existing nine fields |
| CIC payload byte totals | Incompatible with IP total-byte meaning | Do not rename into native byte features |
| Dataset label, attack family, split/day/host identity shortcuts | Dataset-specific / leakage risk | Not legitimate label-free evidence of future attacks |
| Ordered packet/periodic flow sequence | Absent | LSTM cannot be trained by reshaping unrelated rows |

Retirement order is not a globally chronological observation sequence. Long-lived flows export late; capacity evictions and shutdown change segmentation. A causal sequence of *retired* observations could be designed in a future worker with explicit entity grouping, availability timestamps, late-event policy and bounded state; periodic active-flow LSTM would require a new observation export contract. Do not claim existing real-time/offline sequence equivalence.


## Existing models and reproducibility

## Model-by-model status

| Model | Implementation/training/artifact | Architecture, inputs, outputs | Assessment |
|---|---|---|---|
| Random Forest classifier | No model/trainer/artifact found | Input order, classes, hyperparameters, partitions, persistence and inference undefined | ABSENT |
| XGBoost | No model/trainer/artifact found; not declared ML dependency | All training/inference/evaluation details undefined | ABSENT |
| LSTM | No model/trainer/artifact/sequence builder found | No sequence length, tensor shape, hidden dimensions, layers, loss, optimiser, padding/masking or prediction target | ABSENT |
| Supervised heterogeneous ensemble | No voting, weighting, stacking or fusion implementation found | No shared class space, calibrated probabilities, missing-model policy, conflict handling or disagreement output | ABSENT |
| Isolation Forest v1 | sklearn training/evaluation and saved artifacts | 3 continuous fields; negative score_samples scalar, thresholded anomaly | IMPLEMENTED EXPERIMENTAL |
| Isolation Forest v2 | sklearn controlled training, saved artifacts, pinned worker | 9 native fields; negative score_samples scalar, thresholded anomaly | IMPLEMENTED EXPERIMENTAL |
| Post-anomaly attack classifier | Ordered deterministic feature rules | Attack type, severity and categorical confidence | IMPLEMENTED HEURISTIC, not supervised ML |

Search covered source, tests, configurations and local model inventory. Optional torch/ONNX dependency declarations are not evidence of model code. No notebooks or supervised checkpoints were located in ML inventory. Isolation Forest is independent; no supervised ensemble exists to fuse with it. An ensemble of Isolation Forest trees is not the requested heterogeneous RF/XGBoost/LSTM ensemble.

## v1 baseline

`ml/src/intriqo_ml/models/isolation_forest.py` defines `FEATURES`, `DEFAULT_MODEL_PARAMETERS`, `load_split`, `_fit_phase`, `_evaluate_phase`, `run_experiment`. Ordered inputs: duration_seconds, packet_count, packets_per_second. Parameters: 300 estimators, max_samples auto, contamination auto, random_state 42, n_jobs −1. Training population is BENIGN only; labels are evaluated separately. Loaded float64 matrix becomes float32 for sklearn. No preprocessing in this experiment; dataset preparation supports train-only standardisation but baseline manifest gates its expected contract.

Validation selects max recall under 1% benign FPR, ties by F1, lower FPR, higher threshold, with no-alert candidate (`:370–426`). Score is `-model.score_samples`, not predict/probability; threshold is inclusive. Persistence uses joblib plus model metadata, schema, fit/evaluation manifests and hashes (`:1035–1136`). Test evaluation loads the locked run and does not select a new threshold. Invalid/nonfinite inputs are rejected, not imputed. No HPO, repeated-seed CV, class reweighting, supervised class calibration, SHAP or LSTM preprocessing exists here.

Saved baseline and reproduction model bytes are identical, SHA-256 `d5fd3fcd8913e7ccd77992de78405916cf98eda0fb34953bc228f94437860bba`, 2,155,869 bytes each. Metadata records historical source commit `049c21462cf82398bc45903a0be2b23ff6147eca`, 502635 BENIGN fitting rows and 421610 validation rows. This provides a traceable receipt chain and matching copies, not a fresh independently reproduced training run.

## Controlled native v2

`models/isolation_forest_v2.py:354–459` hardcodes corpus qualification to 26 scenarios, 12 captured files, 8 BENIGN/18 ATTACK scenarios, split counts 6/10/10 and 26 EXACT label alignments. `_fit_phase:892–928` fits six BENIGN rows; validation includes one BENIGN and nine ATTACK. Same 300-tree fixed estimator, no preprocessing, nine features from report 02. Validation chooses zero FP with maximal recall then highest threshold; if none detects attacks it falls back to maximum F1, lower FPR, higher threshold (`:580–608`). Threshold locking and test verification use manifests/hashes (`:1069–1121`).

Saved model: `ml/artifacts/models/controlled-v2/isolation-forest-v2/model.joblib`, 409037 bytes, SHA-256 `69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5`. Threshold 0.5153855054112947; threshold artifact hash `28ebd68f65e255e9c32aa433b609c4dc969402605d936b8d49c357c5979058b2`. Contract hash `67b96b59fce896ba33fdfd93cb445eeab901a2cee2c5b3347267622e0a140924`. All three independently hashed during audit, matching inference constants. All 19 manifest-listed local artifact hashes matched. Joblib was **not deserialized**; fitted-tree state was not independently inspected.

Important methodology nuance: `verify_corpus` reads all rows and alignment/quality including test before `_fit_phase`, although fitting/scoring uses only train/validation. Thus “test_data_accessed=false” is stronger than the execution path proves. It can mean no test scoring/selection; it cannot mean test bytes/labels were never read. This is not proof that test labels influenced threshold choice, but the receipt language needs correction before research use.

## Runtime

`inference_v2.MLConfig.from_env:165–194`, `LockedArtifactLoader.load:215–260`, verification helpers `:263–342`, and `MLDetector.detect:430–460` implement optional enablement, hash-before-load, metadata/order/parameter/fittedness validation, float32 (1,9) scoring and finite scalar output. Disabled → DEGRADED; artifact error → FAILED; inference exception → DEGRADED and subsequent inference unavailable until restart/reconstruction. No automatic reload/retrain or fallback classifier.

The default contract path at `inference_v2.py:171` uses `parents[3]`, resolving from this checkout to `ml/contracts/features/flow_features_v2.json`, whereas the actual file is repository-root `contracts/features/flow_features_v2.json`. Explicit configuration avoids this; direct enabled CLI with omitted contract override is broken in this layout. This is static path resolution, not an executed worker failure.

## Heuristic attack naming and confidence

`attack_classifier.py:97–252` first-match rules label SYN_FLOOD, UDP_FLOOD, AMPLIFICATION_ATTACK, PORT_SCAN, FIN_SCAN, DATA_EXFILTRATION, COVERT_CHANNEL or UNKNOWN_ANOMALY. It uses the nine features, not protocol or host-role metadata. Consequently it cannot establish UDP vs ICMP/TCP, exfiltration direction or application semantics. “No completed handshakes” is inferred from feature patterns, not the available native handshake flags. Unknown severity uses a hardcoded distance from the locked threshold. HIGH/MEDIUM/LOW confidence and investigation confidence constants are heuristic, not calibrated attack probabilities. No empirical validation of these multiclass labels was found.

## Tests and evaluation

Unit tests cover parsing, projections, input guards, baseline scoring/threshold selection, locked v2 loading, worker ledger/queue/failure paths and HTTP delivery. Integration tests cover C++ feature streams, corpus alignment/splits, model experiment receipts and replay. Tests often use synthetic fixtures or mocked estimators; they must not be counted as model accuracy validation. Report 06 enumerates evidence. No tests were run during this audit.


## Datasets and methodological constraints

## Inventory and evidence strength

| Dataset | Local evidence and status | Inputs/labels/identity | Provenance/licensing limitation |
|---|---|---|---|
| CICIDS2017 MachineLearningCSV-derived Parquet | Eight external parquet files present under `/run/media/rayan/Workspace/08_Datasets/cicids2017/machine_learning/`; repository has config, preparation code, historical receipts/model results | Recorded 79 columns incl Label; native-compatible projection only duration/count/rate. This subset lacks flow IDs/IPs/timestamps according to recorded audit | Official UNB URL is configured, but conversion chain/current full data integrity not independently reconstructed; no dataset licence grant inferred from repository code licence |
| Corrected CICIDS2017 | Referenced in dataset discussion; no corrected corpus/adapter/checkpoint located | No verified local schema/class counts | Absent from inspected dataset locations |
| CSE-CIC-IDS2018 | Metadata-only verification JSON, status BLOCKED_ON_LABEL_ALIGNMENT; receipt says no object bodies downloaded | Schedules/PCAP/log candidate, not enrolled rows | Historical source/licence claims only; no current remote verification |
| UNSW-NB15 | Discussed candidate, no implemented adapter or local corpus found | Not verifiable | Not present in inspected repository/data locations |
| NF-UQ-NIDS family | Discussed candidate, no implemented adapter or local corpus found | NetFlow fields cannot automatically substitute for native packet semantics | Not present in inspected repository/data locations |
| IoT-23 | Verification receipt records one bounded scenario acquisition and later integrity/alignment block | Zeek-derived analyst labels; no qualified native training corpus | Receipt records CC BY 4.0 and official-linked source; current external files not independently established |
| Controlled v2 custom traffic | Local enrolled manifests, 26 native feature rows, label metadata, replay reports; 12 capture identities | 6 train BENIGN; validation/test each 1 BENIGN +9 ATTACK. Native first/last times, tuple, capture/group/scenario/label IDs | Controller-generated lab ground truth; not public production traffic; raw capture chain not fully rehashed by this audit |
| Prototype/fixture traffic | C++/Python fixture builders and small prototype exports present | Synthetic feature/packet data | Engineering correctness tests, not independent research population |

Top-level datasets/pcaps directories do not contain public traffic corpora. Local ML artifacts are ignored/untracked (`git ls-files ml/artifacts` returned no entries). Report 09 lists artifact paths. Never equate a filename containing `.pcap_ISCX.csv.parquet` with raw packets.

External parquet observed byte sizes: Monday 57011041; Tuesday 45553171; Wednesday 67414946; Thursday afternoon 24090104; Thursday morning 17249369; Friday DDoS 22188516; Friday PortScan 15688379; Friday morning 19352181. File presence/size verified; row contents were not reopened. Historical reconstruction receipt `ml/artifacts/feature-analysis/v2/cicids2017_reconstruction_status.json` supplies further footer/hashing observations, not new audit measurements.

## Preparation and partitioning

`datasets/config.py:19–35,95–150` fixes feature vocabulary, source and capture-day assignments; forbids a day crossing splits. Dev config assigns Monday train_normal, Tuesday validation, Wednesday test. Target proportions are descriptive; this is not a random 60/20/20 row split. Labels remain metadata, no shuffling/SMOTE/oversampling. Missing/nonfinite/negative/impossible counts/durations/rates are rejected (`datasets/mapping.py:87–177`). Zero-duration rows are rejected by CIC mapping, while native zero-duration flows are legal with zero rate: a distribution mismatch.

Duplicate policy is exact complete row within source file; fingerprint includes path and label (`prepare.py:255–258`). It does not globally remove label-agnostic duplicates across files/splits. It may remove real repeated flows when source identity is absent and change class distributions. Preparation makes two passes, records rejections/provenance/quality and checks consistency; optional standardisation fits train only (`:410–426,461–569`). Test statistics may be exported (`cicids2017-dev.json include_test_statistics=true`); keep exploratory inspection separate from sealed evaluation.

Saved baseline metadata records train 502635 BENIGN; validation 412460 BENIGN/5931 FTP-Patator/3219 SSH-Patator. Saved test receipt reports 416715 BENIGN and 193756 attacks. Documentation breaks attacks into Hulk 172846, GoldenEye 10286, slowloris 5385, Slowhttptest 5228, Heartbleed 11; these totals are historical report values, not recomputed raw-source counts. No known local class distributions are assigned to absent datasets.

## Feature compatibility matrix

| Candidate source feature | Native target | Status/reason |
|---|---|---|
| CIC Flow Duration µs | duration_seconds | Mapped / 1e6, but timeout/session semantics still differ |
| Total Fwd + Backward Packets | packet_count | Mapped aggregate, direction invariant; extractor retention differs |
| Flow Packets/s | packets_per_second | Mapped only finite/nonnegative and consistent with N/D |
| CIC payload length totals/means | native byte_count/mean_ipv4_packet_bytes | Incompatible units/meaning: IPv4 total length includes IP headers |
| CIC original SYN/FIN/RST counts | native flags/fractions | Excluded in code; historical extractor defects and semantics need verification |
| CIC backward packet fraction | minor_direction_packet_fraction | Algebra possible but not implemented in current CIC adapter; direction/flow lifecycle audit required |
| CIC Flow IAT Std | flow_iat_std_seconds | Not safely mapped without proving population/sample divisor, ordering, units and retirement semantics |
| NetFlow bytes/packets/time | native counts/rates | Candidate only; exporter sampling, direction, length and timeout semantics not verified |
| Raw qualified IPv4 PCAP | all native v2 fields | Strongest implementation parity: replay same C++ path; capture loss, clock and segmentation still need qualification |
| Label/attack schedule/day/flow ID | target/provenance | Exclude from model inputs; partition and alignment evidence only |

## Native replay and label integrity

`native_v2_eval/replay.py:55` invokes engine replay and checks shutdown/counters. `alignment.align_record:87–213` matches experiment ID + directional tuple + interval; only exact tuple and exactly equal first/last timestamps are eligible. Multiple overlaps become AMBIGUOUS, no candidate UNKNOWN, partial overlap PARTIAL; never silently label unmatched as benign. Strict equality improves conservatism but can select artificial easily aligned flows and reject real traffic, causing selection bias. Directional matching can reject reverse-first captures.

`native_v2_eval/splits.py:36–111` checks capture group, parent capture, PCAP hash, source-label identity and duplicate native row identity across splits. Repeated feature vectors are intentionally reported as representation collisions, not automatically disallowed. Capture separation alone does not enforce temporal train-before-validation-before-test order or independence of shared lab generators/hosts. V2 verifier is experiment-specific (26/12/6/10/10), not a general dataset registry.

Labelled replay can become reliable if raw bytes and extraction settings are immutable, labels are independently justified, clocks and first-observed direction are understood, ambiguous/unlabelled coverage is quantified, capture losses are reported, and all splits are assigned at capture/session level before feature/sequence selection. Full-flow vectors cannot be used as early-warning inputs. Replaying until EOF produces shutdown_flush aggregates where live execution may wait another 60 s or indefinitely; evaluate observation-availability time, not just packet last_seen.

## Scientific risks

Small lab sample, one benign validation/test flow, common generator/topology, target-label selection, feature collisions, class-dependent duplicate removal, unverified capture-ground-truth reconstruction, and misleading test-access receipt wording constrain claims. No public cross-dataset trained evaluation exists in the inspected implementation. Row-order reshaping into LSTM would invent chronology. A class label or score must never become policy authority. Existing artifact reports describe historical external source availability; they do not authorise downloads or establish current licensing.


## Training-to-inference integration boundary

## Transport and schemas

The engine does not call a model RPC and receives no ML response. It optionally appends one schema-selected JSON record per retired flow to a bounded regular-file JSONL sink. The independent Python worker tails/reads v2 only. `ml_worker.py:78–156` handles physical line limits and partial lines; `flow_features_v2.py:140–174` validates the wire record. This is local file transport, not FIFO, REST feature scoring, shared-memory IPC or embedded Python.

Input envelope is `schema_version`, `metadata`, `measurements`, `timing`, `features`. V1 has `features` native measurements; v2 keeps those under `measurements` and uses nine projected inputs. Strict field order for vectorisation is in report 02; JSON object order itself is irrelevant. Source paths: C++ serializer `flow_feature_record.cpp:217–257`, v2 serializer `flow_feature_record_v2.cpp:47–96`, Python projection `flow_features_v2.py:224–228`.

The scorer returns `MLDetectionResult` containing detector/model version, engine/flow IDs, anomaly score, threshold, anomaly bool, feature schema, inference time and model/threshold hashes (`inference_v2.py:350–379`). Worker emits only anomalies as SecurityEvent objects, enriching with heuristic attack type and categorical confidence (`ml_worker.py:367–387,556–605`). There is no implemented `ML_CLASSIFICATION` producer/typed consumer. The API's arbitrary nonblank event_type can store such a string, but does not implement its semantics.

## Sanitized source-derived examples

The following is a constructed valid-shape two-packet UDP flow, not captured traffic or an executed prediction. Timestamps/addresses/identities are illustrative. N=2, B=80, D=1, one packet each direction; one IAT gap means std=0.

```json
{"schema_version":"flow_features.v2","metadata":{"engine_instance_id":"00000000-0000-4000-8000-000000000001","flow_id":"1","first_seen":"2026-12-14T00:00:00.000000000Z","timestamp":"2026-12-14T00:00:01.000000000Z","export_reason":"idle_expired","network":{"src_ip":"192.0.2.1","dst_ip":"198.51.100.2","src_port":40000,"dst_port":53,"protocol":"UDP"}},"measurements":{"packet_count":2,"byte_count":80,"duration_seconds":1.0,"bytes_per_packet":40.0,"packets_per_second":2.0,"bytes_per_second":80.0,"fwd_packet_count":1,"rev_packet_count":1,"fwd_byte_count":40,"rev_byte_count":40,"syn_count":0,"fin_count":0,"rst_count":0,"initial_syn_count":0,"syn_ack_count":0,"ack_count":0,"tcp_handshake_started":false,"tcp_syn_ack_seen":false,"tcp_handshake_completed":false},"timing":{"policy":"capture_order_nondecreasing_population.v1","gap_count":1},"features":{"duration_seconds":1.0,"packet_count":2,"packets_per_second":2.0,"minor_direction_packet_fraction":0.5,"mean_ipv4_packet_bytes":40.0,"ipv4_direction_byte_imbalance":0.0,"syn_packet_fraction":0.0,"fin_packet_fraction":0.0,"flow_iat_std_seconds":0.0}}
```

Output template derived from `_event_payload`; placeholders deliberately avoid inventing a model prediction:

```json
{"event_id":"<uuid5 derived from engine|flow|detector|model hash>","event_type":"ML_ANOMALY","severity":"<heuristic severity>","timestamp":"<inference UTC time>","source_address":"192.0.2.1","destination_address":"198.51.100.2","description":"<heuristic description>","details":{"detector":"isolation_forest_v2","detection_source":"ML","attack_type":"<heuristic label>","confidence":"<HIGH|MEDIUM|LOW>","result":{"detector":"isolation_forest_v2","model_version":"controlled-v2/isolation-forest-v2","engine_instance_id":"00000000-0000-4000-8000-000000000001","flow_id":"1","anomaly_score":"<actual finite model score>","threshold":0.5153855054112947,"is_anomaly":true,"feature_schema_version":"flow_features.v2","inference_timestamp":"<UTC time>","model_sha256":"<verified model hash>","threshold_sha256":"<verified threshold hash>"}}}
```

Score placeholder must be a JSON number in a real payload. There is no engine response. Optional HTTP POST `/api/v1/events` expects status 201 and echoed event fields, plus server `ingested_at` and linked IDs. Duplicate example: `{"error":{"code":"DUPLICATE_EVENT","message":"..."}}` with HTTP 409. Transport then GETs the ID and verifies matching details/time before acknowledging duplicate (`ml_transport.py:196–311`).

## Isolation, backpressure and failure

Default worker queue 256; overflow drops rather than blocking producer. Follow poll default 0.05 s; shutdown default 30 s; no hard per-call sklearn execution cancellation. Inference/delivery use a consumer thread; a slow HTTP call reduces drain rate. SQLite WAL/FULL ledger cap defaults 100000, non-evicting, primary key engine/flow/detector/model hash. Reserve occurs before output and send: crash-after-reserve and delivery failure permanently suppress replay under that identity. This is at-most-once decision reservation and best-effort delivery, not exactly-once or durable event outbox. Ledger also stores benign decisions and eventually stops admitting new ones. Input rotation/truncation/cursor recovery is not a durable stream protocol.

HTTP timeout default 5 s, max attempts default 1 (configurable 1–5); bounded transient retry on request failures, 408/425/429/5xx; no redirect following, response body cap 64 KiB. Missing artifacts/disabled worker do not silently fabricate predictions. Inference failure degrades detector and needs operator/process recovery. Feature-stream failure is isolated from rule detection; rule event-sink failure is a separate condition that can stop engine capture. The local launcher handles ML readiness failure by warning and continuing deterministic IDS without feature streaming (`scripts/start-intriqo.sh:105–113`); earlier configuration validation may still reject missing artifact files.

## Control plane and agents

Event JSONB persists metadata; server does not independently recompute model score or validate a model registry signature. Event schema validates nonblank strings, severity and bounded details, but is weaker than a strict UUID/IP/timestamp/ML-receipt semantic validator (`schemas/events.py:19–52`). Treat authenticated sensor metadata as claimed evidence, not established truth.

ML anomalies do not auto-correlate or auto-dispatch (`correlation_service.py:79–80`, `event_service.py:96–119`). Dashboard analyst promotion links/creates incident and then Investigation. Existing investigation reads locked receipt without changing the detector decision (`agents/.../investigation/agent.py:1185–1223`). Generic details/evidence can carry future explanations/disagreement within byte limits, but typed normalization, prompts and UI would need explicit semantics; unknown fields are not automatically operationally consumed. Worker currently omits full feature vector, ports and original first/last timestamps from its event; inference time is the top-level timestamp, so delayed events may correlate poorly with packet-time rule events.

## Minimum package and integration constraints

Current loader only accepts the exact locked joblib, threshold JSON, feature_schema.json, model_metadata.json and contract hash, nine inputs, sklearn IsolationForest and fixed parameters. Configured alternate hashes are explicitly rejected (`inference_v2.py:222–225`). Replacing it with trained RF/XGB/LSTM therefore requires future versioned loader/worker adaptation; no truthful promise of zero code changes is possible. Preserve the architectural boundary: offline training produces immutable trusted artifacts; worker validates package, handles bounded inference and emits versioned evidence; engine remains deterministic and policy remains independent.

A future package should bind model versions/hashes, feature schema/order/dtypes/units, preprocessing fitted only on training, label vocabulary/order, calibrated probability semantics, supervised ensemble and independent anomaly contracts, temporal grouping/window/reset/masking specification, training provenance/split hashes, dependency lock, reproducible evaluation receipts and resource limits. Add artifact promotion/rollback and per-observation identity. These are requirements, not implemented features.


## Verified saved evaluation and testing limits

## Verification performed

Read source/tests/reports, enumerated artifact files, hashed three models and v2 contract/threshold, and checked 19 v2 artifact-manifest entries: all matched local bytes. No imports/deserialisation of model artifacts, training, inference, pytest, CTest, frontend test/build, network probe or DB test was run. Historical test receipts describe their own runs; their current-commit provenance is not established. No current test pass is claimed.

## Saved model evaluation

| Experiment / split | TP | TN | FP | FN | Precision | Recall | F1 | FPR | Balanced accuracy | ROC-AUC | AP (“PR-AUC”) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CIC v1 validation | 2 | 410586 | 1874 | 9148 | .0010660981 | .0002185792 | .0003627789 | .0045434709 | .4978375542 | .7648450670 | .0470994503 |
| CIC v1 test | 20 | 414723 | 1992 | 193736 | .0099403579 | .0001032226 | .0002043235 | .0047802455 | .4976614886 | .8390730169 | .6209959514 |
| Controlled v2 validation | 9 | 1 | 0 | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 1 |
| Controlled v2 test | 9 | 1 | 0 | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 1 |

Sources: `ml/artifacts/models/cicids2017/isolation-forest-baseline/{validation_metrics,test_metrics}.json` and `ml/artifacts/models/controlled-v2/isolation-forest-v2/{validation_metrics,test_metrics}.json`. These JSON values were read, not recomputed by model inference. Baseline reproduction file hashes match original model. Methods: fixed 300-tree benign-only IF; v1 three-feature capture-day split and validation FPR cap; v2 nine-feature controlled capture split, zero-FP validation selection. See report 03. `confusion_metrics` at `ml/src/intriqo_ml/models/isolation_forest.py:235–291` computes precision, recall, binary F1, specificity, balanced accuracy, FPR, ROC-AUC and sklearn average precision. “PR-AUC” means average precision, not trapezoidal area. Binary F1 is not macro/weighted multiclass F1.

Not established in the inspected experiment reports: calibrated accuracy interpretation, macro/weighted F1, MCC, calibration error/Brier, cross-dataset trained evaluation, ablations, repeated seeds, statistical significance or confidence intervals. FNR/accuracy could be derived from confusion counts, but are not reported here as independently measured outputs. Single-benign zero-FP evidence cannot establish a low production false-positive rate.

## Saved performance evidence

Controlled v2 metadata: training_seconds=0.8479068909982743; validation_scoring_seconds=0.025606948001950514; test_scoring_seconds=0.0244340569988708 for ten test flows; model size 409037 bytes; peak RSS=747712512 bytes. This is experiment-process peak RSS, not serving-model incremental RAM. Batch scoring does not establish per-record end-to-end latency.

`docs/evaluation/phase8/measurements.json` records two output-only ML inferences with mean 0.020728855999550433 s and max 0.02165364599932218 s; no HTTP delivery. Too few samples for a latency SLA. `docs/evaluation/phase7-performance.json` records five parsed-packet pipeline microbenchmarks, roughly 2.67–3.97 million packets/s, and policy median .1795435 ms / p95 .910405 ms over 1000 samples. Its stated scope excludes live capture/network/DB/LLM; it is not full-system throughput. Scenario-stage times are separate measurements and must not be merged into that microbenchmark claim.

Benchmark capabilities: engine runtime/pipeline benchmark executables, state soak, `scripts/benchmark/runtime_benchmark.py`, `flow_feature_benchmark.py`, `syn_flood_benchmark.py`, reliability and sink-stall probes. Live NIC loss, representative mixed load, resource contention, feature drop rates, process restarts, p95/p99 availability-to-event latency, CPU/RAM and sustained ML throughput remain required on target deployment hardware.

## Test taxonomy

| Category | Existing evidence | Limit |
|---|---|---|
| Unit | C++ parser/flow/features/detectors/transport; Python schemas/auth/policy/agents; frontend utility/client/workflow tests | Assertions inspected, not run |
| Integration | C++ capture/lifecycle/queued delivery; CP PostgreSQL workflows/migrations; native v2 corpus/replay/model experiments | Some require external binary/dataset/disposable DB |
| End-to-end | tests/e2e runtime stack, vertical slice, ML integration, capture, token refresh, demo topology | May start services or traffic; not run |
| Security | CP privilege escalation/RBAC/production/renewal/migration tests; agent evidence scope; parser bounds/hash guards | Not a penetration test or formal proof |
| ML training | Isolation Forest fit/evaluate fixtures | No RF/XGB/LSTM training coverage |
| Data validation/leakage | dataset mapping, train-only preprocessing, capture/group/hash split tests, ambiguous alignment tests | Does not prove population representativeness |
| Feature extraction | C++ v1/v2 lifecycle and Python cross-boundary fixtures | No general packet-level equivalence to public extractor |
| Inference/serialization | locked artifact gates, worker/ledger/transport tests; joblib experiment round trips | New model family/version acceptance absent |
| Performance | explicit benchmark scripts and saved measurements | Not CI performance regression gates |
| Regression | test suites across services, migrations and contracts | Current checkout execution unverified |

## CI weaknesses from source

`.github/workflows/frontend.yml` masks typecheck/lint/test failures with `|| true` (build is separate); `ci.yml` also masks frontend lint/tests. Security dependency audits mask failures and Python audit input is generated from human-readable pip dry-run output rather than a reliable resolved requirements file. `python.yml`/`ci.yml` invoke ruff/mypy for agents although agents dev extras list pytest/coverage only; clean job tool availability is not guaranteed. CI ML boundary job installs only pytest/Pydantic while collecting `ml/tests`; model tests import joblib/NumPy/matplotlib and worker tests import the sklearn-backed inference module without skip guards, so the declared minimal install is insufficient for clean collection (`ml/tests/unit/test_isolation_forest.py:11–16`, `test_ml_worker.py:14–15`). No trustworthy comprehensive ML gate is demonstrated.

C++ ASAN workflow configures `cmake -S engine`, whereas sanitizer options are applied in root CMakeLists; engine CMake does not apply that option. Thus its name does not prove sanitised binaries. Control-plane integration fixtures require explicit disposable TEST_DATABASE_URL and can create/drop/clear DB structures; this audit intentionally did not execute them.

## Historical JUnit receipt inventory

Counts below are parsed from saved XML, not fresh results; skipped tests are included in total.

| Saved XML | Tests | Failures | Errors | Skipped |
|---|---:|---:|---:|---:|
| `docs/evaluation/phase821/full_suite_junit.xml` | 434 | 0 | 0 | 8 |
| `docs/evaluation/phase821/security_suite_junit.xml` | 74 | 0 | 0 | 0 |
| `docs/evaluation/phase83/agents_junit.xml` | 373 | 0 | 0 | 1 |
| `docs/evaluation/phase83/full_suite_junit.xml` | 434 | 0 | 0 | 0 |
| `docs/evaluation/phase84/agents_junit.xml` | 373 | 0 | 0 | 1 |
| `docs/evaluation/phase84/full_suite_junit.xml` | 479 | 0 | 0 | 0 |
| `docs/evaluation/phase85/full_suite_junit.xml` | 479 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-86b.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-rc4.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit-rc5.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-agents-unit.xml` | 372 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-integration-rc4.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-integration-rc5.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-integration.xml` | 346 | 0 | 0 | 8 |
| `docs/evaluation/phase86a/junit-cp-unit-86b.xml` | 138 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit-rc4.xml` | 139 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit-rc5.xml` | 153 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-cp-unit.xml` | 138 | 0 | 0 | 0 |
| `docs/evaluation/phase86a/junit-frontend.xml` | 32 | 0 | 0 | 0 |


## Recommended development order and unresolved decisions

## Architectural constraint

Keep offline data preparation/training independent from production inference. Preserve the C++ capture/rule engine, regular-file feature boundary, isolated worker, authenticated event ingestion, analyst/agent evidence workflow and fail-closed policy. New models require scoped versioned adapters; the present pinned loader cannot accept them unchanged. Do not silently broaden action capability or automatic ML incident admission.

## Reuse, refactor, build

| Reuse | Refactor in a future implementation | Build from scratch |
|---|---|---|
| Native C++ parser/flow/extraction tests and v1/v2 contracts | Qualify parsing coverage and observation-time lifecycle against chosen data | RF and XGBoost supervised training/inference |
| Strict bounded Python feature validators | Experiment-specific 26-row corpus verification into configurable immutable qualification | Genuine temporal LSTM and causal sequence state |
| Capture alignment status and provenance manifests | Label alignment policy for independently labelled traffic; quantify partial/unmatched coverage | Heterogeneous calibrated ensemble/fallback/disagreement |
| Train-only transform and grouped split concepts | Immutable split registry with temporal/host/session checks and sealed test access | HPO/nested or grouped validation methodology |
| IF baseline, threshold-selection and score convention | Versioned package loader/promotion/rollback instead of one hardcoded hash | Calibration/uncertainty/explainability evaluations |
| Worker bounds, state metrics and HTTP verification | Durable decision delivery/cursor/retention requirements, availability timestamps | Cross-dataset and statistical research harness |
| Event details, finding evidence and audit | Typed ML explanation/version semantics and clear UI confidence labels | Research-grade experiment tracking and publication materials |

## Ordered development and acceptance requirements

1. **Observation contract first.** Choose retired-flow classification or bounded causal temporal windows. Specify entity grouping, timestamp vs availability time, tie/late handling, partial flows, inactivity/eviction/reset and privacy exclusions. No final-flow feature may leak into earlier windows.
2. **Data qualification.** Record original source/licence/version/content hashes and conversion chain; audit capture losses, parser exclusions, duplicate policies, mixed-label flows and unmatched labels. Freeze capture/session/day/host split assignments before feature learning; embargo overlapping temporal windows. Never infer benign from unknown.
3. **Standalone training package.** Pin dependencies, seeds, split manifests, class label ordering and feature schema. RF/XGB train on identical observation targets; fit scalers/imputers only on training; document class weighting/resampling without crossing partitions. Validate labels/classes missing from splits.
4. **Independent IF.** Train benign population representative of deployment; threshold from validation normal traffic/error budget, keep score convention explicit, distinguish novelty from attack class. Preserve independent ML_ANOMALY event semantics.
5. **Temporal LSTM.** Record tensor convention `(batch,time,features)`, sequence length/stride/grouping, target at decision time, hidden dimensions/layers/dropout/loss/optimiser, padding/mask and cold-start policy. Split before window construction. Do not treat CSV adjacency as time. Demonstrate identical online/offline sequence outputs for a timestamped fixture including late arrivals and resets.
6. **Ensemble.** Establish same observation and class space across participants. Choose weighted soft voting or stacking through validation evidence, not arbitrary weights. Stacking needs out-of-fold training predictions. Calibrate on held-out training/validation protocol; specify conflict, abstention, unavailable-model and disagreement handling. Never include IF score as supervised class probability without a separately justified fusion experiment.
7. **Evaluation.** Accuracy, macro/weighted F1, per-class precision/recall, balanced accuracy, MCC, FPR/FNR, ROC/AP, confusion matrices and calibration. Freeze thresholds before test. Include temporal/cross-dataset tests, multiple seeds, grouped bootstrap confidence intervals, ablations and simple comparators. Explain limitations and negative results.
8. **Artifact package.** Trusted serialization, hashes, feature schema/order, dtypes, preprocessing, label maps, sequence spec, calibrated threshold/ensemble versions, training receipt, dependency lock and measured resources. Loader verifies before admission; rejected package does not interrupt rule detection. Use explicit contract path and version migration.
9. **Serving qualification.** Include flow-retirement delay, queue/drop rates, sustained CPU/RAM, p50/p95/p99 latency, maximum thread/runtime costs, restart/duplicate/delivery behavior and model rollback. Benchmarks must state hardware/input distribution and separate offline batch from streaming latency.
10. **Evidence integration.** Persist observation timestamps and model metadata, optional explanations and disagreement within details bounds. Update typed agent interpretation/UI without assigning action authority to a model. Explicitly retain analyst promotion or obtain a separately reviewed future policy decision for any admission change.

## Unresolved decisions

Prediction unit/horizon; acceptable detection delay and false-alert budget; supported protocols/link types; available independently labelled PCAPs and licences; required multiclass taxonomy; temporal grouping key/privacy rules; target CPU/RAM/rate; whether worker delivery must be durable; artifact distribution source; permitted model upgrades and target environment. These decisions are requirements for later development, not reasons to change source during this audit.


## Source excerpts for decisions that must not be guessed

`engine/src/pipeline/pipeline_impl.cpp:66`

```text
66: void PipelineImpl::retire(const flow::NetworkFlow& flow, std::exception_ptr& callback_error,
67:                           features::FlowExportReason reason) {
68:     // Evaluate while the detector still remembers this ID, avoiding a recount.
69:     evaluate(flow, callback_error);
70:     detector_->retire_flow(flow.flow_id);
71:     export_features(flow, reason);
72: }
```

`engine/src/features/flow_feature_record_v2.cpp:17`

```text
17: FlowFeaturesV2 project(const FlowFeatureRecord& r, double std_seconds) {
18:     const auto& f = r.features;
19:     // Subtract the smaller unsigned counter from the larger before conversion.
20:     const auto difference = std::max(r.fwd_byte_count, r.rev_byte_count)
21:                           - std::min(r.fwd_byte_count, r.rev_byte_count);
22:     return {f.duration_seconds, f.packet_count,
23:         f.duration_seconds > 0 ? static_cast<double>(f.packet_count) / f.duration_seconds : 0.0,
24:         fraction(std::min(r.fwd_packet_count, r.rev_packet_count), f.packet_count),
25:         fraction(f.byte_count, f.packet_count), fraction(difference, f.byte_count),
26:         fraction(f.syn_count, f.packet_count), fraction(f.fin_count, f.packet_count),
27:         std_seconds};
```

`ml/src/intriqo_ml/inference_v2.py:222`

```text
222:         if config.expected_model_sha256 != LOCKED_MODEL_SHA256:
223:             raise ArtifactLoadError("configured model hash is not the locked v2 hash")
224:         if config.expected_threshold_sha256 != LOCKED_THRESHOLD_SHA256:
225:             raise ArtifactLoadError("configured threshold hash is not the locked v2 hash")
```

`ml/src/intriqo_ml/ml_worker.py:570`

```text
570:         try:
571:             reservation = self.ledger.reserve(result)
572:         except (OSError, sqlite3.Error):
573:             self.stats.add("ledger_failures")
574:             return
575:         if reservation == ReserveStatus.ALREADY_RESERVED:
576:             self.stats.add("decisions_duplicate")
577:             return
578:         if reservation == ReserveStatus.CAPACITY:
579:             self.stats.add("ledger_capacity_drops")
580:             return
581:         self.stats.add("decisions_reserved")
582:         if not result.is_anomaly:
583:             return
584:         self.stats.add("anomalies")
585:         payload = _event_payload(result, record)
```

`control-plane/src/intriqo/services/correlation_service.py:79`

```text
79:     if event.event_type.strip().upper() not in CORRELATABLE_EVENT_TYPES:
80:         return None
```

`control-plane/src/intriqo/policy/engine.py:15`

```text
15: # Capabilities are code-owned, not declared by an agent or a policy document.
16: EXECUTION_CAPABILITIES = frozenset()
17: KNOWN_ACTIONS = frozenset(ACTION_SCHEMA["properties"]["action_type"]["enum"])
```

## Inferences and limits to preserve

Retirement-only exports imply unbounded detection delay for continuously active flows without eviction/shutdown; this is a source-derived consequence, not a live measurement. Six benign training flows imply poor evidence for real-world coverage, not proof that every prediction is wrong. The parser has no fragment-offset handling, but this audit did not demonstrate exploitation. Hash agreement establishes bytes/receipt consistency, not scientific correctness or independent training reproduction. The default feature-contract path resolves incorrectly in this checkout unless overridden; no worker was launched to test it.

Remaining external uncertainties: full raw capture availability/integrity and independent labels; present package compatibility; production configuration and identity deployment; exact current test health; acceptable false-alert rate and observation horizon. Read `09_EVIDENCE_INDEX.md` for paths and coverage; `07_PUBLICATION_READINESS.md` for area-by-area ratings.

## Additional control-plane and action details

Incident progression is OPEN → INVESTIGATING → CONTAINED → RESOLVED → CLOSED; FALSE_POSITIVE can terminate the first three states (`services/incident_service.py:35–55`). Agent visibility is task/lease scoped by `auth/agent_scope.py:25–91`, beyond role checking. Server finding validation and DB scope trigger constrain event/incident references. Workflow order is Investigation → Threat Intel → Correlation → Response, with stored prerequisites, retry limits and cancellation on closed incidents.

Action request v2 catalogue: REVIEW_INCIDENT, PRESERVE_EVIDENCE, INCREASE_MONITORING, NOTIFY_ANALYST, BLOCK_IP, RESTRICT_CONNECTION, TEMPORARY_NETWORK_RULE, RATE_LIMIT_SOURCE, ISOLATE_HOST, INVESTIGATE_ENDPOINT, REVIEW_CREDENTIALS, ESCALATE_SEVERITY, WATCHLIST_INDICATOR, ADDITIONAL_LOGGING (`contracts/actions/action_request_v2.json:70–86`). All remain proposals because operational capabilities are empty. Human review rejects stale/changed context and requires independently authenticated reviewer role; no execution endpoint was established.

The legacy `frontend/dashboard/src/services/api.ts:12` calls `/api/v1/health`, whereas active API health is `/health`; active dashboard uses the separate `src/api/` client. Treat this as duplicate/legacy helper inconsistency, not proof that current health UI fails.

## Final audit verification

All eleven requested reports exist. Evidence-index source anchors were checked for existing files and valid line numbers. The v2 model/threshold/contract hashes match pinned constants, and all 19 artifact-manifest entries match local bytes. Git diff outside `docs/ml_audit/` is empty; final status contains only the new audit directory. No current tests, service execution, training, installs, downloads, commits or pushes were performed.
