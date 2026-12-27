# Final architecture audit

This audit compares the original Intriqo diagram with the Phase 7D implementation. It carries forward verified Phase 7C observations and updates the policy, approval and execution boundaries with the Phase 7D exercise. Each row states its verification scope. [Phase 7C baseline](PHASE_07C_HANDOFF.md) · [Phase 7D handoff](PHASE_07D_HANDOFF.md)

| Diagram feature or connection | Status | Implementation and verification |
| --- | --- | --- |
| L0 → L1 synthetic packets | Implemented and verified | The native synthetic source processed 20 packets and emitted one deterministic `PORT_SCAN` to FastAPI. [Synthetic capture](../../engine/src/capture/synthetic_source.cpp) |
| L0 → L1 PCAP replay | Implemented and verified | Native replay parsed 13 development fixture packets and retired five flows on expiry or EOF. [PCAP capture](../../engine/src/capture/pcap_source.cpp) |
| L0 → L1 live NIC, TAP and SPAN | Implemented but not verified | The libpcap live adapter opens a selected interface. TAP and SPAN are external ways of delivering traffic to that interface. This exercise used offline input. [Live capture](../../engine/src/capture/live_source.cpp) |
| L1 C++20 capture, parsing, flow table, feature extraction and detector registry | Implemented and verified | The built pipeline parsed both inputs, maintained flows, routed detector observations and serialized native `flow_features.v2` at retirement. Producer counters confirmed five feature writes and zero drops. Engine tests cover parsing, flow lifecycle, feature export and detector behavior. [Pipeline](../../engine/src/pipeline/pipeline_impl.cpp) · [Engine entry point](../../engine/tools/engine_main.cpp) |
| L1 PortScan, UDPScan and SynFlood | Implemented and verified | PortScan was observed through HTTP in the demonstration. UDPScan and SynFlood were verified at component level by the engine regression suite. The UDP registration shares the scan detector implementation. [Detector registration](../../engine/tools/engine_main.cpp) |
| L1 → L1b optional process and native export | Implemented and verified | The engine wrote an append-only staging file and the separate worker consumed all five native rows. The supervised worker is an explicit optional invocation. [Demonstration harness](../../scripts/validation/fyp_checks.py) |
| L1b RF, XGBoost, LSTM and soft vote | Implemented and verified | Candidate A ran RF on CPU and XGBoost and LSTM L16 on CUDA. Five valid results used `F1-no-IAT.v1` and cutoff `0.38190826773643494`. Component tests cover receipt order, resets, cold starts and abstention. [Worker](../src/intriqo_ml/shadow_worker.py) |
| L1 → L2 deterministic SecurityEvent REST | Implemented and verified | The engine bearer credential authenticated through the existing event route. The event was validated and persisted, and the trusted actor was eligible for incident correlation. [Event routes](../../control-plane/src/intriqo/api/v1/events.py) |
| L1b → L2 ML_CLASSIFICATION REST | Implemented and verified | The dedicated authorized actor sent five advisory observations with stable IDs. PostgreSQL-backed readback and React showed all five. Security event, incident and specialist task counts stayed at one, one and four after ML ingestion. [Event schemas](../../control-plane/src/intriqo/schemas/events.py) · [Event service](../../control-plane/src/intriqo/services/event_service.py) |
| L2 FastAPI + PostgreSQL validation, deduplication, RBAC and audit | Implemented and verified | Alembic applied on a fresh DB. Schema, actor/type checks, uniqueness, replay and audit were exercised by the control-plane suite. The demonstration used restricted runtime credentials, emitted 76 audit records, and tested unauthorized, revoked, expired and oversized requests. Readiness failed for incorrect migrations and during an induced database dependency failure. [Event repositories](../../control-plane/src/intriqo/repositories/events.py) |
| L2 incident correlation and persisted workflow | Implemented and verified | One deterministic event admitted one incident and one four-stage workflow. History remained after API restart. Automatic admission of new specialist workflows is an explicit configuration setting. [Workflow service](../../control-plane/src/intriqo/services/workflow_service.py) |
| L2 ↔ L3 scoped task leases and accepted findings by REST | Implemented and verified | Four independent specialist identities leased and submitted findings. There were zero manual specialist task creation calls. The harness stopped the threat-intel process, restarted the API and completed the persisted workflow with a replacement worker. Suites cover routing, lease expiry, validation, retries and idempotent submission. [Workflow routes](../../control-plane/src/intriqo/api/v1/workflows.py) · [Lease client](../../agents/src/intriqo_agents/orchestrator/lease.py) |
| L3 deterministic investigation, threat-intel, correlation and response | Implemented and verified | Investigation returned `SUCCESS`. The other three checks returned `INCONCLUSIVE` on the synthetic evidence and the workflow ended `PARTIAL` with all four findings accepted. Response produced reviewable proposals. [Agent orchestrator](../../agents/src/intriqo_agents/orchestrator/orchestrator.py) · [Run receipt](/run/media/rayan/Workspace/08_Datasets/.intriqo-research-derived/phase_07c/demonstration/results.json) |
| L3 evidence tools with optional bounded LLM and shared provider | Partially implemented | The deterministic evidence path ran for the four stages, and the shared reasoning runtime and provider adapters have unit coverage for time and output bounds. Actual configured provider access and live external threat-intel enrichment remain unverified. The demonstration used deterministic evidence with reasoning disabled. [Reasoning source](../../agents/src/intriqo_agents/reasoning) |
| L2 ↔ L4 React and TypeScript SOC dashboard | Implemented and verified | The dashboard queries the shared API for events, incidents, audit data and workflow details. Chrome exercised the live ML list/detail, specialist finding policy view, global approval queue and sandbox receipt. Other dashboard behavior was covered at component level or traced in source. [Dashboard](../../frontend/dashboard/src) |
| L3 ActionRequest → deterministic policy | Implemented and verified | The persisted response proposal entered deterministic evaluation. In the disposable run, `REVIEW_INCIDENT` stayed at `DENY` and `EXPORT_INCIDENT_SUMMARY` required human approval. Fresh evaluation after the bound review returned `ALLOW` for the sandbox action. [Policy engine](../../control-plane/src/intriqo/policy/engine.py) · [Policy service](../../control-plane/src/intriqo/services/policy_service.py) |
| Policy HUMAN_APPROVAL → L4 global review queue | Implemented and verified | The authenticated, paginated queue shows pending and historical states with incident, decision and hash provenance. Integration tests rejected self-review, a mismatched decision hash and an insufficient reviewer role. A second admin recorded approval in Chrome. [Approval API](../../control-plane/src/intriqo/api/v1/policies.py) · [Queue](../../frontend/dashboard/src/features/ApprovalQueue.tsx) |
| Policy ALLOW → constrained executor → sandbox action | Implemented and verified | A separate admin request reloaded the trusted deterministic finding, evaluated live scope and policy and verified the bound review. It persisted one redacted incident summary, immutable receipt and audit. Identical replay returned the original receipt. [Executor](../../control-plane/src/intriqo/services/sandbox_execution.py) |
| Real infrastructure enforcement | Not implemented | The only registered capability creates the local PostgreSQL sandbox report. The catalogue and executor have no enabled network, host, shell, firewall or unrestricted file operation. |

## Verified runtime paths

```mermaid
flowchart TD
  Synthetic[Synthetic packet source] --> IDS[C++ IDS]
  PCAP[Development PCAP] --> IDS
  IDS -->|Trusted SecurityEvent REST| API[FastAPI]
  IDS -->|Native retired flow records| ML[Isolated research ensemble]
  ML -->|Advisory ML_CLASSIFICATION REST| API
  API <--> DB[(PostgreSQL)]
  API <-->|Scoped task leases and findings| Agents[Four Python specialists]
  API <-->|Authenticated REST| UI[React SOC dashboard]
  Agents -->|Finding with action proposal| Policy[Deterministic policy in control plane]
  Policy -->|Bound review| UI
  UI -->|Separate admin action| Executor[Constrained executor]
  Executor -->|Live revalidation| Policy
  Executor -->|Redacted summary and receipt| DB
```

Phase 7D acceptance includes the redacted sandbox action and receipt. Independent-network validation remains blocked. Candidate A remains `RESEARCH_ONLY`. Prior ML delivery and freshness limits are recorded in the [Phase 7C limitations](KNOWN_LIMITATIONS.md). [Executor test results](EXECUTOR_SECURITY_TEST_REPORT.md)
