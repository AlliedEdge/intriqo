# Phase 7B architecture compliance

Phase 7B connects the frozen primary ensemble to the existing event API and SOC dashboard. The implementation follows the target path stated in the Phase 7B brief and the four layers documented in the repository. A separate original architecture attachment was unavailable in this workspace, so compliance with that artifact remains unverified. [Repository architecture](../../docs/architecture/system-architecture.md) · [Prior ML contract audit](../../docs/ml_audit/05_ML_INTEGRATION_CONTRACT.md)

| Connection | Before Phase 7B | Phase 7B |
| --- | --- | --- |
| C++ IDS → retired flow export | Implemented. Optional bounded native JSONL sink. | Reuses the existing exporter and v1/v2 measurements. Deterministic events still use the engine's operational path. |
| Native receipts → isolated ML worker | Implemented. Frozen Phase 5C A and receipt-order LSTM history. | Adds bounded experimental micro-batches. Each sequence snapshot is built in receipt order before model execution. |
| Ensemble → FastAPI | Missing. Phase 7A wrote local JSONL. The legacy ML anomaly path had its own REST support. | `--shadow-rest` uses the existing `POST /api/v1/events` envelope and authenticated delivery client, with optional diagnostic JSONL. |
| FastAPI → PostgreSQL and audit | Partial. Generic event storage accepted event type strings. | Typed classification validation, a dedicated service enrollment, stable event IDs, transactional audit, and committed acknowledgement. Uses existing event and audit tables. |
| PostgreSQL → React/TypeScript SOC | Missing dedicated supervised view. | Events → ML classifications shows paginated observations, worker status, and read-only model details. System Health uses the authenticated heartbeat. |
| Agent platform, deterministic policy, approvals and executor | Existing operational chain. | Classifications bypass incident correlation and automatic task dispatch. Explicit incident links and task creation from classifications are rejected. Policy, approval and executor paths receive no advisory input or new permissions. |

```mermaid
flowchart LR
    IDS[C++ IDS] -->|Retired flow JSONL| ML[Isolated RF / CUDA XGB / CUDA LSTM worker]
    IDS -->|Deterministic events| API[Existing FastAPI control plane]
    ML -->|ML_CLASSIFICATION over REST| API
    ML -->|Optional diagnostics| Local[Local JSONL]
    API -->|Committed event and audit| DB[(Existing PostgreSQL)]
    DB -->|Read via API| UI[Existing React SOC dashboard]
    API -->|Eligible operational events| SOC[Incident and investigation workflow]
    SOC --> Agents[Existing Python agent platform]
    Agents --> Policy[Deterministic policy and human review]
    Policy --> Executor[Constrained executor boundary]
```

The advisory endpoint uses the same bearer validation and read scope as event ingestion. `ML_CLASSIFICATION_ACTORS` selects enrolled ingestion identities dedicated to classification. These identities cannot submit operational event types through the event router. Analysts and administrators read the explicit history filter. The general event listing excludes advisory rows, including dashboard detector totals. The writer verifies matching responses and verifies a duplicate by authenticated readback. A heartbeat is an authenticated audit record, and the dashboard marks it stale after 60 seconds.

The receipt validates the pinned manifest, candidate, threshold, backend, feature version, finite scores, float32 fusion, temporal metadata and null verdicts for abstentions. Validation checks the receipt's internal consistency. The model executes in the worker, and the service authenticates the producer. The envelope withholds endpoint addresses and stores no raw flow tensor. Capture can continue through a worker or delivery failure.

[Startup and operating limits](PHASE_07B_HANDOFF.md) · [End-to-end evidence](END_TO_END_INTEGRATION_REPORT.md)
