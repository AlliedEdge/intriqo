# Contracts

Cross-boundary schemas shared between the C++ IDS engine, Python control
plane, Python agent platform, and React frontend.

## Purpose

Each architectural layer has its own internal domain model.  When data
crosses a boundary it must be serialised to an explicit, versioned contract
defined here.  This prevents every layer from independently coupling to
another layer's implementation details.

## Boundary map

```
C++ Engine ──────────────────── SecurityEvent JSON ──────────────────────► Control Plane
C++ Engine ──────────────────── FlowFeatureRecord v1 JSONL ───────────────► Python validation consumer (no ML model)
Control Plane ───────────────── AgentTask JSON ──────────────────────────► Agent Platform
Agent Platform ──────────────── AgentResult / Finding JSON ──────────────► Control Plane
Control Plane ───────────────── REST API (OpenAPI) ──────────────────────► Frontend
```

## Directory layout

```
contracts/
├── events/       Engine → Control Plane event schemas
├── features/     Engine → future ML worker measurement schemas (validation only)
├── agents/       Control Plane ↔ Agent Platform schemas
└── actions/      Agent-proposed action / policy-decision schemas
```

## Schema format

JSON Schema (draft-07).  Each schema file is named after the domain concept
it describes and is versioned in the filename (`security_event_v1.json`).

The Python control plane and agent platform import these schemas for
validation.  The C++ engine serialises to these contracts in its output layer.
The frontend TypeScript types are generated from these schemas.

`features/flow_features_v1.json` uses the explicit `flow_features.v1` wire tag.
All v1 fields are required and extra fields are rejected. The C++ engine emits
measurements only at flow retirement; no raw packets cross this boundary. Read
[`FlowFeatureRecord v1`](../docs/engine/flow-feature-contract.md) for exact units,
lifecycle, semantic checks beyond JSON Schema, failure policies and versioning.

`agents/agent_execution_v1.json` describes the optional Phase 1 receipt at
`finding_metadata.execution` (JSON Schema 2020-12, generated from the Control
Plane `ExecutionReceipt` model). The service additionally validates assignment,
trace, evidence references, outcome mapping and finding consistency. Agent-side
immutable contracts project the existing CP task DTO; they do not create a new
persisted task format. See [Phase 1](../docs/phase-1-agentic-foundation.md).

Phase 2 adds optional, non-authoritative reasoning contracts:
`agents/reasoning_output_v1.json` and `agents/reasoning_receipt_v1.json`.
The receipt lives in existing finding metadata; it never changes task or action
permissions. See [Phase 2 architecture and configuration](../docs/phase-2-shared-reasoning.md).
