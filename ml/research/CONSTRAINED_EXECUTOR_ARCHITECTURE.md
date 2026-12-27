# Constrained executor architecture

Phase 7D implements the execution boundary in the existing FastAPI and PostgreSQL control plane. The sole registered capability, `EXPORT_INCIDENT_SUMMARY`, materializes a redacted incident report in the `sandbox_executions` table. The table is the demonstration sandbox. The capability has no filesystem, shell, network or host enforcement operation.

```mermaid
flowchart LR
  Engine[C++ deterministic IDS] -->|Trusted SecurityEvent| CP[FastAPI and PostgreSQL]
  CP --> I[Incident and specialist workflow]
  I --> R[Deterministic response proposal]
  R --> P[Policy decision]
  P -->|HUMAN_APPROVAL| Q[React approval queue]
  Q -->|Independent human review| A[Bound approval record]
  A -->|Separate admin request| X[Constrained executor]
  X -->|Recompute policy from current evidence| P
  X -->|Fresh ALLOW| S[Redacted summary and receipt]
  S --> L[Append-only audit]
  ML[Isolated ML worker] -->|RESEARCH_ONLY advisory| CP
```

## Registration and input

The response agent can propose the new action from a deterministic detector observation. It emits `response_catalogue.v2`. Both the agent and server can reproduce `response_catalogue.v1` findings for historical reads and evaluations. The proposal keeps the incident target, evidence references, curated low-risk assessment and a requirement for human approval. The policy engine takes capabilities from server facts. The executor independently dispatches from a code-owned registry.

`SANDBOX_EXECUTION_ENABLED=false` is the default. Enable the capability only on the intended demonstration instance. An active operator-authored rule must allow review of the capability under the current policy. Trusted ingress is checked against event type, incident membership, a persisted ingestion audit from an enrolled service and its current trusted enrollment. Scope uses the primary event on the response task. Advisory classifications cannot grant this capability.

The explicit administrator call is `POST /api/v1/sandbox/decisions/{decision_id}/execute`. The request carries the decision, ActionRequest, policy and context hashes, the approval ID and typed parameters. The sole profile is `redacted_summary.v1` and its incident ID must exactly match the reviewed target. Extra fields, other profiles and arbitrary output locations fail schema validation. The action ID and decision ID have separate roles. The action ID fixes one proposal, while the decision and approval bind a particular evaluation of it.

## Revalidation and execution

1. Authenticate a current administrator. Load the immutable historical decision and check all supplied hashes and the incident parameter against it. Resolve the persisted, deterministically validated response finding and its exact action.
2. Serialize the proposal through the existing workflow, task and finding locks. Replays of an identical request return its historical receipt. A different binding for an already attempted proposal fails.
3. Lock and read current policy state and incident context. Recompute evidence and scope facts. Match the exact action, current policy hash and generation, and context fingerprint against the historical decision.
4. For a required approval, lock the review and verify its originating decision, role, active reviewer, separation of duties, timestamps and bound hashes. Evaluate the deterministic policy again. The executor requires a fresh `ALLOW`. A historical `DENY` cannot authorize the capability.
5. Project the incident ID, allowlisted detector type, incident state and severity into a typed redacted summary. Check the authorization deadline again before persisting. Write the output, receipt and terminal audit in one transaction. A handler failure records a failed attempt with no summary.

The write is append-only. PostgreSQL enforces one terminal receipt per finding and proposal. Production readiness checks the receipt table, immutable trigger and restricted runtime privileges. An identical retry returns the same receipt after a lost HTTP response. If an audit write or the transaction fails, the database discards the summary and its receipt together. Precondition and RBAC failures produce HTTP rejections before any sandbox output.

The execution endpoint has a ten-second deadline, a two-second database lock timeout and a four-second statement timeout. The only handler is a constant-size server-side projection. No vehicle for user-provided SQL, executable expressions, network addresses or file paths is part of its input. Report contents omit packet payloads, raw IPs and ports, free-text incident narrative, raw findings and ML scores.

[Executor service](../../control-plane/src/intriqo/services/sandbox_execution.py) · [Sandbox API](../../control-plane/src/intriqo/api/v1/sandbox.py) · [Schema migration](../../control-plane/alembic/versions/0012_sandbox_execution.py) · [Operations guide](FYP_DEMONSTRATION_GUIDE.md)
