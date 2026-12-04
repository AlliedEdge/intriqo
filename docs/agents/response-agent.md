# Response Agent

Implemented in Phase 5. `response_agent` handles explicit `RESPONSE` tasks using
the existing Orchestrator, scoped session, lease, findings and audit infrastructure.
It assesses incident evidence and produces `action_request.v2` proposals.

It consumes bounded, database-validated Investigation, Threat Intelligence and
Correlation projections from the assigned incident. Missing specialists and
contradictions remain explicit. Prior Response findings provide proposal history,
not evidence of approval or execution.

Deterministic recommendations prioritize analyst review, evidence preservation
and monitoring. A block recommendation is **NOT_RECOMMENDED** under the currently
available evidence and operational context. All catalogue execution capabilities
are **UNSUPPORTED**. No policy authorization, notifications, firewall changes,
endpoint actions or automatic incident mutations occur.

Reasoning is disabled by default. The optional shared Response profile explains
tradeoffs and can copy validated proposal objects; it cannot change their targets,
restrictions or approval requirements. A separate future authorization component
would need to revalidate the complete proposal and current evidence.

See [Phase 5 architecture, methodology, catalogue, setup, tests and limitations](../phase-5-response.md).
