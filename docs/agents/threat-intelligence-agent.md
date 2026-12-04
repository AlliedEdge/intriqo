# Threat Intelligence Agent

← [Agent overview](overview.md) · [README](../../README.md)

Implemented in `agents/src/intriqo_agents/threat_intel/`, registered as
`threat_intelligence_agent` for explicit `THREAT_INTEL` Control Plane tasks.
It extracts and normalizes structured indicators, enriches from operator-managed
local feeds, evaluates source quality and freshness, preserves contradictions,
and produces task-scoped, validated evidence and findings.

LLM reasoning is disabled by default. When explicitly enabled, the shared
Reasoning Engine adds a separate explanation receipt; it cannot replace the
deterministic classification. No live external intelligence API is configured or
required. No reputation score alone establishes maliciousness, and no universal
confidence score is calculated.

The current ATT&CK catalog contains a conservative T1046 hypothesis rule for
observed multi-port scans. History is restricted to the assigned incident.
Correlation, response execution and automatic downstream task creation remain
outside this phase.

See the [Phase 3 implementation report](../phase-3-threat-intelligence.md) for
architecture, source and evidence schemas, classification criteria, security
boundaries, setup, verification results and known limitations.
