# Correlation Agent

← [Agent overview](overview.md) · [README](../../README.md)

Implemented in `agents/src/intriqo_agents/correlation/`, registered as
`correlation_agent` for explicit `CORRELATION` Control Plane tasks.

This specialist analyzes authorized events and validated upstream findings within
the assigned incident. It produces a bounded relationship graph, a timeline,
repeated-observation measurements, source-intelligence context and conservative
partial sequence hypotheses. The existing deterministic incident grouping service
remains authoritative and unchanged.

Temporal proximity alone is weak context, shared IPs do not prove shared intent,
and ML predictions remain unverified observations. Missing evidence and upstream
contradictions are preserved. The agent does not construct a complete attack
chain from incomplete data or perform security actions.

LLM reasoning remains disabled by default. Optional explanations use the shared
Reasoning Engine and cannot modify the deterministic graph. Correlation has its
own empty-by-default worker enrollment and lease-protected upstream context read.

See the [Phase 4 implementation report](../phase-4-correlation.md) for algorithms,
contracts, setup, security boundaries, performance, tests and limitations.
