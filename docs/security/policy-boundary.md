# Policy boundary

The Response Agent proposes actions. The Control Plane independently evaluates
persisted proposals using strict ownership, source/evidence and target validation,
versioned declarative rules and server-side human review. The policy resolver has
no LLM calls or execution mechanism.

See the [Phase 6 implementation report](../phase-6-policy-engine.md) for the
architecture, contracts, exact precedence, API, threat model and deployment plan.

| Result | Meaning |
|---|---|
| DENY | A validation, authorization or policy restriction blocks the action |
| HUMAN_APPROVAL | All other requirements pass, but mandatory review is missing |
| ALLOW | All policy conditions pass; still no execution occurs |

Every current Phase 5 capability is unsupported, so production proposals receive
DENY. A human can record a review of a valid blocked proposal, but APPROVED never
overrides DENY. Every result includes `execution_permitted: false`.

All applicable rules accumulate restrictions. Explicit DENY dominates; mandatory
review cannot be waived by a permissive rule. Missing critical information fails
closed. Historical decisions require fresh validation and are not execution tokens.

Policy versions and decisions are immutable database history. Review bindings and
state transitions are protected server-side and in PostgreSQL. Audit failures
abort the business transaction. Agents cannot create/activate policies or approve
their own proposals. The legacy placeholder now denies all unverified requests.

[Response Agent](../agents/response-agent.md) · [Agents overview](../agents/overview.md)
