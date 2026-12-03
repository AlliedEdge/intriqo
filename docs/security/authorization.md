# Authorization architecture — implemented Phase 0.5

The Control Plane enforces identity, service enrollment, task ownership and evidence scope. Permission decisions are deterministic. JWT role or an agent label alone does not authorize a worker operation. There is no implemented response executor, approval workflow, VIEWER role or LLM authorization layer.

## Current roles and service identities

Human `ADMIN` and `ANALYST` roles retain the existing event/incident/task/finding APIs. Agent task mutations require an explicit human `override=true`; required audit writes occur in the mutation transaction. Public registration still creates ANALYST users: restrict deployment exposure/enrollment separately.

`AGENT` is a service role with server-configured subject allowlists:

| Enrollment | Default subjects | Authority |
|---|---|---|
| `INVESTIGATION_AGENT_ACTORS` | `["investigation-agent-local"]` | Discover redacted investigation work; claim only INVESTIGATION; read evidence through an active assigned task; submit a scoped finding with a live lease token. |
| `EVENT_INGESTION_ACTORS` | `["ids-engine-local"]` | Ingest events; retrieve only events whose ingestion audit receipt names that subject, for duplicate-delivery reconciliation. |
| `TRUSTED_EVENT_INGESTION_ACTORS` | `["ids-engine-local"]` | Additional automatic-dispatch permission after ingestion enrollment succeeds. |

Settings are JSON arrays in environment variables. Use different subjects for ingestion and investigation. Tokens with missing/unknown roles or blank subjects are rejected. Enroll custom existing worker/engine subjects explicitly before upgrading. Do not give workers human credentials or signing keys.

## Read and write boundary

Workers cannot list global events, incidents, findings or audits. Task discovery is filtered in SQL before pagination to available investigation work, current owned work and tasks with their own accepted finding. Discovery removes descriptions, context, event/incident IDs, finding IDs and idempotency keys. Claiming reveals the assigned task.

A worker can read its task and its assigned incident, primary event and incident-linked events while its lease remains active. Evidence access ends on completion/expiry. Event/incident responses omit unrelated task/finding relationship identifiers. An authenticated submitter can still retrieve its own completed task/result for reconciliation. Finding listing requires a task ID and task access. An unassigned or unregistered worker receives 403; knowing an identifier does not grant access.

Status and finding writes retain identity, lease-expiry and constant-time claim-token checks. Findings additionally enforce exact assigned event/incident IDs, actual event membership in the assigned incident, and nested evidence identity/reference scope. Source and severity must agree with the authoritative primary event. The server derives persisted relationships. The task row lock and existing unique indexes serialize concurrent writes; conflicting v1 evidence on an idempotent retry is rejected instead of hidden.

A legacy finding with no authenticated submitter may be replayed by an active claimant or reviewed by a human. A terminal legacy row cannot be retrieved through token-free submission using its agent label alone. This deliberately closes the former compatibility exception.

## Future specialists

Threat Intelligence, Correlation and Response task types remain representable for compatibility but cannot be claimed by the investigation worker. No new agent is implemented or enrolled. Add future capabilities through reviewed server-owned enrollment and task-type predicates, never self-declared capabilities or model output.

The current orchestrator shares the investigation worker identity and has no task-creation or response authority. A future durable coordinator needs its own narrowly reviewed dispatch API. Threat Intelligence should receive bounded enrichment inputs/provider allowlists; Correlation should receive assigned evidence and proposal-only relationship output; Response should receive proposal authority only. No future specialist should inherit ingestion, human override, policy approval or execution credentials.

## Process and database boundaries

The agent client exposes explicit HTTP methods; no SQL, filesystem, shell or network-response tool is registered. The host launcher now uses `scripts/run-agent.py` to pass only the worker token, Control Plane URL, heartbeat and basic runtime/TLS settings. It drops inherited database credentials, JWT signing keys, mail keys, operator/ingester tokens, proxy variables and the combined Control Plane/ML Python path.

**The host development launcher is not an OS sandbox.** A worker running as the repository owner's UID can still read files allowed to that UID. Deploy workers under a dedicated unprivileged account/container, with only agent code and the worker credential, read-only files, no host/repository secret mounts, no Docker socket, no capture/firewall capabilities and egress restricted to the Control Plane. These host/network controls are deployment prerequisites; they were not installed on the user's running machine in this phase.

The runtime database account should be a non-owner, non-superuser member of the role in `infrastructure/postgres/runtime-role.sql`. Keep migration credentials separate. Migration 0008 blocks audit UPDATE/DELETE/TRUNCATE with an ALWAYS statement trigger, including replication-mode writes; the runtime role additionally receives only SELECT/INSERT on audit rows. It also adds a finding/task relationship trigger. Owners/superusers can deliberately alter/drop these protections; this is not cryptographic immutability.

All audit calls now fail closed transactionally. Denied evidence/scope operations emit JSON security logs outside the rolled-back database transaction. Ship those logs to an appropriately protected sink if durable denial history is required. No hash chain was added: a chain stored with its signing material under the same privileged owner would not protect against that owner.

See [evidence integrity](evidence-integrity.md) and the [implementation report](../phase-0.5-security-hardening-report.md) for contracts, migration behavior and executed tests.
