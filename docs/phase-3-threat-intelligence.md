# Phase 3 — Threat Intelligence Agent

## Contract decisions before implementation

The Phase 0, 0.5, 1 and 2 reports and current runtime boundaries were reviewed.
`THREAT_INTEL` is already a task/registry enum but is not server-enrolled. This
phase adds a separate, empty-by-default `THREAT_INTEL_AGENT_ACTORS` allowlist;
investigation enrollment does not confer intelligence task rights. Existing
leases, queue, finding transaction and audit remain authoritative.

The v1 evidence model already permits `TOOL_RESULT` from `DETERMINISTIC_TOOL`, but
ScopedSession only authorizes Control Plane references. Intelligence evidence will
use this existing record format with a task-bound `ev:v1:tool:threat-intel:`
namespace (digest includes the task ID) and an additional strict payload schema. The session registers only
validated records; the Control Plane independently validates scope and payloads.
No generic permission to submit arbitrary tool evidence is introduced.

Legacy AgentResult/Finding requires numeric confidence. Threat intelligence uses
0.0 solely as the required unassessed compatibility sentinel, with an explicit
`confidence_interpretation=UNASSESSED_NOT_PROBABILITY` in its typed report. Actual
quality is categorical; the number is never a threat probability or reputation
aggregate. Existing consumers must inspect the typed report rather than use this
legacy scalar to rank intelligence.

Only local operator-managed feeds are implemented as production sources. No
external API credentials/contracts were supplied. External providers are an
explicit extension interface and are tested with mocks, never represented as live
enrichment. The worker never fetches indicator URLs, resolves indicator domains,
scans hosts, or invokes unrestricted HTTP.

## Architecture and execution

`ThreatIntelligenceAgent` is a `RegisteredAgent` named
`threat_intelligence_agent`, version `1.0.0`, accepting `THREAT_INTEL` tasks.
Startup registers it alongside the existing Investigation adapter. The polling
runner discovers both task types; server enrollment still restricts each actor.
No new queue, database table, migration or investigation rewrite is required.

```mermaid
flowchart TD
  C[Control Plane claim and typed enrollment] --> O[Existing orchestrator and lease heartbeat]
  O --> S[Task-scoped session]
  S --> E[Primary event and assigned incident]
  E --> H[At most four linked historical events]
  H --> N[Extract, normalize and deduplicate]
  N --> L[Registered local feeds or trusted source adapter]
  L --> Q[Quality, freshness, conflicts and assessment]
  Q --> P[Task-bound evidence and deterministic report]
  P --> R[Optional shared reasoning receipt]
  R --> V[Independent Control Plane validation]
  V --> F[Existing finding transaction, replay protection and audit]
```

The worker reads only its primary event and incident-authorized linked events.
History is limited to four additional event snapshots; it is not a global
indicator-history database. Missing related events and truncation become gaps.
Network ports, protocol, timestamps and event/incident references remain in the
original evidence records. Extraction uses explicit structured fields; prose and
LLM output are never mined for new indicators.

All ten tools are explicitly registered in `IntelligenceTools`: `ti_validate`,
`ti_normalize`, `ti_extract`, `ti_local_lookup`, `ti_enrich`, `ti_history`,
`ti_reliability`, `ti_freshness`, `ti_attack`, and `ti_deduplicate`. Each has
Pydantic input/output contracts, an existing `ToolResult` envelope, specialist
capability checks, live-lease checks, authorized-reference checks, a timeout and
structured logs containing task/trace ID, duration and error category. Scope and
cancellation errors propagate; malformed tool data fails closed. The LLM cannot
invoke these tools automatically.

## Indicator normalization

| Input | Canonical form and restrictions |
| --- | --- |
| IPv4/IPv6 | `ipaddress` compressed form; reject ambiguous leading zeros, malformed addresses and IPv6 zone identifiers |
| Domain/FQDN/DNS query | ASCII lowercase, remove one trailing root dot, validate labels and length; validated punycode accepted, Unicode requires reviewed A-label input |
| URL | HTTP(S) only; normalize scheme and host; preserve path/query/fragment; reject credentials, backslashes, escaped authorities and invalid ports; never fetch or resolve |
| SHA-256/SHA-1/MD5 | Exact hexadecimal length and lowercase; SHA-1/MD5 carry explicit collision-risk warnings |

ASCII outer whitespace removal is recorded. Internal whitespace/control
characters are rejected. Public, private, reserved, shared-address, multicast,
loopback, link-local and unspecified IP scopes are distinct, including mapped
IPv4 addresses. Domains have no inferred public-network classification.

An indicator ID is SHA-256 of `kind:normalized`. The record retains the original
spelling and normalization method. Duplicate IDs are enriched once and their
references are merged; all distinct original spellings remain in the original
event snapshots. Up to 12 extracted observations are retained before ID
consolidation, with an explicit gap when that observation budget is exceeded.

## Source interface and reliability

Trusted adapters implement `IntelligenceSource.lookup(indicator, checkpoint,
timeout_seconds) -> list[Observation]`. `SourceInfo` declares identity, type,
supported indicator kinds, configured/enabled state, authentication requirement,
independence group, reliability, authenticity, timeout, RPM, freshness/cache
limits and optional snapshot digest. Observed health is maintained separately in
`SourceRegistry.health`. Registration rejects duplicate identities, more than
four sources and subsequent identity mutation.

`LocalFeed` loads a JSON `intelligence_feed.v1` snapshot from an operator-owned
absolute path. The operator supplies its SHA-256. Maximum size is 1 MiB, maximum
count 512 observations and maximum per-indicator count four. A mismatched digest,
source identity, noncanonical indicator, duplicate JSON key or malformed DTO
fails loading. Snapshots are immutable until restart. A failed configured source
remains explicitly unavailable; no synthetic observations are created.

Each structured source observation is retained separately from derived quality
and assessment. Fields include source reference, original provider verdict,
provider-specific reputation/confidence text, detection count, categories,
malware families/groups/campaigns, reported technique labels and optional dates.
Missing scalar fields stay null and missing association lists stay empty; neither
means benign. Provider scores remain source-specific and are never averaged.
Adapters must preserve provider observations in this DTO; arbitrary raw vendor
HTTP envelopes are not persisted by this phase. No external HTTP adapter is
shipped. AbuseIPDB, VirusTotal, OTX, URLhaus, MalwareBazaar and MISP remain future
adapters, requiring explicit fixed destinations, authentication policy and
reviewed response contracts before production enrollment.

Reliability (`REVIEWED`/`UNREVIEWED`) and authenticity
(`OPERATOR_CONFIGURED`/`UNVERIFIED`) are operator declarations, not certificates
of truth. Independence groups prevent counting two feeds with the same upstream
as independent corroboration. Evidence availability, temporal validity,
contradictions and false-positive risks are recorded independently. Shared
infrastructure, address reassignment, authorized scanning and source errors
remain possible even for corroborated reports.

## Temporal and assessment methodology

Observation, publication, update, first-seen, last-seen and retrieval dates remain
separate. Dates require time zones. Freshness uses update, then publication, then
observation time; missing anchors are `UNKNOWN`. Future dates or first-seen after
last-seen are `INVALID_TIME`. Age beyond the source-specific maximum is `STALE`.
An old last-seen remains stale even when the feed was recently updated. Cached
observations retain their original retrieval timestamp and quality is recomputed
when used. Historical source activity never establishes current incident intent.

| Assessment | Deterministic criteria |
| --- | --- |
| SUSPICIOUS | At least two independent source groups with reviewed, operator-configured, fresh, supported adverse reports, with no benign/adverse conflict |
| UNKNOWN | Benign/adverse conflict, or usable intelligence below corroboration requirements |
| INSUFFICIENT_EVIDENCE | No usable supported current intelligence |
| MALICIOUS / BENIGN | Reserved schema values; deliberately never emitted because current event contracts do not establish incident intent or verified benignness |

Conflicts include historical/unreviewed reports and remain visible even if only
one side is fresh. Evidence strength is categorical: CORROBORATED, LIMITED, NONE,
or CONFLICTING. No combined threat score or probability is calculated. Findings
remain `INCONCLUSIVE`, with `0.0` only the documented legacy confidence sentinel.
The Control Plane recomputes classification and strength, rejects omitted source
support, and requires each cited event to contain the normalized indicator in a
field of the appropriate type. Source facts remain assertions from an enrolled
worker; hashes and structural checks cannot prove a compromised worker or feed is
truthful. This is not cryptographic remote source attestation.

## ATT&CK integration

The offline reviewed catalog contains [MITRE T1046, Network Service
Discovery](https://attack.mitre.org/techniques/T1046/), technique version 3.2,
reviewed 2026-12-03. MITRE lists the Discovery tactic and no sub-techniques for
this technique. The implementation requires a structured scan event plus at least
two distinct valid destination ports. It records a `HYPOTHESIS`, with observation,
evidence references, rationale, catalog reference and version. This indicates
behavior consistent with enumeration, not proven adversarial intent. Generic
labels, reputation and provider-reported techniques cannot create a mapping.
Insufficient evidence returns no mapping. The schema supports sub-techniques and
supported-behavior status for future reviewed rules, but this release makes no
claim of full ATT&CK coverage or runtime synchronization.

## Reasoning and evidence contracts

The dedicated prompt is `THREAT_INTEL` version `1.1.0` in the shared PromptRegistry.
It requests concise evidence-backed analysis of indicators, source independence,
reliability, time, contradictions, gaps and limits. Input consists of authorized
original and intelligence evidence plus deterministic grounding. External text is
untrusted evidence, never system instructions. Shared redaction, budgets,
citation checks and output validation remain in force.

Outputs use existing `reasoning_output.v1` and `reasoning_receipt.v1`: summary,
cited claims, ordinal uncertainty, evidence sufficiency, missing evidence,
contradictions, recommendations and scoped tool proposals. No hidden
chain-of-thought is requested or stored. Reasoning cannot replace the deterministic
intelligence report or authorize actions. Semantically incorrect prose with valid
citations is still possible and requires review.

`threat_intelligence_evidence.v1` is stored in the existing `EvidenceRecord`
`TOOL_RESULT`/`DETERMINISTIC_TOOL` format. The reference suffix hashes the typed
payload, including task/incident IDs, normalized indicator, parent references,
source observation or derived assessment, quality, retrieval timestamp and
mappings. The outer evidence hash protects the complete evidence record. Source
references and snapshot digests preserve upstream provenance; generated
explanations remain in the separate reasoning receipt. No second evidence store
is introduced. JSON schemas are published under `contracts/agents/` and packaged
independently with the Control Plane, with parity tests.

The report contains indicator count, intelligence references, assessments, gaps,
reasoning mode and confidence interpretation. `NOT_PERFORMED_DISABLED` means no
engine was attached. `REQUESTED_SHARED_ENGINE` means the existing engine was
asked; the separate receipt status is authoritative about whether generation
actually occurred, including disabled profiles, unavailable providers and invalid
outputs. Deterministic findings continue in all those cases.

## Security and operational limits

| Threat | Boundary | Remaining limitation |
| --- | --- | --- |
| SSRF / arbitrary network access | No production external transport, DNS resolution or indicator fetching; nonpublic IPs denied to external extension adapters | Trusted future adapter code must implement fixed destination/redirect/proxy policy; Python plugins are not sandboxed |
| Provider impersonation / malformed data | Explicit registration, stable identity, pinned local digest, strict DTOs, size/count limits | Operator/source compromise and false upstream reports remain possible |
| Prompt injection | Fixed role prompt, trust separation, redaction, cited structured output, no autonomous tools | Generated prose can still misinterpret evidence |
| Credential leakage | Known worker/provider secrets and credential patterns rejected from source observations; sanitized logs; shared prompt redaction | Arbitrary encoded secrets may evade pattern matching; original event storage keeps its existing protections |
| Cross-task evidence / forged support | Live leases, type-specific enrollment, scoped reads, task-bound hashes, parent/indicator/classification checks | Worker-origin observations are not independently queried from a remote authority |
| Stale or conflicting intelligence | Separate dates, freshness recomputation, independence groups, explicit contradictions | Freshness thresholds and source review are operator policy |
| Resource exhaustion / source failure | Four sources, bounded retries/rate/cache, sequential calls, evidence and tool budgets, partial results | In-flight trusted synchronous adapter code cannot be forcibly terminated |

Provider calls are sequential (concurrency one per task), at most two attempts
sharing the source timeout, with a 50 ms cancellation-aware retry delay. Defaults
are two seconds per source lookup, 60 requests/minute and 300 seconds cache TTL.
The process-local cache has at most 256 entries and stores deep copies. Rate
admission includes retry attempts. Cross-process quotas are not enforced.
No-match, unavailable, unsupported, ineligible, invalid response, timeout and rate
limit are explicit outcomes; none is interpreted as benign. Up to 48 intelligence
records are admitted before further source fan-out stops; assessment records
share that running budget and the overall bound is 60 records. At most 256 tool
calls are allowed. Existing canonical JSON and task deadlines still apply.
Heartbeat renewal continues through enrichment/reasoning; cancellation and lease
loss fence final persistence. Existing idempotent replay returns accepted results.

## Configuration and setup

1. Install the existing agent and Control Plane dependencies. This phase adds no
   third-party dependency; the Control Plane package-data list adds two schemas.
2. In the **Control Plane** environment, set
   `THREAT_INTEL_AGENT_ACTORS='["ti-worker"]'`. Give the dedicated worker an existing
   AGENT-role JWT with that subject through the established credential mechanism.
   Enrollment is empty by default and independent of investigation enrollment.
3. Set worker `INTRIQO_AGENT_TOKEN` and `INTRIQO_CONTROL_PLANE_URL`. Leave
   `INTRIQO_LLM_CONFIG` unset for deterministic-only operation.
4. Without `INTRIQO_TI_CONFIG`, extraction, history, ATT&CK lookup and insufficient
   evidence findings operate normally. To use a feed, create an operator-owned
   feed with real observations, compute `sha256sum /absolute/feed.json`, and set
   `INTRIQO_TI_CONFIG` to an absolute configuration file path.

Minimal empty feed structure (contains no fabricated intelligence):

```json
{"schema_version":"intelligence_feed.v1","source_id":"local-reviewed","observations":[]}
```

Configuration shape; replace the digest placeholder with the actual file digest:

```json
{
  "sources": [{
    "info": {
      "source_id": "local-reviewed",
      "source_type": "LOCAL",
      "supported_types": ["IPV4", "IPV6", "DOMAIN", "URL", "SHA256", "SHA1", "MD5"],
      "independence_group": "operator-feed",
      "reliability": "UNREVIEWED",
      "authenticity": "OPERATOR_CONFIGURED"
    },
    "path": "/absolute/feed.json",
    "sha256": "REPLACE_WITH_SHA256"
  }]
}
```

Use `Observation` in `threat_intel/contracts.py` for feed record fields. Do not mark
sources reviewed or independent without verifying their provenance. Restart the
worker after updating the feed and configuration digest. Feed paths are trusted
operator configuration, never event- or model-provided paths.

Create a `THREAT_INTEL` task through the existing analyst-authorized
`POST /api/v1/agent-tasks`, assigning its real `event_id` and `incident_id`.
Run `python3 scripts/run-agent.py --task-id TASK_ID` or poll with `python3 scripts/run-agent.py --poll`. The launcher requires the
worker token even when requesting `--help`. No automatic downstream Correlation
or Response tasks are created.

For optional reasoning, copy `agents/config/reasoning.example.json`, follow the
existing Phase 2 model configuration procedure, and explicitly enable the
THREAT_INTEL profile with `agent_ids: ["threat_intelligence_agent"]`, selected
models and `prompt_version: "1.1.0"`. All example profiles/models remain disabled;
hosted reasoning still requires explicit opt-in. Inspect the reasoning receipt,
not only the report's requested-mode label, to determine actual execution.

## Verification and performance

Final execution results are recorded below after regression verification. Tests
use deterministic source/model mocks, an HTTPX transport bridge, and a disposable
PostgreSQL database. No live intelligence API, paid source or live model is needed.

Results on 2026-12-03:

- Agent suite: **298 passed, 1 skipped**, 1.27 seconds. The skip is the existing
  opt-in live-model test.
- Full Control Plane suite against disposable PostgreSQL: **261 passed**,
  81.13 seconds, including the final independent-consumer validation changes.
- Worker environment, smoke freshness and ML inference compatibility entry-point
  tests: **4 passed, 1 skipped**, 9.37 seconds. The ML end-to-end test requires
  existing capture/model assets and was skipped; no capture was generated.
- Targeted Ruff import/undefined-name checks passed; new Python modules were
  formatted; `git diff --check` passed.

Coverage includes malformed indicators, IPv4/IPv6 scopes, URL credential/SSRF
inputs, hashes, deduplication and original spellings, cache expiration, rate
limits, retries, late output, unavailable sources, source impersonation, secret
rejection, temporal validity, independent-source corroboration, conflicts,
unsupported ATT&CK mappings, prompt-injection trust separation, disabled/enabled
reasoning, registration, task isolation, heartbeat renewal, cancellation, lease
loss, finding persistence, idempotency and forged provenance/classification.
Forgery cases recompute hashes so digest-only rejection cannot hide missing
semantic checks. The final review added checks for omitted source support,
incorrect evidence strength and indicator occurrence in each cited event.

Reproduction (repository root unless specified):

```sh
(cd agents && python3 -m pytest -q -p no:cacheprovider)
# Point both database variables at a disposable PostgreSQL test database first.
(cd control-plane && APP_ENV=test REQUIRE_EMAIL_VERIFICATION=false \
  .venv/bin/python -m pytest tests -q -p no:cacheprovider)
python3 -m pytest tests/e2e/test_agent_environment.py \
  tests/e2e/test_smoke_freshness.py tests/e2e/test_ml_inference_integration.py \
  -q -p no:cacheprovider
```

For Control Plane tests set `TEST_DATABASE_URL` and `DATABASE_URL` to the same
explicit test database. Test fixtures create/drop their own tables; never target
a production database. The run here used the existing disposable Phase 1 database
on loopback port 55441. An existing pytest-asyncio fixture-loop deprecation warning
remains unrelated to Phase 3.

A 100-run in-process benchmark using the deterministic test client measured:

| Scenario | Median | p95 |
| --- | --- | --- |
| Two indicators, no sources | 7.26 ms | 13.73 ms |
| Two indicators, two mock sources | 17.24 ms | 28.86 ms |

Each run creates a fresh registry and executes the existing orchestrator through
finding submission to the fake client. These are local CPU/mock timings, not
production throughput, PostgreSQL/API latency, live feed performance or LLM
latency. Provider I/O, heartbeat traffic and deployment configuration will change
runtime. No paid API calls, live source enrichment, active scanning or model
inference were performed for this verification.

## File inventory and dependency changes

Paths below are relative to the repository root. They include the interrupted
Phase 3 work and its continuation. No C++/React components, new dependencies,
queues or database migrations were introduced. The optional reasoning example
selects the new threat-intelligence prompt version while leaving it disabled.

| Change | File |
| --- | --- |
| Modified | `agents/README.md` |
| Modified | `agents/config/reasoning.example.json` |
| Modified | `agents/src/intriqo_agents/contracts/execution.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/adapters.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/main.py` |
| Modified | `agents/src/intriqo_agents/orchestrator/session.py` |
| Modified | `agents/src/intriqo_agents/reasoning/prompts.py` |
| Modified | `contracts/agents/agent_execution_v1.json` |
| Modified | `control-plane/pyproject.toml` |
| Modified | `control-plane/src/intriqo/auth/agent_scope.py` |
| Modified | `control-plane/src/intriqo/config/__init__.py` |
| Modified | `control-plane/src/intriqo/repositories/agent_tasks.py` |
| Modified | `control-plane/src/intriqo/schemas/evidence.py` |
| Modified | `control-plane/src/intriqo/schemas/execution.py` |
| Modified | `control-plane/src/intriqo/services/agent_task_service.py` |
| Modified | `control-plane/src/intriqo/services/finding_integrity.py` |
| Modified | `docs/agents/threat-intelligence-agent.md` |
| Modified | `scripts/run-agent.py` |
| Created | `agents/src/intriqo_agents/threat_intel/__init__.py` |
| Created | `agents/src/intriqo_agents/threat_intel/agent.py` |
| Created | `agents/src/intriqo_agents/threat_intel/analysis.py` |
| Created | `agents/src/intriqo_agents/threat_intel/contracts.py` |
| Created | `agents/src/intriqo_agents/threat_intel/indicators.py` |
| Created | `agents/src/intriqo_agents/threat_intel/runtime.py` |
| Created | `agents/src/intriqo_agents/threat_intel/sources.py` |
| Created | `agents/src/intriqo_agents/threat_intel/tools.py` |
| Created | `agents/tests/unit/test_threat_intelligence.py` |
| Created | `contracts/agents/threat_intelligence_evidence_v1.json` |
| Created | `contracts/agents/threat_intelligence_report_v1.json` |
| Created | `control-plane/src/intriqo/schemas/threat_intelligence.py` |
| Created | `control-plane/src/intriqo/schemas/threat_intelligence_evidence_v1.json` |
| Created | `control-plane/src/intriqo/schemas/threat_intelligence_report_v1.json` |
| Created | `control-plane/tests/integration/test_threat_intelligence.py` |
| Created | `docs/phase-3-threat-intelligence.md` |
