# INTRIQO Phase 0.5 — security, authorization and contract hardening

Implementation date: 3 December 2026, Asia/Kolkata. Base revision: `15f1c83b2069898b3a4dec35522fed432af90894`.

The five requested boundaries are hardened in the existing architecture: task-bound findings, lossless v1 evidence persistence, explicit hash conflicts, server-owned agent enrollment/scoped reads, and PostgreSQL append-only audit protection. The existing investigator, orchestrator, HTTP transport and database layout remain in place. No specialist agent, LLM, Redis, WebSocket or response executor was added. No dependency was installed or added; the packaging change includes the evidence JSON schema as package data.

The full Phase 0 report and relevant source/test references were inspected before implementation. All five reported issues remained present in this checkout. The previous audit document remains unchanged. Only disposable local databases were used; no migration or account change was applied to the user's application database. Deployment under a dedicated OS identity and a separate non-owner database login remains an operator prerequisite, not an automatically completed host deployment.

## 1. Verified causes and changes

| Issue | Verified root cause | Implemented behavior |
|---|---|---|
| A — cross-task findings | `_create_finding` selected caller event/incident IDs before task IDs. Lease checks protected the task, but foreign keys only proved referenced records existed. Evidence JSON had no task-membership checks. | Under the task row lock, validate caller IDs against assignment, verify assigned event/incident membership, check nested evidence/provenance IDs and Control Plane references against scope, and require source/severity to match the primary event. Persist task-derived relationships. Migration 0008 also rejects finding INSERT/UPDATE with mismatched task relationships. |
| B — persistence round trip | Persistence added source/severity/event/incident fields inside strict `EvidenceRecord` objects, causing `from_dict` to reject retrieved records. | Validate canonical v1 records and grounding, store v1 evidence unchanged, keep server provenance on the finding. An explicit read adapter separates only historical server-added fields into `evidence_annotations`; storage is untouched and no information is discarded. |
| C — hidden hash conflicts | Deduplication used reference **or** hash membership and discarded later records before comparing their content. Terminal idempotent replay also returned an earlier finding without comparing evidence identity. | Deduplicate matching reference/hash pairs; preserve different references and duplicate collection receipts. A same-reference/different-hash collision raises a typed exception retaining both inputs and emits a JSON integrity log. The API verifies hashes, rejects conflicting records and compares accepted-result v1 reference/hash maps on replay. Existing task locks and uniqueness constraints serialize concurrent submissions. |
| D — broad AGENT role | Role checks allowed global event/task/finding reads, arbitrary incident reads, ingestion and any-type task claims. No server enrollment distinguished ingestion from investigation. | Separate subject allowlists for ingestion and investigation; only INVESTIGATION is claimable. Redacted SQL-filtered queue discovery; evidence reads require live task ownership and membership. Own-result reconciliation remains available. Unregistered services and unrelated reads are denied. Worker launch environment excludes application/ingestion/operator secrets. |
| E — mutable audit history | No database trigger/privilege boundary prevented UPDATE/DELETE/TRUNCATE. Ordinary audit writes swallowed failures, with inconsistent effects after failed flushes. | ALWAYS statement trigger rejects audit mutations, including replication-mode writes. A tested non-owner runtime-role provisioning script grants only SELECT/INSERT on audit rows. All audit calls now propagate errors transactionally. No cryptographic immutability or protection from a malicious database owner is claimed. |

The API's `FINDING_INTEGRITY_ERROR` response is HTTP 409. Enrollment/read denials are HTTP 403 with `AGENT_SCOPE_DENIED`. Existing token, owner, expiry, uniqueness and human-override checks remain. JWTs without an explicit valid role or nonblank subject now fail authentication rather than defaulting to ANALYST.

Finding evidence scope includes the assigned primary event and events currently linked to its assigned incident. It does not include unrelated incidents or tasks. Supplied IDs cannot expand that scope. A human override changes who may perform the mutation; it does not bypass relationship or evidence integrity validation.

## 2. Architectural changes

### Authorization

The defaults match the existing launcher identities:

- `INVESTIGATION_AGENT_ACTORS=["investigation-agent-local"]`.
- `EVENT_INGESTION_ACTORS=["ids-engine-local"]`.
- `TRUSTED_EVENT_INGESTION_ACTORS=["ids-engine-local"]` remains the additional automatic-dispatch allowlist.

Custom service subjects must be explicitly enrolled in server configuration. Keep ingestion and worker subjects separate. The claim UPDATE itself filters to INVESTIGATION, so unsupported task types cannot win a race after an earlier check.

Queue discovery is authorized separately from evidence access. It exposes task identity/lifecycle/priority for scheduling while removing description, context, idempotency key and source/result relationship IDs. Filtering occurs before count/pagination. Active workers can read their assigned incident and its linked events; completion/expiry revokes evidence reads. A subject with an accepted finding can reconcile its own completed task/result. Global event/finding enumeration is denied to services. An ingester may GET only its own previously ingested events for duplicate-delivery verification, using the immutable ingestion audit receipt.

The orchestrator retains the investigation worker identity. No future specialist or durable coordinator identity was introduced. The updated authorization document defines their intended narrow responsibilities without granting them current permissions.

`scripts/run-agent.py` starts the same existing agent entry point with an allowlisted environment and an agent-only Python path. The smoke script uses its existing operator token for global/pre-claim observation and dashboard checks; engine ingestion retains the engine token. No new credential is minted by these changes.

### Evidence

The existing `investigation_evidence.v1` contract and digest algorithm remain authoritative. The Control Plane implements an independent bounded consumer validator over a packaged copy of the public schema. A byte-for-byte schema parity test and real producer/parser round trips guard drift. This avoids coupling the backend to the agent runtime or adding a validation dependency.

Canonical hashing uses sorted compact UTF-8 JSON over kind, source environment, observation time and attributes, recursively excluding the existing collection-time keys. References and collection receipts remain serialized but are excluded from stable content identity. See [evidence integrity](security/evidence-integrity.md) for exact fields, bounds and limitations.

The investigator previously retrieved its primary event a second time through incident membership and normalized that copy as RELATED_EVENT. Because kind contributes to the v1 hash, this became a false collision when integrity checks were strengthened. The small integration correction keeps the primary event's kind EVENT on that second normalization. A changed snapshot still conflicts. Duplicate receipts are retained in result metadata. Unsupported event results now use the server's AGENT provenance classification rather than claiming a deterministic detector source.

Legacy unversioned dictionaries remain supported as bounded, scope-checked `legacy_unverified` observations. They do not become hash-verified v1 records. Historical augmented v1 records are returned as strict records plus an additive `evidence_annotations` array. The parser itself was not relaxed.

### Auditing and transactions

All audit writes are now required within the surrounding transaction. This exposed an existing failed-login edge case: audit `resource_id` was 36 characters, but failed-login usernames could be longer. The model and migration widen it to 256 characters instead of suppressing the error or truncating audit identifiers.

Rejected scope/integrity operations emit JSON security logs containing the actor, operation/task and reason or hashes, without evidence bodies or lease tokens. Such logs survive request rollback. Successful finding mutation and audit rows commit together. The application still needs a protected log sink for durable denial history.

## 3. Migration and deployment

New revision: `control-plane/alembic/versions/0008_audit_append_only.py`, following 0007. Historical migrations are unchanged.

Upgrade performs three changes:

1. Widen audit resource identifiers from 36 to 256 characters.
2. Create `intriqo_reject_audit_mutation()` and the ALWAYS statement trigger `audit_logs_no_mutation`, blocking UPDATE, DELETE and TRUNCATE, including zero-row statements and replication-mode writes.
3. Create `intriqo_check_finding_scope()` and the INSERT/UPDATE trigger `findings_task_scope`. It locks/reads the assigned task, compares nullable event/incident IDs, and verifies event/incident membership. It validates new writes without rewriting or deleting historical findings.

Downgrade to 0007 removes both triggers/functions. It intentionally retains the widened audit column because shrinking could truncate or reject historical identifiers; the migration test verifies preservation of a 128-character resource ID. Re-upgrade succeeds. Owners can remove protections through deliberate DDL, including downgrade; restrict migration credentials accordingly.

The runtime-role SQL was exercised in the isolated migration tests. It creates a NOLOGIN privilege group; an operator supplies a separate LOGIN member and secret through their deployment process. It does not change existing ownership or embed a password. Do not use the migration owner/superuser as the application login when claiming protection against a compromised application database credential.

Apply with the existing Alembic procedure using migration-owner credentials after backup and review. Configure service enrollment and a non-owner runtime login before switching traffic. DDL takes table locks, so use an appropriate maintenance window. Existing corrupt historical finding relationships are preserved for review; future updates to those rows can fail the new relationship trigger.

The test runner now requires an explicit disposable `TEST_DATABASE_URL` and never migrates or falls back to the development database. Ordinary integration fixtures create ORM tables; dedicated migration tests create separate temporary databases, run the real migration chain and delete those databases/temporary roles afterward. The test owner therefore needs CREATE DATABASE/CREATE ROLE privileges in an isolated cluster.

## 4. Existing failures resolved

**Control Plane — three transport/expectation failures.** The application already had a 500 response handler and rollback logic. HTTPX ASGITransport defaults to re-raising application exceptions, so injected exceptions escaped before the response/rollback assertions. Test transports now use `raise_app_exceptions=False`, matching network-client behavior. All original HTTP-500 and rollback assertions remain and pass. Production exception-handling semantics were not changed to accommodate the client.

**ML — stale exact-key expectation.** The current worker intentionally emits the post-hoc classifier's description and the event contract permits it. The test's exact expected key set omitted that supported field. It now includes `description` and asserts a nonempty string while retaining the exact-key check, absence of transport port leakage and all malformed-input/inference assertions. Production ML output and detection behavior were not changed.

Existing tests that asserted global AGENT reads were updated to assert the new denial, while filter/pagination/traceability tests use the authorized human role. The legacy terminal NULL-submitter replay test now asserts denial; active-lease legacy replay assertions remain. These are explicit security-contract changes, not removed tests or relaxed assertions. Historical test fixtures explicitly enroll their shared ingestion/worker test identity; new permission tests use the separate default investigation identity.

## 5. New regression coverage

`test_security_hardening.py` contributes 29 cases covering:

- Foreign event, incident, task and nested evidence references; forged source/severity; valid IDs with invalid task membership.
- Complete HTTP/PostgreSQL/strict-parser round trips for EVENT, RELATED_EVENT, INCIDENT, TOOL_RESULT and OBSERVATION.
- Malformed hashes, unknown fields/versions, collisions and invalid grounding references.
- Unregistered/ingester claim denial, global read denial, foreign task/evidence denial, completion-time read revocation and own-result access.
- Redacted queue discovery and unsupported specialist claims.
- Independent concurrent requests with identical or conflicting evidence and one durable finding.
- Lossless historical annotation adaptation and packaged-schema parity.
- The real synchronous Investigation Agent executing through an ASGI bridge against the actual API and PostgreSQL, persisting a grounded result and reparsing it.
- Missing/unknown signed roles.

`test_security_migration.py` contributes two migration scenarios covering upgrade from 0007 with existing history, direct SQL finding-scope bypass, audit UPDATE/DELETE/TRUNCATE, replication mode, the actual runtime-role SQL, inability of that role to alter/drop protections, twelve concurrent audit inserts, downgrade preservation and re-upgrade.

Four new agent tests cover duplicate receipt provenance, equal hashes under distinct identities, conflicting hashes with both inputs retained/logged, and modified content reusing a digest. One new launcher test verifies the environment allowlist, secret exclusion and startup wiring.

## 6. Actual execution results

No dependency was installed or upgraded. Control Plane used its existing Python 3.14.4 virtual environment; agent/ML/helper tests used the available Python 3.14.6. The disposable PostgreSQL 18 cluster listened only on `127.0.0.1:55440`. Deployment Compose specifies PostgreSQL 16; that version was not separately exercised. The temporary cluster was stopped after verification, and its port reported no response. The sanitized worker launcher also successfully executed `--help` without starting a worker or contacting the API.

| Executed check | Final result | Scope/limits |
|---|---|---|
| Control Plane full suite | **216 passed** in 47.78s | Unit, PostgreSQL integration, security, new contract/concurrency and real migration tests. All three original rollback failures pass. |
| Investigation Agent full suite | **140 passed** | Existing investigator/tool/orchestrator/heartbeat tests plus four integrity cases. |
| ML unit suite | **609 passed**, 13 warnings | Includes all worker tests; original description failure resolved. |
| ML integration suite | **21 passed, 3 skipped** | Two replay cases lacked required capture/PCAP/enrollment artifacts; external CIC-IDS2017 smoke is opt-in. |
| C++ CTest release suite | **157 passed** in 1.97s | Existing release binaries; no C++ source changed and no fresh C++ build was performed. |
| Dashboard tests | **21 passed across 6 files** | Existing API/auth/workflow/helper coverage. |
| Dashboard typecheck | **Passed** | `npm run typecheck`, exit 0. |
| Selected root boundary/runtime helpers | **42 passed**, 4 warnings | Includes engine feature boundary, lab/topology helpers, token refresh, updated smoke authorization and worker environment. |
| Changed Python files: Ruff F/I | **Passed** | Imports and undefined/unused-name checks; not a repository-wide lint/mypy claim. |
| Changed shell scripts: `bash -n`; `git diff --check` | **Passed** | Syntax/whitespace checks. |

The actual investigator/API persistence scenario additionally passed in the focused 29-case security run. The small unsupported-event provenance adjustment was checked with the agent suite after the full Control Plane run.

Reproduction commands, using an explicitly disposable PostgreSQL database:

```bash
# control-plane/ — exported TEST_DATABASE_URL is mandatory and disposable
DATABASE_URL="$TEST_DATABASE_URL" APP_ENV=test .venv/bin/python -m pytest -q -p no:cacheprovider
# agents/
python3 -m pytest -q -p no:cacheprovider
# ml/
python3 -m pytest tests/unit -q -p no:cacheprovider
INTRIQO_ENGINE_BINARY=/absolute/path/to/build/intriqo-runtime-release/engine/intriqo-engine \
  python3 -m pytest tests/integration -q -rs -p no:cacheprovider
# repository root
ctest --test-dir build/intriqo-runtime-release --output-on-failure -j 2
# frontend/dashboard/
npm test -- --run
npm run typecheck
```

Warnings remain for the existing scikit-learn artifact/runtime version difference, deliberately malformed Pydantic serialization fixtures, pytest async-loop defaults and JWT datetime deprecation. They were not suppressed. No full live capture, production deployment, fresh Docker image build, dependency vulnerability scan or browser visual verification is claimed.

## 7. Backward compatibility

Preserved: existing routes and roles, task types and table layout, leases/tokens, authenticated own-result replay, investigator/registry/orchestrator behavior, engine event contract, ML production output, historical migration/data contents, legacy observation dictionaries and human workflows.

Additive: service allowlist settings; evidence contract labeling in finding provenance; `evidence_annotations`; duplicate evidence receipts; migration 0008; runtime-role provisioning and environment-isolated worker launcher.

Intentional restrictions: custom service subjects need enrollment; unsupported specialists cannot claim; services cannot globally enumerate evidence; pre-claim task details are redacted; mismatched relationships/source/severity/evidence are rejected; changed v1 evidence cannot hide behind replay; terminal legacy rows cannot infer caller identity from a label; invalid-role JWTs are rejected; audit failure now aborts the transaction. Update custom integrations that depended on broader authority rather than restoring those permissions.

## 8. Remaining risks and operational requirements

1. **Host process isolation is not complete in the development launcher.** Environment secrets are removed, but a worker running as the repository owner still has that account's filesystem/process permissions. Dedicated UID/container, secret-file isolation and restricted egress are required for an adversarial-worker deployment. No sandbox or network firewall was silently installed on this machine.
2. **Database owner/superuser remains trusted.** Triggers prevent ordinary DML even by an owner, but that owner can deliberately drop/disable them. Use the provided non-owner runtime role and separate migration credentials. This phase does not provide off-host/WORM audit storage or cryptographic tamper evidence against privileged administrators.
3. **Hashes are integrity checks, not truth attestations.** A worker can report an untrue observation within its authorized scope and compute its hash. Legacy dictionaries and arbitrary tool assertions remain unverified. No response execution or policy decision consumes them in this phase.
4. **Mutable snapshots remain.** Task/incident/event reads occur across requests; membership can grow and same-identity changed snapshots fail closed. No immutable evidence snapshot registry or independently signed receipt service was added.
5. **Unrelated Phase 0 issues remain deferred.** Public analyst enrollment policy, token revocation/refresh, startup-secret enforcement, large-incident normalization limits, semantic contradiction scoping, workflow retries/deadlines, ML validity/delivery durability and deployment-image/CI gaps are not silently claimed fixed.
6. **Denial logs need protected retention.** They survive database rollback as application JSON logs, but their durability depends on deployment logging. Failed request audit inserts in the request transaction are not a substitute for that sink.
7. **Version/tooling limits.** PostgreSQL 18 was tested, not Compose's PostgreSQL 16. Existing C++ binaries were exercised, not rebuilt. The public/packaged schema copies require their parity test during future changes.

The requested application and database hardening is implemented and verified within this threat model. Production isolation prerequisites above still apply. Work stops at Phase 0.5; no next-phase agentic feature has been started.

## 9. Modified files

The following list excludes the unchanged Phase 0 audit, which was already untracked at the start of this phase.

- `agents/src/intriqo_agents/investigation/agent.py`

- `agents/src/intriqo_agents/investigation/evidence.py`

- `agents/src/intriqo_agents/state/evidence.py`

- `agents/tests/unit/test_evidence_integrity.py`

- `control-plane/alembic/versions/0008_audit_append_only.py`

- `control-plane/pyproject.toml`

- `control-plane/run_tests.sh`

- `control-plane/src/intriqo/api/v1/agent_tasks.py`

- `control-plane/src/intriqo/api/v1/events.py`

- `control-plane/src/intriqo/api/v1/findings.py`

- `control-plane/src/intriqo/api/v1/incidents.py`

- `control-plane/src/intriqo/auth/agent_scope.py`

- `control-plane/src/intriqo/auth/dependencies.py`

- `control-plane/src/intriqo/config/__init__.py`

- `control-plane/src/intriqo/db/models/audit_log.py`

- `control-plane/src/intriqo/repositories/agent_tasks.py`

- `control-plane/src/intriqo/schemas/evidence.py`

- `control-plane/src/intriqo/schemas/evidence_v1.json`

- `control-plane/src/intriqo/schemas/findings.py`

- `control-plane/src/intriqo/services/agent_task_service.py`

- `control-plane/src/intriqo/services/audit_service.py`

- `control-plane/src/intriqo/services/finding_integrity.py`

- `control-plane/tests/conftest.py`

- `control-plane/tests/integration/test_agent_task_claims.py`

- `control-plane/tests/integration/test_events.py`

- `control-plane/tests/integration/test_rbac.py`

- `control-plane/tests/integration/test_security_hardening.py`

- `control-plane/tests/integration/test_security_migration.py`

- `control-plane/tests/integration/test_soc_workflow.py`

- `docs/architecture/system-architecture.md`

- `docs/phase-0.5-security-hardening-report.md`

- `docs/security/authorization.md`

- `docs/security/evidence-integrity.md`

- `infrastructure/postgres/runtime-role.sql`

- `ml/tests/unit/test_ml_worker.py`

- `scripts/run-agent.py`

- `scripts/smoke-intriqo.sh`

- `scripts/start-intriqo.sh`

- `tests/e2e/test_agent_environment.py`

- `tests/e2e/test_smoke_freshness.py`
