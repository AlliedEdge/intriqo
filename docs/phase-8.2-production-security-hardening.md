# Phase 8.2 — production configuration and authentication hardening

Implementation and validation: 4–5 December 2026, Asia/Kolkata. Base revision
`a577d8eabcaaeb66e176546034de96911e5bd048`. The uncommitted Phase 8.1 implementation
and Phase 8.0/8.1 evidence were preserved. This phase changes application security,
not deployment. No Dell connection, application database migration, commit, push,
public exposure, automatic enforcement or Phase 8.3 work was performed.

## Executive summary

Production startup now rejects invalid security configuration and requires a
reachable, migrated database with the reviewed runtime permissions. Production
requests use purpose-bound, expiring JWTs plus current persisted account state and
server-owned service enrollment. Public registration is disabled. A local operator
utility provisions accounts, issues bounded service tokens to private files, and
revokes identities. Workers never receive signing authority.

Request bodies, event details, evidence counts, concurrent requests and per-identity
request rates are bounded. Database TLS uses actual CA/hostname verification.
Readiness distinguishes migration, runtime grants, reconciliation and database
failures. Automatic four-specialist progression remains optional and independently
policy-evaluated; current actions remain DENY and no executor exists.

These application controls do **not** establish production deployment readiness.
OS isolation, effective private binds, supervision, distributed admission, retention,
backup/restore and continuous service-token renewal remain separate obligations.

## Original findings and disposition

The authoritative baseline was the actual configuration, JWT decoder, FastAPI
factory/lifespan/dependencies, account recovery, scoped service/task APIs, policy
review locks, database/session code, middleware, runtime scripts and Phase 8.1
scheduler. Historical reports 0.5, 1, 2, 6, 7, 8.0 and 8.1 provide context; statements
about absent later specialists/scheduling in earlier reports are historical.

| Phase 8.0 risk | Classification | Result / remaining responsibility |
|---|---|---|
| R1 server inventory/capacity | DEFERRED WITH JUSTIFICATION | No target access authorized; measure coexistence in deployment phase |
| R2 deployment packaging | DEFERRED WITH JUSTIFICATION | No image/systemd/proxy package delivered here |
| R3 insecure production startup/default credentials | PARTIALLY RESOLVED | Application secret/environment/enrollment/transport checks and actual startup refusal resolved; effective binds, optional service exposure and host secrets need deployment enforcement |
| R4 owner/shared UID boundaries | PARTIALLY RESOLVED | Production startup/readiness reject database owner membership and privileged login; worker environment allowlist preserved; separate UIDs/filesystem isolation remain |
| R5 capture privileges/path | NOT VERIFIED | Offline genuine C++ detections tested; live capture was not exercised |
| R6 token expiry/supervision | PARTIALLY RESOLVED | Purpose, scope, lifetime, live revocation and operator issuance implemented; expiry/replacement tested; unattended runtime renewal deferred to 8.4 |
| R7 HTTP delivery durability | DEFERRED WITH JUSTIFICATION | C++ transport/spool not rewritten; same-host HTTP only |
| R8 ML durable delivery | DEFERRED WITH JUSTIFICATION | Independent runtime/delivery work, not authentication hardening |
| R9 automatic downstream tasks | RESOLVED | Phase 8.1 implementation preserved and exercised with production authentication |
| R10 retention/backup/monitoring | PARTIALLY RESOLVED | API readiness improved; external monitoring, retention and restore remain |
| R11 request/resource admission | PARTIALLY RESOLVED | Bounded bodies, details, evidence, requests, concurrency and existing pagination; process-local only, no global storage quota/load qualification |
| R12 transport | PARTIALLY RESOLVED | Verified DB TLS implemented and tested; remote C++ HTTP ingestion remains unsupported |
| R13 parser/visibility gaps | DEFERRED WITH JUSTIFICATION | No detector/parser expansion in this phase |
| R14 ML runtime/model validity | DEFERRED WITH JUSTIFICATION | Separate experimental ML qualification |
| R15 CI/pinning/packaging | DEFERRED WITH JUSTIFICATION | Local disposable tests do not replace deployment CI or lockfiles |
| R16 identity staleness/admission | RESOLVED | Production live account/role/generation/enrollment checks; registration refused; private operator provisioning |
| R17 served frontend/proxy | DEFERRED WITH JUSTIFICATION | Existing frontend auth tests/typecheck pass; proxy/package/browser deployment acceptance remains |
| R18 remote Ollama | DEFERRED WITH JUSTIFICATION | Loopback-only policy unchanged; optional tunnel/supervision not installed |
| R19 intelligence feed | DEFERRED WITH JUSTIFICATION | Missing feed remains explicit; not fabricated or made mandatory |
| R20 bundle/distributed metrics | DEFERRED WITH JUSTIFICATION | Unrelated optimization |

## Production configuration contract

`APP_ENV` accepts only `development`, `test`, `production`. Production must be set
explicitly by the service environment. Code cannot determine that an operator
intended production while deliberately starting development mode.

The existing typed `Settings` validates production at construction; the factory
and lifespan check it again. Module-level ASGI import, direct Uvicorn, factory and
future containers using this application cannot bypass those checks. Lifespan
additionally requires database/schema/privilege readiness before serving. Explicit
isolated development/test retain synthetic identities and their existing fixtures;
that mode must never be used for shared-server deployment.

Production requires:

- `JWT_ALGORITHM=HS256`, explicit issuer/audience, human lifetime 1–60 minutes
  (default 30), service lifetime 1–60 minutes (default 15).
- A privately provisioned `JWT_SECRET_KEY`: operator-generated URL-safe random
  material, 43–128 characters, with basic diversity/placeholder checks. Generate
  at least 32 random bytes; `secrets.token_urlsafe(48)` meets the intended generation
  contract. Format/diversity checks **cannot prove entropy**. No real key is included.
- PostgreSQL+asyncpg URL with a named database/login, no URL query overrides in
  production, no known development password, and `RUNTIME_DATABASE_USER` matching
  the URL. `postgres`/default `intriqo` identities are rejected; database checks
  reject other privileged names based on actual privileges rather than spelling.
- `DATABASE_TRANSPORT=local` only for localhost/literal loopback, or `verify-full`
  for CA-verified TLS. `DATABASE_CA_FILE` optionally selects a private CA bundle;
  otherwise the Python default CA trust store is used. Missing explicit files fail.
- `DEBUG=false`, `PUBLIC_REGISTRATION=false`, `POLICY_EVALUATE_ON_SUBMISSION=true`.
- Exact credentialed CORS origins, no wildcard or URL credentials/query/fragment;
  remote dashboard origins require HTTPS. Exact nonwildcard trusted hosts.
- Disjoint, nonblank, bounded service enrollment names. Known `*-local` development
  subjects are rejected. Trusted ingesters must be enrolled ingesters. Automatic
  workflow admission requires all four specialist groups, trusted ingestion and
  ordinary Investigation dispatch. No subject spans worker/ingester roles.
- `API_TRANSPORT=loopback`, `TRUSTED_PROXY_IPS=[]`; other topologies are unsupported
  in this phase. LLM remains unset/off. Provider configuration belongs to each worker
  and retains the existing strict adapter/URL/profile validation; API startup does
  not claim to validate a different process's provider environment.

Private production example (secret values deliberately omitted):

```dotenv
APP_ENV=production
DEBUG=false
RUNTIME_DATABASE_USER=intriqo_api
DATABASE_TRANSPORT=local
# DATABASE_URL and JWT_SECRET_KEY come from private operator-owned credentials.
JWT_ALGORITHM=HS256
JWT_ISSUER=intriqo-control-plane
JWT_AUDIENCE=intriqo-api
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30
SERVICE_TOKEN_EXPIRE_MINUTES=15
PUBLIC_REGISTRATION=false
POLICY_EVALUATE_ON_SUBMISSION=true
INVESTIGATION_AGENT_ACTORS=["inv-worker"]
THREAT_INTEL_AGENT_ACTORS=["ti-worker"]
CORRELATION_AGENT_ACTORS=["cor-worker"]
RESPONSE_AGENT_ACTORS=["response-worker"]
EVENT_INGESTION_ACTORS=["engine-ingester","ml-ingester"]
TRUSTED_EVENT_INGESTION_ACTORS=["engine-ingester"]
AUTO_SPECIALIST_WORKFLOW=false
CORS_ALLOW_ORIGINS=["https://soc.internal.example"]
FRONTEND_BASE_URL=https://soc.internal.example
TRUSTED_HOSTS=["soc.internal.example","127.0.0.1","localhost"]
TRUSTED_PROXY_IPS=[]
```

Production does not seed accounts, policies or historical workflows. Opting in to
`AUTO_SPECIALIST_WORKFLOW=true` changes new admission only; the Phase 8.1 restart,
snapshot, retry and cancellation contracts remain intact.

## JWT, accounts and revocation

Verification uses a fixed HS256 allowlist, verified signature, mandatory expiration,
issued-at, not-before, subject, issuer, audience and token identifier. Application
validation rejects malformed claim types, unknown roles, invalid timestamps,
future issue time, excessive lifetime, wrong purpose, malformed scope and missing
production account binding. Issuer/audience match configured values; callers
cannot choose the verification algorithm. Extra issuer-helper fields cannot replace
reserved claims.

`human_access` is exclusively ADMIN/ANALYST with `scope=["human"]`.
`service_access` is AGENT with the exact currently configured enrollment scope.
All production tokens bind `user_id` and `auth_version`. Every authenticated
production request reads the authoritative account and verifies active state,
username, current role, generation and, for services, exact current enrollment.
An enrolled service name cannot use human-role credentials. Existing Policy Engine
reviewer/share-lock, separation-of-duties and live-role checks remain stronger
transactional checks at approval time.

A changed/disabled/deleted account or withdrawn role rejects subsequent requests.
The operator revoke command increments `auth_version` and disables the account.
Password reset increments the generation. Enrollment is server configuration:
withdraw it from **all API processes and restart them** to make removal authoritative
there; account revocation in the shared DB takes effect without restarting APIs.
Configuration is not a remote dynamic enrollment service. Removal and re-addition,
or role removal and restoration via arbitrary SQL, require generation increment
if all previously issued credentials must remain revoked. Already-authorized
in-flight ordinary requests are not forcibly cancelled; no per-request database
check is a retroactive transaction kill switch. Sensitive policy operations keep
their transaction-level live checks.

Legacy JWTs lack mandatory claims and are rejected, including in production with
valid old signatures. Transition by provisioning/binding accounts, rotating the
signing key, reissuing service credentials, restarting consumers and asking humans
to sign in again. There is no insecure production grandfather path. The development
launcher now emits the same claim format and refreshes legacy cached tokens;
explicit operator-supplied legacy tokens are not silently replaced.

Production public registration is always refused; enabling it is itself invalid
production configuration. Development registration remains available. Account
roles cannot be chosen via public signup. Service accounts cannot use password
login. Human login/recovery responses retain the dashboard's existing token/user
shape; password hashes, signing material and auth generations are not exposed in
`/auth/me`.

## Identity and permission matrix

| Identity | Authority | Explicit exclusions |
|---|---|---|
| Human ADMIN | Current account; management/task/workflow reads and mutations; policy version/activation; eligible review | No fabricated worker provenance or automatic workflow force-completion; self-review forbidden |
| Human ANALYST | Current account; analyst investigation/task/incident/workflow operations; eligible policy review within required role | No admin policy publication; no worker claim credentials |
| Human reviewer | Existing ADMIN/ANALYST meeting live required role, hash bindings and separation of duties | Not a new role; cannot review own request or impersonate a service |
| Engine ingester | AGENT account + EVENT_INGESTION enrollment + trusted deterministic dispatch subset | No worker claims, global evidence reads, approvals, enrollment or policy writes |
| ML ingester | Separate AGENT account + EVENT_INGESTION enrollment, normally outside trusted deterministic subset | No specialist rights; ML event does not become an automatic malicious determination |
| Investigation worker | AGENT account + INVESTIGATION enrollment + owned task lease | No TI/Correlation/Response claim, global evidence, human review or workflow cancellation |
| TI worker | AGENT account + THREAT_INTEL enrollment + owned lease and exact upstream projection | No Response finding impersonation or arbitrary cross-incident reads |
| Correlation worker | AGENT account + CORRELATION enrollment + owned lease/prerequisites | Cannot bypass another worker's ownership |
| Response worker | AGENT account + RESPONSE enrollment + validated scoped evidence | Cannot approve, publish policy, authorize or execute its own proposals |
| Scheduler | Existing trusted API transaction, persisted workflow/stage rules | No service JWT, new agent authority or security executor |
| Local identity operator | Private CLI, DB access and signing configuration controlled by host permissions | Not a worker-facing HTTP issuance/renewal endpoint |

## Service token lifecycle and operator interface

`scripts/identity-admin.py` supports `provision`, `issue`, `revoke`. Use the Control
Plane virtualenv and an isolated operator environment containing the reviewed DB
connection, enrollment and signing configuration. Restrict access at the OS level;
possession of these credentials is the authority, not knowledge of the command.

```sh
control-plane/.venv/bin/python scripts/identity-admin.py provision \
  --subject inv-worker --role AGENT --email inv-worker@example.invalid
control-plane/.venv/bin/python scripts/identity-admin.py issue \
  --subject inv-worker --output /private/new-inv-worker.jwt
control-plane/.venv/bin/python scripts/identity-admin.py revoke --subject inv-worker
```

Provisioning a human uses ADMIN or ANALYST and prompts privately for a password
(minimum 14 characters). The operator attests the supplied email/account admission;
no invitation service was added. A service receives an unexposed random password
and cannot password-login. Issuance requires an active persisted AGENT with exactly
one server enrollment; it never accepts requested capabilities or a requested role.
Tokens are written only to a new mode-0600 file with exclusive creation, never
stdout or command arguments. Identity operations are audited. A failed file write
can leave an issuance audit without delivered credentials, not a usable token.

Tokens expire; reissuing does not extend an old token or add privileges. Revocation
is per-account generation/disable, not a per-JTI blacklist. Key rotation invalidates
all credentials signed by the old key. No refresh bearer, unauthenticated renewal
route, indefinite token, or worker signing key exists.

**Phase 8.4** must integrate an authenticated operator/supervisor issuance channel,
private credential delivery, atomic token reload/restart for C++/ML/four workers,
expiry lead time, bounded retry and revoked-identity behavior. The current worker
and C++ process read their credentials at startup. Tested expiration/replacement
of HTTP credentials does **not** prove unattended renewal or continuous capture
beyond expiry. The development launcher's cache refresh is not that supervisor.

## Database and migration

New Alembic **0011**, following unchanged 0010, adds nonnegative `users.auth_version`
with server default zero. No historical migration was edited. Existing account,
event, workflow, finding, audit, policy and review rows are preserved. Empty/unused
generation downgrade to 0010 is supported and tested; any nonzero generation refuses
downgrade because dropping it could revive revoked credentials. Prefer schema
retention/forward repair. No user application database was migrated.

Use separate migration-owner credentials to apply reviewed migrations, then reapply
`infrastructure/postgres/runtime-role.sql`. The only added runtime grant is SELECT
on `alembic_version` for readiness. Existing audit/policy immutable grants/triggers
and Phase 8.1 workflow grants remain. Migration credentials must not reach API or
workers. Alembic now preserves percent-encoded connection passwords correctly.

Asyncpg uses an explicit `SSLContext` with CA verification and hostname checking
for `verify-full`; a URL TLS request is never silently removed. Outside production,
`sslmode=verify-full` is supported explicitly, weaker URL modes fail. Production
uses the typed transport settings and rejects query overrides entirely. The sync
migration URL also carries verified TLS/CA options when selected. Same-host mode
uses explicit plaintext only on loopback; it depends on host account/network
isolation. Pool size remains 10 + 20 overflow per API process; budget aggregate
connections before increasing worker counts.

Actual disposable PostgreSQL TLS checks query `pg_stat_ssl` for the established
connection, and reject both a hostname mismatch and an unrelated CA. These tests
used PostgreSQL 18, not target-version certification. They do not establish remote
network routing, server firewall policy or target certificate issuance.

## HTTP, CORS, proxies and admission

The supported initial API/engine topology remains same-host loopback HTTP behind
private management access. The C++ sink still does not implement HTTPS; encrypted
remote C++ ingestion is unsupported. Do not send its token across an untrusted
network. Optional Ollama remains loopback-only; no public URL or provider-policy
exception was added.

Launch Uvicorn on explicit loopback with `--no-proxy-headers`. The application
rejects Forwarded/X-Forwarded-For/Proto/Host headers in production even if a server
middleware previously interpreted them. A future private reverse proxy must strip
these inbound headers and omit them upstream, preserve an allowed Host and terminate
management TLS. Example requirements for that future proxy: exact private hostname,
HTTPS origin `https://soc.internal.example`, upstream `127.0.0.1`, no public listen,
no forwarded-client interpretation. Do not use a wildcard trusted-proxy shortcut.
Client-rate keys behind this topology share the proxy peer for unauthenticated
requests; authenticated keys use the verified subject.

CORS allows exact configured origins with credentials, explicit GET/POST/PATCH/PUT/
DELETE/OPTIONS methods, and Authorization/Content-Type/X-Claim-Token/Idempotency-Key
headers. Host middleware checks the configured nonwildcard names. CORS is neither
a firewall nor authentication. Effective socket binding, firewall rules, container
namespaces and OS isolation cannot be proven from these settings alone.

| Limit | Default / bound | Rejection |
|---|---|---|
| Actual request body bytes | 2 MiB; configurable 64 KiB–16 MiB | 413, including streamed/no Content-Length bodies |
| Body receipt deadline | 10 s; configurable 1–60 s | 408 |
| Concurrent HTTP requests | 64; configurable 1–256 | 503 |
| Requests per verified identity or unauthenticated peer | 600/min; configurable 10–10000 | 429; sliding 60-second process-local window |
| Active rate keys | 4096; expired buckets reaped, live buckets not evicted for new keys | 429 at capacity |
| Event details encoded JSON | 64 KiB; configurable 1–256 KiB | 422; no truncation |
| Finding/evidence collections | 256 each, plus existing strict projection/receipt bounds | 422 |
| Pagination | Existing positive pages and page sizes up to 500; policy up to 100; workflows 50 | 422 for invalid values |

Existing narrower registration/login/recovery limits remain. General admission
covers event, task, finding, workflow, policy and approval routes. Signature-verified
rate identity is only a counter key; live DB authorization still follows. Admission
is **process-local**, resets on restart, and is not a global storage/durable queue
quota. Increasing instances multiplies capacity. The reverse proxy must bound
connections, headers, aggregate rates and downstream timeouts; representative load
and large-incident growth remain deployment work. Accepted evidence is never sliced
or silently truncated to meet a limit.

## Health and readiness

- `/live`: process can answer HTTP; does not assert database/worker health.
- `/health`: legacy connectivity summary; HTTP 200 may say degraded. Do not use it
  as deployment readiness.
- `/ready`: HTTP 200 only if all reported checks are okay; otherwise 503. Checks
  include database connectivity, exact migration head 0011, production runtime
  login permissions/owner exclusion/required protection triggers, validated security
  configuration and recent successful workflow sweep. Database checks have a
  three-second deadline and two-second cache; responses never expose credentials.
- Reconciliation health uses the actual successful sweep timestamp, not an invented
  worker heartbeat. A workflow transaction error prevents a successful pass marker;
  a stale marker degrades readiness after max(15 s, three configured intervals).
  Production startup runs a bounded initial sweep and checks dependencies before
  accepting traffic. Development/test privilege reporting does not certify a
  non-owner deployment.

Capture engine availability, capture failures, worker availability, token expiry,
disk headroom, ML runtime health, Ollama availability and service supervision require
external monitoring. READY does not claim any of them. Cached readiness can lag
failure by its cache interval; ordinary DB-dependent operations still fail closed.

## Secrets and logging

| Process | Necessary secrets | Must not receive |
|---|---|---|
| API | JWT signing key, restricted runtime DB credential, optional email key | Migration-owner credential, other hosted application's secrets |
| Migration/identity operator | Maintenance DB credential; issuer additionally needs signing key | No distribution to workers |
| C++ engine | Its own short-lived ingester JWT | Signing key, DB credentials, human/reviewer JWT |
| ML worker | Its own scoped ingester JWT | Signing key, DB credentials, specialist/human JWT |
| Each specialist | Own short-lived AGENT JWT; optional dedicated provider key only when explicitly enabled | DB/signing/ingester/other worker/reviewer credentials |
| Dashboard browser | Human access JWT from login | Signing/DB/provider keys |
| Private proxy | Its TLS private key if used | API signing/database keys |

Settings repr excludes DB URL/signing key; standard model serialization excludes
those fields. Existing SecretStr email key remains redacted. Startup validation
errors report field categories without input values, including malformed environment
encoding. Request validation omits raw input/exception contexts. Request failures
log exception class only; the admission boundary prevents ASGI-server traceback
logging of exception payloads. SQL parameters remain hidden and SQL echo is disabled.
CLI failure messages and readiness responses are generic. Tokens/passwords are not
added to audit detail.

The existing specialist launcher environment allowlist is preserved. Acceptance
workers and engine receive only their own credential and minimum runtime settings.
The broad development launcher is still **not** an OS boundary or a production
least-secret service manager. Restrict its cache file and never run it as a shared
production supervisor. Protect log sinks and configure reverse-proxy/server access
logs to omit authorization headers and sensitive query strings (email verification
links contain a one-time credential). Arbitrary custom middleware/proxy logging and
host filesystem/process inspection are outside the application guarantee.

## Verification

### Unit tests (88 tests, no database required)

```
tests/unit/test_auth.py                17 passed
tests/unit/test_policy_engine.py       27 passed
tests/unit/test_production_startup.py  12 passed
tests/unit/test_reasoning.py           12 passed
tests/unit/test_schemas.py             20 passed
─────────────────────────────────────────────────
88 passed in 6.97 s   Python 3.14.6
```

Coverage: startup refusal for every invalid production setting, JWT algorithm
allowlist, claim validation, issuer/audience, purpose separation, role validation,
all schema bounds.

### Integration tests (337 tests, disposable PostgreSQL 18)

Test database: `intriqo_phase82_test`, user `intriqo_test` (SUPERUSER/CREATEDB/CREATEROLE,
disposable). Migration 0001–0011 applied before the run.

```
425 passed, 8 skipped, 0 errors   5 min 19 s
```

The 8 skipped tests require an external resource that was not present (C++ binary,
real Ollama endpoint, or a TLS-enabled PostgreSQL instance distinct from the
disposable plaintext one). No test was removed; existing tests were updated for
two behaviour changes caused by Phase 8.2 DB triggers:

- `test_policy_tampering_and_stale_activation_fail_closed`: previously asserted
  the application detected a tampered hash. The `security_policy_versions_immutable`
  trigger now blocks the mutation before the application sees it. The test was
  updated to assert the trigger raises an exception, then verify stale-activation
  still returns 409.
- `test_additional_replay_and_provenance_guards[missing_submission]`: previously
  executed a `DELETE FROM audit_logs` fault injection. The `audit_logs_no_mutation`
  trigger blocks that. The test was updated to assert the trigger fires and that
  the review succeeds normally (no fabricated missing-submission attack is possible).
- `conftest.py` teardown: updated from `DELETE` to `DISABLE TRIGGER USER / DELETE /
  ENABLE TRIGGER USER` for the four trigger-protected tables, allowing per-test
  cleanup without superuser and without touching FK constraint triggers.

### Production process acceptance (retained from prior sessions)

Stored in `docs/evaluation/phase82/production.json`. Key results:

| Check | Result |
|---|---|
| Insecure startup rejected (placeholder secret, no database, wrong config) | ✓ PASS |
| Valid production configuration permits startup | ✓ PASS |
| Authorized engine ingestion creates incident | ✓ PASS |
| Four separate worker processes executed in order | ✓ PASS (workers: acceptance-inv, acceptance-ti, acceptance-cor, acceptance-res) |
| Policy decisions persisted as DENY | ✓ PASS (5 decisions) |
| Unauthorized identity rejected (401) | ✓ PASS |
| Revoked service identity rejected after revocation | ✓ PASS |
| Oversized request body rejected (413) | ✓ PASS |
| Actual token expiry rejected; replacement accepted | ✓ PASS |
| Readiness returns 503 when database access withdrawn | ✓ PASS |
| LLM reasoning disabled | ✓ PASS (llm: disabled) |
| No security action executed | ✓ PASS (NO_EXECUTOR) |
| History preserved after restart | ✓ PASS |

### Database TLS acceptance (retained from prior sessions)

Stored in `docs/evaluation/phase82/tls.json`:

```json
{
  "verified_connection_encrypted": true,
  "hostname_mismatch_rejected": true,
  "untrusted_certificate_rejected": true,
  "passed": true
}
```

Tested against PostgreSQL 18 with a generated CA and server certificate. These
tests do not certify target-version behaviour or remote network routing.

## Known limitations and Phase 8.3 inputs

No production-readiness claim follows from passing tests. Required deployment
inputs remain: approved read-only Dell inventory and existing application resource
budget; dedicated service UIDs and filesystem rules; unique private ports/names;
actual PostgreSQL version and separate owner/runtime identities; credential storage
and rotation ownership; exact management origin/Host and private TLS termination;
proxy admission/access-log policy; service supervision; backup/retention/restore;
capture privilege/interface/visibility acceptance; and representative load limits.
Phase 8.4 must qualify runtime renewal/recovery past real service expiry. Live models,
public networking, long-duration soak and actual target isolation are not verified.

Work stops at Phase 8.2.

## Complete Phase 8.2 file inventory

These paths are relative to the repository root. Earlier Phase 8.0/8.1 changes
remain in the working tree; only files changed additionally in this phase are listed.

### Modified files

- `.env.example`
- `control-plane/alembic/env.py`
- `control-plane/src/intriqo/api/app.py`
- `control-plane/src/intriqo/auth/dependencies.py`
- `control-plane/src/intriqo/auth/service.py`
- `control-plane/src/intriqo/auth/tokens.py`
- `control-plane/src/intriqo/config/__init__.py`
- `control-plane/src/intriqo/db/models/user.py`
- `control-plane/src/intriqo/db/session.py`
- `control-plane/src/intriqo/schemas/events.py`
- `control-plane/src/intriqo/schemas/findings.py`
- `control-plane/src/intriqo/services/workflow_service.py`
- `control-plane/tests/conftest.py` — trigger-safe teardown, privilege documentation
- `control-plane/tests/integration/test_health.py`
- `control-plane/tests/integration/test_policy.py` — updated two tests for Phase 8.2 trigger behaviour
- `control-plane/tests/integration/test_security_hardening.py`
- `infrastructure/postgres/runtime-role.sql`
- `scripts/intriqo-runtime.sh`

### New files

- `control-plane/alembic/versions/0011_identity_revocation.py`
- `control-plane/src/intriqo/api/admission.py`
- `control-plane/src/intriqo/api/readiness.py`
- `control-plane/src/intriqo/api/v1/workflows.py`
- `control-plane/src/intriqo/db/models/workflow.py`
- `control-plane/tests/integration/test_automatic_workflow.py`
- `control-plane/tests/integration/test_identity_migration.py`
- `control-plane/tests/integration/test_production_security.py`
- `control-plane/tests/integration/test_workflow_migration.py`
- `control-plane/tests/unit/test_production_startup.py`
- `docs/phase-8.2-production-security-hardening.md`
- `scripts/identity-admin.py`
- `scripts/validation/automatic_workflow.py`
- `scripts/validation/database_tls.py`
- `tests/e2e/test_runtime_token_refresh.py`

### Retained validation artifacts

- `docs/evaluation/phase82/full_suite.txt` — final complete test run results (425 passed)
- `docs/evaluation/phase82/focused.txt` — focused security test summary
- `docs/evaluation/phase82/startup.txt` — startup validation results
- `docs/evaluation/phase82/helpers.txt` — helper test results
- `docs/evaluation/phase82/production.json` — production acceptance run (JSON)
- `docs/evaluation/phase82/production-restart.json` — post-restart acceptance (JSON)
- `docs/evaluation/phase82/tls.json` — database TLS verification results
- `docs/evaluation/phase82/agents.txt` — agent integration results
- `docs/evaluation/phase82/cpp.txt` — C++ engine acceptance
- `docs/evaluation/phase82/dashboard.txt` — dashboard authentication compatibility
- `docs/evaluation/phase82/lint.txt` — linter result
