# Phase 8.2.1 — Final verification and reproducibility checkpoint

Executed: 2026-12-06, Asia/Kolkata (10:03–11:07 UTC).  
Base commit: `12ffa395587c24b77e7cdeff1081aed2c818dc65`.  
Working-tree modifications at close: `.gitignore`, `control-plane/tests/conftest.py`,
`control-plane/tests/integration/test_policy.py`, `control-plane/requirements-lock.txt` (new),
`docs/evaluation/phase821/` (new).

No Dell server access, no application database migration, no Phase 8.3 work, no commit or push.

---

## Executive decision

**GO — proceed to Phase 8.3.**

All regression, security, acceptance and diff checks passed.
One genuine coverage gap was identified and filled (application-level hash-mismatch
detection). One portability concern is documented (Anaconda-linked venv) but does
not block Phase 8.3 packaging. No credential leakage, no trigger weakening, no
Phase 8.1 regressions.

---

## Exact tested runtime versions

| Component | Version | Source |
|---|---|---|
| Python (control-plane venv) | 3.14.6 | Anaconda `/home/rayan/anaconda3/bin/python3.14` |
| Python (agents venv) | 3.14.4 | System `/usr/bin/python3.14` |
| FastAPI | 0.165.2 | pip |
| Starlette | 1.10.0 | pip |
| SQLAlchemy | 2.1.10 | pip |
| asyncpg | 0.32.0 | pip |
| Pydantic | 2.14.4 | pip |
| pydantic-settings | 2.16.4 | pip |
| Alembic | 1.20.1 | pip |
| python-jose | 3.5.0 | pip |
| bcrypt | 5.1.0 | pip |
| uvicorn | 0.55.0 | pip |
| httpx | 0.29.0 | pip |
| pytest | 9.2.0 | pip |
| pytest-asyncio | 1.5.0 | pip |
| anyio | 4.16.0 | pip |
| PostgreSQL | 18.6 | Ubuntu package |
| Node.js / vitest | 1.6.1 | npm |

Full freeze: `control-plane/requirements-lock.txt`.

---

## Dependency inventory and portability notes

The control-plane venv `python3.14` symlink resolves to
`/home/rayan/anaconda3/bin/python3.14` (Python 3.14.6).  A system binary at
`/usr/bin/python3.14` (3.14.4) also exists but is a different patch version.

**Phase 8.3 action required**: the deployment package must provision its own
Python 3.14 installation and create a fresh venv from `requirements-lock.txt`
rather than copying this venv.  The lock file pins exact versions.  The venv
itself is not portable across machines.

The agents venv was rebuilt from `/usr/bin/python3.14` (3.14.4); its previous
venv pointed to the old `Workspace1` mount path and had broken symlinks.

No Anaconda-specific paths appear in tracked source files.  The developer home
path `/home/rayan/anaconda3/...` appears only in historical evaluation text
artifacts (`docs/evaluation/phase81/helpers.txt`) as raw pytest warning output.

---

## Database isolation methodology

A dedicated PostgreSQL 18 cluster was initialised from scratch for this
verification run:

- Data directory: `/tmp/intriqo_pg821` (not the system cluster)
- TCP listen: `127.0.0.1:15821` (not the system port 5432)
- Unix socket: `/tmp/.s.PGSQL.15821`
- Cluster superuser: `rayan` (initdb owner, existing OS user)
- Test admin role: `intriqo821_admin` — SUPERUSER/CREATEDB/CREATEROLE,
  used only for migration tests that require `SET session_replication_role`
- Application runtime role: `intriqo821_api` — non-owner, non-superuser,
  runtime grants from `infrastructure/postgres/runtime-role.sql`
- All 11 migrations (0001–0011) applied before the test run
- Runtime grants verified: SELECT permitted on `audit_logs`,
  DELETE blocked on `audit_logs`
- Production startup correctly rejected `intriqo821_admin` as a privileged
  identity (config validator + live readiness check)

The existing system cluster (port 5432) was not started, modified, or accessed.
No existing PostgreSQL user accounts were modified.

The TLS acceptance harness used a second cluster at port 25821 with a
self-signed CA cert generated for `127.0.0.1`.

---

## Security test review — conftest and policy tests

### conftest.py teardown

Three correctness requirements verified:

1. **No fallback to dev/prod database** — `TEST_DB_URL = os.environ.get("TEST_DATABASE_URL")`;
   if unset, all DB-dependent tests call `pytest.skip()`.
2. **DISABLE TRIGGER USER, not DISABLE TRIGGER ALL** — user-defined triggers
   only; system FK constraint triggers remain active.  No superuser required.
3. **Triggers always restored** — `try/finally` wraps all DELETE statements;
   `ENABLE TRIGGER USER` executes even if a DELETE raises.

One stale comment in the `_PROTECTED_TABLES` block referred to
`DISABLE TRIGGER ALL`; corrected to `DISABLE TRIGGER USER`.

### Modified policy tests

**`test_policy_tampering_and_stale_activation_fail_closed`**  
The Phase 8.2 `security_policy_versions_immutable` trigger now blocks direct DB
mutation of `content_hash`.  The test correctly asserts `ProgrammingError` is
raised at `db.flush()`, then verifies that stale activation still returns 409.
No application-level detection path was lost because the attack is blocked before
the application layer.

**`test_additional_replay_and_provenance_guards[missing_submission]`**  
The Phase 8.2 `audit_logs_no_mutation` trigger blocks `DELETE FROM audit_logs`.
The test correctly asserts the trigger raises, then verifies the approval review
succeeds normally (the submission record cannot be forged away).

### Coverage gap identified and filled

After the trigger blocks DB mutation, the application-level hash-mismatch
detection paths in `policy_service.py` had no surviving test coverage:

- `policy()` line ≈104: returns `(None, row)` when `policy_hash(parsed) != row.content_hash`
- `activate()` line ≈148: returns 409 when stored hash no longer matches

A new test `test_application_level_hash_mismatch_produces_evaluation_invalid`
was added to `test_policy.py`.  It monkeypatches `policy_service.policy_hash` to
return `"f" * 64` without touching the DB, then verifies:

- Evaluation returns 201 with `decision=DENY`, `reasons=["EVALUATION_INVALID"]`
- Approval of that decision returns 409
- Activation with the patched hash returns 409

The patch is explicitly removed before teardown.  No DB mutation is performed.
The DB-level trigger protection is not bypassed.

---

## Fresh regression results

All suites run on the final source tree against the isolated cluster.

### Control Plane — full suite

| Metric | Value |
|---|---|
| Command | `pytest tests/ --tb=short -q --junitxml=...` |
| Environment | `APP_ENV=test TEST_DATABASE_URL=postgresql+asyncpg://intriqo821_admin:...@127.0.0.1:15821/intriqo821_test` |
| Start | 2026-12-06T10:12:42Z |
| End | 2026-12-06T10:16:27Z |
| Duration | 3 min 30 s |
| Passed | **426** |
| Skipped | **8** |
| Failed | 0 |
| Errors | 0 |
| Exit status | 0 |
| Git revision | 12ffa39 + 3 working-tree modifications |

Skip reasons (all 8): `Explicit built INTRIQO_ENGINE_BINARY required` —
the `INTRIQO_ENGINE_BINARY` variable was not set for the full suite run.
These tests were covered separately in the focused security suite (task 6).

JUnit XML: `docs/evaluation/phase821/full_suite_junit.xml`

### Focused security suite with C++ binary

| Metric | Value |
|---|---|
| Test files | `test_execution_foundation`, `test_packet_lifecycle`, `test_production_security`, `test_production_startup` |
| Engine | `build/flow-release/engine/intriqo-engine` |
| Start | 2026-12-06T10:26:31Z |
| End | 2026-12-06T10:27:14Z |
| Duration | 43 s |
| Passed | **74** |
| Skipped | 0 |
| Exit status | 0 |

Previously-skipped C++ tests now executed (7):
`test_packet_to_policy_lifecycle[scan/syn/multi/benign/insufficient/ml]` and
`test_cpp_http_sink_to_authenticated_ingestion`.

JUnit XML: `docs/evaluation/phase821/security_suite_junit.xml`

---

## Fresh production process acceptance

Run against isolated cluster, using the `--production` flag of
`scripts/validation/automatic_workflow.py`.

| Check | Result |
|---|---|
| Insecure startup (placeholder secret) rejected | ✓ PASS |
| Database owner startup rejected | ✓ PASS |
| Secure startup succeeds | ✓ PASS |
| Restricted non-owner runtime role | `intriqo_acceptance_70ccc7c4001b` |
| Real C++ synthetic detection ingested | ✓ PASS |
| Investigation worker executed (acceptance-inv) | ✓ PASS |
| Threat Intel worker executed (acceptance-ti) | ✓ PASS |
| Correlation worker executed (acceptance-cor) | ✓ PASS |
| Response worker executed (acceptance-res) | ✓ PASS |
| Policy decisions persisted as DENY | 5 decisions |
| Unauthorized identity rejected | ✓ PASS |
| Revoked service credential rejected | ✓ PASS |
| Expired credential rejected | ✓ PASS |
| Replacement credential accepted | ✓ PASS |
| Oversized request rejected | ✓ PASS |
| Incorrect migration version → not ready | ✓ PASS |
| DB access withdrawn → 503 | ✓ PASS |
| Restart preserves workflow and policy history | ✓ PASS |
| LLM reasoning | disabled |
| Security action executed | NO_EXECUTOR |
| Owned database and processes removed | ✓ |

Duration: ~30 s.  Full result JSON: `docs/evaluation/phase821/acceptance_results.json`.

This acceptance confirmed **manual token replacement**, not unattended renewal.
Continuous renewal past real service expiry remains Phase 8.4 work.

---

## Fresh database TLS acceptance

Run using `scripts/validation/database_tls.py` on its own isolated cluster
(port 25821) with a self-generated CA and server certificate for `127.0.0.1`.

| Check | Result |
|---|---|
| Connection established with CA verification | ✓ PASS |
| Hostname mismatch (`other.invalid` cert) rejected | ✓ PASS |
| Untrusted CA (unrelated self-signed cert) rejected | ✓ PASS |

Result JSON: `docs/evaluation/phase821/tls_results.json`.

These tests used PostgreSQL 18, not the target server version.  They verify
asyncpg driver TLS configuration behaviour, not network routing or target
certificate issuance.

---

## Other suites

| Suite | Result |
|---|---|
| Agents (`agents/.venv/bin/pytest tests/`) | 366 passed, 1 skipped, exit 0 |
| Helper e2e (`test_runtime_token_refresh`, `test_agent_environment`) | 5 passed, exit 0 |
| Dashboard typecheck (`tsc --noEmit`) | exit 0, no errors |
| Dashboard vitest (`vitest run`) | 25 passed across 8 files, exit 0 |

The agents venv was rebuilt from `/usr/bin/python3.14` (3.14.4) because the
previous venv pointed to the old `Workspace1` mount path.

---

## Reconciled skip reasons

| Test | Reason | Disposition |
|---|---|---|
| `test_packet_to_policy_lifecycle[*]` (6) | `INTRIQO_ENGINE_BINARY` not set in full suite run | Run in security suite with binary — all 6 PASSED |
| `test_cpp_http_sink_to_authenticated_ingestion` | `INTRIQO_ENGINE_BINARY` not set in full suite run | Run in security suite — PASSED |
| Agents: 1 test | Live LLM provider not available | Intentional; marked opt-in |

No live LLM tests were enabled.  No paid API calls were made.

---

## Git diff review

Reviewed the complete diff from base `a577d8ea` to `HEAD` plus working-tree
changes.  72 tracked files changed, 7775 insertions, 108 deletions.

| Category | Finding |
|---|---|
| Hardcoded real secrets | None found |
| Generated JWTs in source | None found |
| Database passwords in source | None found |
| Private TLS keys in source | None found |
| Real API keys | None found |
| Tracked `.env` files | None — all `.env` variants untracked, covered by `.gitignore` |
| Developer-specific absolute paths in source | None — Anaconda paths appear only in evaluation text artifacts |
| Audit trigger removals | None |
| `ENABLE ALWAYS` trigger weakening | None |
| CORS wildcard in production | Blocked by config validator (`"*" in origin` check) |
| `ssl=False` scope | Correctly guarded — only for `database_transport=local` |
| Token stdout/log leakage | None — `identity-admin.py` uses `O_EXCL | 0o600` file write |
| Phase 8.1 workflow regressions | None |
| Unauthorized permission expansions | None |
| Unrelated new dependencies | None |

**Items noted, not defects:**

- `hashed_password="disabled"` / `"disabled-test-login"` sentinels are
  intentional — these service accounts cannot authenticate via password.
- TI agent `get_correlation_context` permission addition is an intentional
  Phase 8.1 workflow feature (TI reads Investigation findings in workflow mode).
- Venv `python3.14` → Anaconda symlink is a portability note for Phase 8.3,
  not a code defect.

**Defect corrected during this phase:**

- `*.jwt` was not in `.gitignore`.  Added as a defensive measure — the operator
  `--output` path for `identity-admin.py` is free-form; this prevents accidental
  commits if the operator chooses a path inside the repo.

---

## Remaining deployment blockers

The following items are not defects in the current implementation but must be
resolved before the system can operate in its intended private deployment
environment.  They are inputs for Phase 8.3.

| Blocker | Owner phase |
|---|---|
| Venv must be rebuilt from `requirements-lock.txt` on target host (not copied from dev) | 8.3 |
| OS service UIDs and filesystem isolation for each service | 8.3 |
| Unique private ports for API, engine ingestion, management | 8.3 |
| PostgreSQL separate owner and runtime accounts on the target server | 8.3 |
| Credential storage and rotation ownership (JWT signing key, DB passwords, service JWTs) | 8.3 |
| Management origin (`CORS_ALLOW_ORIGINS`), private hostname (`TRUSTED_HOSTS`), and TLS termination | 8.3 |
| Private reverse proxy configuration (strip forwarding headers, limit connections, access log policy) | 8.3 |
| Service supervision (systemd units or equivalent) | 8.3 |
| Backup, retention and restore plan | 8.3 |
| Capture privilege, interface and visibility confirmation | 8.3 |
| Coexistence resource budget with existing hosted application | 8.3 |
| Unattended service-token renewal past real expiry | 8.4 |

---

## Phase 8.2 risk disposition update

No Phase 8.2 risk classifications changed.  The checkpoint confirmed all
RESOLVED and PARTIALLY RESOLVED items hold under fresh isolated testing.

---

## Complete file inventory

### New files produced in this phase

| Path | Description |
|---|---|
| `control-plane/requirements-lock.txt` | Exact pip freeze of the tested control-plane venv |
| `docs/phase-8.2.1-final-verification.md` | This document |
| `docs/evaluation/phase821/full_suite.txt` | Full suite raw output |
| `docs/evaluation/phase821/full_suite_junit.xml` | JUnit XML for full suite |
| `docs/evaluation/phase821/full_suite_meta.txt` | Run metadata |
| `docs/evaluation/phase821/security_suite.txt` | Security suite raw output |
| `docs/evaluation/phase821/security_suite_junit.xml` | JUnit XML for security suite |
| `docs/evaluation/phase821/security_suite_meta.txt` | Security suite metadata |
| `docs/evaluation/phase821/acceptance_results.json` | Production acceptance full JSON |
| `docs/evaluation/phase821/acceptance_run.txt` | Acceptance harness stdout |
| `docs/evaluation/phase821/tls_results.json` | TLS acceptance result |
| `docs/evaluation/phase821/tls_run.txt` | TLS run note |
| `docs/evaluation/phase821/agents_run.txt` | Agents suite output |
| `docs/evaluation/phase821/helpers_run.txt` | Helper e2e output |
| `docs/evaluation/phase821/dashboard_tests.txt` | Dashboard vitest output |
| `docs/evaluation/phase821/dashboard_typecheck.txt` | Dashboard tsc output |
| `docs/evaluation/phase821/suites_meta.txt` | Combined suites metadata |

### Modified files

| Path | Change |
|---|---|
| `.gitignore` | Added `*.jwt` to prevent accidental credential commits |
| `control-plane/tests/conftest.py` | Corrected stale `DISABLE TRIGGER ALL` comment to `DISABLE TRIGGER USER` |
| `control-plane/tests/integration/test_policy.py` | Added `test_application_level_hash_mismatch_produces_evaluation_invalid` |

---

## Required inputs for Phase 8.3

1. Read-only Dell server inventory: CPU cores, RAM, disk, existing application
   resource usage.
2. Approved service account names and UID assignments for each process.
3. Confirmed PostgreSQL version on the target server.
4. Private hostname and management origin for CORS/TrustedHost configuration.
5. TLS certificate plan for management interface (self-signed CA or public cert).
6. Credential storage decision (file-based, secrets manager, or encrypted vault).
7. Supervision choice (systemd, Docker, or other).
8. Network isolation plan: which ports are exposed to which network segments.
9. Backup and retention policy for the incident and audit databases.

Work stops at Phase 8.2.1.
