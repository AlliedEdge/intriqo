# Phase 8.6A — Target Deployment Qualification

**Status:** COMPLETE — rc2 candidate approved for Phase 8.6B physical deployment  
**Date:** 2026-12-07  
**Git revision:** `5a3bc6f` (main)  
**Release candidate:** `intriqo-0.1.0-rc2-linux-x86_64.tar.gz`  
**SHA-256:** `949503a0c5f1bfff94ecea4a8c9dcdb2454c98cb9b79cfa61f0f9f1de39c50cc`

---

## Target

| Attribute | Value |
|---|---|
| Hardware | Dell OptiPlex (i7-3770, 4c/8t, 13 GiB usable RAM) |
| OS | Ubuntu 26.04.1 LTS |
| Kernel | 7.0.0-43-generic |
| glibc | 2.43 |
| Python | 3.14.4 at `/usr/bin/python3.14` |
| Docker | 29.x with Compose v2 |
| systemd | 259 |
| Available RAM (measured) | ~11 GiB before INTRIQO |
| Existing workload | Kibolens — 9 Docker containers, ~1 GiB combined |

**Constraint:** Kibolens must remain completely unaffected. INTRIQO does not modify Docker networks, firewall rules, or any other service configuration on the Dell.

**Management access:** SSH local port forwarding to `127.0.0.1:18443` only. No public exposure, no Cloudflare, no Tailscale changes.

---

## Scope

This phase qualifies the existing INTRIQO 0.1.0 codebase for the Dell target without deploying to it. Eight tasks were executed:

| Task | Description | Outcome |
|---|---|---|
| T8 | Resource budget — `intriqo.slice` limits | DONE |
| T9 | Systemd unit review — dependency chain | DONE |
| T10 | Preflight script expansion | DONE |
| T11 | PostgreSQL 17 Docker Compose project | DONE |
| T12 | Installation rehearsal from extracted archive | DONE |
| T13 | Full regression suite | DONE |
| T14 | rc2 archive generation | DONE |
| T15 | Documentation (this document) | DONE |

---

## Task 8 — Resource Budget

**Files:** `infrastructure/systemd/intriqo.slice`, `infrastructure/systemd/intriqo-api.service`

The slice was recalibrated for the Dell's actual memory and CPU envelope.

| Setting | Before | After | Rationale |
|---|---|---|---|
| `MemoryMax` | 4608M | **4096M** | Dell has 13 GiB; Kibolens ~1 GiB + system ~2 GiB leaves ~10 GiB; INTRIQO takes 4 GiB conservatively |
| `MemoryHigh` | 4096M | **3584M** | Soft throttle 512 MiB below hard cap |
| `CPUQuota` | 750% | **300%** | 8 logical cores = 800%; leaves 500% for Kibolens + OS + DB container |

The PostgreSQL 17 Docker container is **outside** `intriqo.slice` — it runs in a Docker cgroup and its resource budget is enforced separately in `infrastructure/docker/intriqo-postgres.yml` (512M memory, 1.0 CPU). This is explicitly documented in the slice unit comments.

Per-service limits in individual units remain unchanged and continue to serve as the primary enforcement mechanism. The slice cap is a secondary safety net.

---

## Task 9 — Systemd Unit Review

**Files:** `intriqo.target`, `intriqo-api.service`, `intriqo-backup.service`

**Problem found:** All units had `After=postgresql.service` and `intriqo-api.service` had `Requires=postgresql.service`. With a Docker Compose database, `postgresql.service` does not exist on the Dell host. These dependencies would cause startup failure.

**Fix:** Replaced `postgresql.service` references with `After=docker.service` (soft ordering only, no `Requires=`). The DB container is started manually before `intriqo.target` per the runbook.

**Coordination audit results:**

| Check | Result |
|---|---|
| All 6 operational services have `PartOf=intriqo.target` | ✓ |
| All 7 services assigned `Slice=intriqo.slice` | ✓ |
| Stopping `intriqo.target` stops all `PartOf` members | ✓ |
| Stopping `intriqo.target` does NOT affect Docker, Kibolens, or OS services | ✓ |
| No reference to Caddy, Kibolens, or any external service in dependency lines | ✓ |
| `intriqo-backup.service` intentionally NOT `PartOf=intriqo.target` (timer-driven) | ✓ |
| `intriqo-renew.service` has `Requires=intriqo-api.service` (correct — renewal is useless without the API) | ✓ |

---

## Task 10 — Preflight Expansion

**File:** `scripts/deployment/preflight.sh`

The script grew from ~40 checks to **53 checks across 15 sections**. New checks added for the Dell target:

| Check | Gate |
|---|---|
| Ubuntu version | >= 24.04 (FAIL if older) |
| Kernel version | >= 5.8 (cgroup v2 + BPF) |
| cgroup v2 | `/sys/fs/cgroup/cgroup.controllers` present |
| systemd version | >= 245 (ProtectClock, ProtectKernelLogs) |
| glibc version | >= 2.34 (engine GLIBC_2.34 symbols) |
| GLIBCXX version | >= 3.4.32 (engine GLIBCXX_3.4.32) |
| libpcap runtime version | Logged from `strings libpcap.so.0.8` |
| Docker daemon | Reachable + version >= 24.0 |
| Docker Compose v2 | `docker compose version` |
| Python venv module | `python3.14 -m venv --help` |
| Python ensurepip | `python3.14 -m ensurepip --version` |
| Available memory | >= 4608 MiB at startup time |
| Engine binary ldd check | No "not found" in `ldd intriqo-engine` output |
| Engine import smoke | `from intriqo.api.app import create_app` |
| Port 15432 | Available for DB container |

The PostgreSQL section was changed from a hard `psql` / `pg_isready` requirement to an informational check: psql is optional on the Dell (Alembic uses asyncpg; psql is only needed for manual administration).

**Verification on dev machine (Ubuntu 26.04.1, Python 3.14.4, Docker 29.9.1):**
- 30 PASS, 16 WARN (credentials/config not yet provisioned — expected), 7 FAIL (service accounts not yet created — expected)
- Exit 0 with `--report-only`

---

## Task 11 — PostgreSQL 17 Docker Compose

**Files:** `infrastructure/docker/intriqo-postgres.yml`, `infrastructure/docker/postgres-init/`

A dedicated Docker Compose project (`intriqo-db`) isolates the INTRIQO database from Kibolens and all other workloads on the Dell.

| Setting | Value | Rationale |
|---|---|---|
| Image | `postgres:17-alpine` | Minimal footprint, official image |
| Project name | `intriqo-db` | Completely isolated from Kibolens Compose projects |
| Port binding | `127.0.0.1:15432:5432` | Loopback-only — never exposed to any network interface |
| Named volume | `intriqo-db-pgdata` | Survives container recreation |
| Memory limit | 512M | Conservative for Dell coexistence; outside `intriqo.slice` |
| CPU limit | 1.0 | Leaves 7 cores for INTRIQO services + Kibolens |
| `shared_buffers` | 128MB | Sized for 512M container budget |
| `max_connections` | 50 | Matches `intriqo_api` `CONNECTION LIMIT 50` |
| Health check | `pg_isready` | Container reports healthy only when accepting connections |
| Network | `internal: true` bridge | No external routing |
| Capabilities | `ALL` dropped, only `CHOWN SETUID SETGID DAC_OVERRIDE` | Minimal privilege |
| `no-new-privileges` | `true` | No privilege escalation inside container |

**Roles created by init script:**

| Role | Privileges | Use |
|---|---|---|
| `intriqo_owner` | `LOGIN CREATEDB NOCREATEROLE` CONNECTION LIMIT 5 | Alembic migrations only |
| `intriqo_api` | `LOGIN NOCREATEDB NOCREATEROLE` CONNECTION LIMIT 50 | Runtime API (DML only, no DDL) |

DML grants (`SELECT/INSERT/UPDATE/DELETE`) are applied separately after `alembic upgrade head` by running `infrastructure/postgres/runtime-role.sql`.

**Compose config validated:** `docker compose -p intriqo-db config` exits 0, `host_ip: 127.0.0.1` confirmed in resolved config.

---

## Task 12 — Installation Rehearsal

**Extract path:** `/tmp/intriqo-rc2-extract/`

The 0.1.0 archive (pre-rc2) was extracted and walked through installation steps in isolation from the dev repo.

**20 PASS items confirmed:**
- Archive SHA-256 verified
- Engine binary SHA-256 matches Task 2 baseline (`82df5b19...`)
- All shared libraries resolve (`ldd` no "not found")
- No `.pth`/`.egg-link` files pointing to dev repo
- `python3.14 -m venv` bootstraps clean
- `pip install --no-deps -r requirements-runtime.txt` exits 0
- Packages install from extracted `pyproject.toml` roots (not `src/` subdirs)
- Core imports succeed: `intriqo.api.app`, `intriqo.api.readiness`, `intriqo_agents.orchestrator.main`
- 11 Alembic migrations present (`0001`–`0011`)
- `install.sh` `REPO_ROOT` computed from `dirname` (portable, no hardcoded paths)
- No `.git` directory or `.pyc` files in archive

**8 gaps found — all already fixed in repo (committed in this phase):**

| Gap | Description | Fix |
|---|---|---|
| G01 | `mypy-extensions==1.2.0` missing from `requirements-runtime.txt` | Task 3 |
| G02 | `intriqo.target` had `After=postgresql.service` | Task 9 |
| G03 | `intriqo-api.service` had `Requires=postgresql.service` | Task 9 |
| G04 | `intriqo.slice` had `MemoryMax=4608M`, `CPUQuota=750%` | Task 8 |
| G05 | `intriqo-proxy.service` had `NoNewPrivileges=no`, port 443 | Task 7 (prior phase) |
| G06 | `intriqo-backup.service` missing hardening directives | Task 9 |
| G07 | `infrastructure/docker/` absent from archive | Task 11 |
| G08 | `preflight.sh` missing new checks | Task 10 |

None of the gaps required new code changes — all were already in the repo when the rehearsal ran. The rc2 build picks up all fixes.

---

## Task 13 — Regression Suite

All test suites run to completion with zero failures.

| Suite | Tests | Passed | Skipped | Failed | JUnit XML |
|---|---|---|---|---|---|
| Agents unit | 366 | 366 | 0 | 0 | `junit-agents-unit.xml` |
| Control-plane unit | 138 | 138 | 0 | 0 | `junit-cp-unit.xml` |
| Control-plane integration + security | 346 | 338 | 8 | 0 | `junit-cp-integration.xml` |
| Frontend (Vitest) | 32 | 32 | 0 | 0 | `junit-frontend.xml` |
| **Total** | **882** | **874** | **8** | **0** | |

8 skipped tests require a live LLM configuration (`INTRIQO_RUN_LIVE_LLM_TESTS=1`) or a full running stack — not applicable to unit/integration qualification.

**Notable finding:** Two integration tests (`test_policy_tampering_and_stale_activation_fail_closed`, `test_additional_replay_and_provenance_guards[missing_submission]`) initially failed with an unmigrated test database. The root cause: `conftest.py` creates tables via `Base.metadata.create_all` (SQLAlchemy model metadata), which does not install Alembic-managed DB triggers (`audit_logs_no_mutation`, `policy_review_guard`). Running `alembic upgrade head` before the test suite resolves this. This is a test environment setup requirement, not an application defect. **The installation runbook mandates `alembic upgrade head` before starting services**, which satisfies both production and test requirements.

JUnit XML files are in `docs/evaluation/phase86a/`.

---

## Task 14 — rc2 Archive

**Archive:** `dist/releases/intriqo-0.1.0-rc2-linux-x86_64.tar.gz`  
**Size:** 7,473,713 bytes (7.1 MiB)  
**SHA-256:** `949503a0c5f1bfff94ecea4a8c9dcdb2454c98cb9b79cfa61f0f9f1de39c50cc`  
**Git revision:** `5a3bc6f`  
**Staged files:** 257

Changes from 0.1.0 → rc2:
- `requirements-runtime.txt` now includes `mypy-extensions==1.2.0`
- All systemd units reflect Phase 8.6A changes (no `postgresql.service`, correct slice limits, hardened proxy)
- `infrastructure/docker/` included (`intriqo-postgres.yml` + `postgres-init/`)
- `preflight.sh` includes all 15 new checks
- Manifest `remaining_blockers` updated

**Extraction verification:** All 17 required files PRESENT, engine smoke test PASSED, checksum VERIFIED.

Engine binary SHA-256 (`82df5b19...`) is **unchanged** from the Task 2 baseline — the same x86-64 baseline binary is used for the Dell.

---

## Binary Compatibility Summary (from Task 2)

| Requirement | Engine max | Dell target | Status |
|---|---|---|---|
| glibc | 2.34 | 2.43 | ✓ |
| GLIBCXX | 3.4.32 | 3.4.35 | ✓ |
| CXXABI | 1.3.13 | present | ✓ |
| libpcap | 0.8 | 1.10.6 | ✓ |
| CPU ISA | x86-64 baseline | i7-3770 (Ivy Bridge, SSE4.2) | ✓ |
| AVX2/AVX-512 instructions | 0 | not needed | ✓ |

---

## Open Items for Phase 8.6B

The following actions remain for the physical deployment phase. None are code changes — all require operator access to the Dell:

1. SSH to Dell, run `preflight.sh --report-only`, resolve any new FATILs
2. Create service accounts: `provision-users.sh`
3. Create directory layout: `create-layout.sh`
4. Install release: `INTRIQO_VERSION=0.1.0-rc2 sudo install.sh`
5. Start DB container: `docker compose -p intriqo-db -f infrastructure/docker/intriqo-postgres.yml up -d`
6. Run migrations: `alembic upgrade head` (with `intriqo_owner` credentials)
7. Apply DML grants: `psql intriqo < infrastructure/postgres/runtime-role.sql`
8. Issue service credentials: `provision-credentials.sh`
9. Enable services: `systemctl enable --now intriqo.target`
10. Verify: `verify-deployment.sh`

See `docs/deployment/dell-installation-runbook.md` for the complete ordered procedure.
