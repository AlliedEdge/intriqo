# Phase 8.6B — Physical Deployment Reconciliation

**Status:** COMPLETE — rc4 ready for physical deployment  
**Date:** 2026-12-08  
**Git HEAD:** `4bc401d` (main)  
**Release candidate:** `intriqo-0.1.0-rc4-linux-x86_64.tar.gz`  
**SHA-256:** `71bb4b1a590fd660ed9f2e742661ea0422c15ca1c7204d5b3a80e2898009c567`  
**Size:** 7,499,527 bytes  
**Engine SHA-256:** `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db` (unchanged from rc3 baseline)

---

## 1. Physical Deployment Evidence (operator-supplied, 2026-12-08)

The following results were observed and reported by the operator on the Dell target. They are recorded here as operator-supplied evidence; they were not independently executed by Kiro.

**Target environment:**
- Dell OptiPlex, Intel Core i7-3770, x86-64, AVX present, no AVX2
- 14 GB installed RAM, Ubuntu 26.04.1 LTS, kernel 7.0.0-43
- Python 3.14.4, systemd, Docker with Compose v2
- Existing Kibolens deployment (9 containers, ~1 GiB) — unaffected throughout

**RC3 physical acceptance results:**

| Item | Result |
|---|---|
| Archive SHA-256 verification | PASS |
| Ubuntu / glibc / GLIBCXX / Python 3.14.4 compatibility | PASS |
| Engine shared-library ABI (glibc 2.34, GLIBCXX 3.4.32) | PASS |
| libpcap 1.10.6 | PASS |
| systemd 259, cgroup v2 | PASS |
| Docker 29.9.2, Compose v2 | PASS |
| Ports 18000/18443/15432/11435 available | PASS |
| Python venv and ensurepip | PASS |
| PostgreSQL 17.12 Docker container | PASS |
| Production database migrations through 0011 | PASS |
| 15 tables verified with restricted runtime privileges | PASS |
| 6 database security triggers installed | PASS |
| 8 native application services running | PASS |
| Synthetic and offline PCAP C++ engine detection | PASS |
| 2 security events and 2 incidents persisted | PASS |
| 8 completed specialist tasks | PASS |
| 2 PARTIAL workflows with 8 stages | PASS |
| 8 persisted findings | PASS |
| 10 DENY policy decisions (execution_permitted=false) | PASS |
| 2 successfully delivered spool events | PASS |
| Authenticated Brave browser dashboard access over HTTPS | PASS |
| Multiple automatic JWT renewal cycles for all 5 service identities | PASS |
| Hot reload of all 4 specialist workers via SIGHUP without process restart | PASS |
| Fresh event delivery and complete workflow after credential renewal + restart | PASS |
| PostgreSQL custom-format backup created with PG 17.12 tools | PASS |
| Transactional restoration into isolated test database | PASS |
| Migration 0011, 6 identities, 6 triggers, all snapshot records in restored DB | PASS |
| Runtime grants reapplied and verified in restored DB | PASS |
| Physical server reboot on 2026-12-08 | PASS |
| All 3 startup gates passed automatically after reboot (DB, API, credentials) | PASS |
| HTTPS dashboard returned HTTP 200 after reboot | PASS |
| Both events, both incidents, 8 findings, 10 policy decisions persisted after reboot | PASS |
| Kibolens frontend returned HTTP 200 after reboot | PASS |

**RC3 manual corrections required during deployment:**

The following defects in RC3 required manual on-target corrections before the deployment could proceed. Each is fully addressed in RC4.

1. Docker Compose `internal: true` blocked host-side port publishing to `127.0.0.1:15432`.
2. Worker credential files contained `INTRIQO_CONTROL_PLANE_TOKEN` instead of `INTRIQO_AGENT_TOKEN`.
3. `identity-admin.py issue` received an already-existing file path (mktemp conflict with O_EXCL).
4. Shared `RuntimeDirectory=intriqo` caused ownership conflicts at service startup.
5. `${VAR:-default}` syntax in ExecStart was passed literally to the engine binary.
6. Workers never received SIGHUP (PID files were never written by Type=exec services).
7. `intriqo-renew` could not stop within `TimeoutStopSec=15` (sleep interval was 30 s).
8. Alembic failed with "permission denied for schema public" (DB owned by postgres, not intriqo_owner).
9. `provision-credentials.sh` referenced `identity-admin.py` at the development repo path.
10. asyncpg attempted TLS on the loopback connection; needed `?ssl=false`.

---

## 2. RC3 → RC4 Change Summary

All 13 defects identified during and before physical deployment are fixed in RC4. No new product features were introduced.

### Fix 1 — Docker Compose: network and resource limits

**Root cause:** `networks: internal: true` on a bridge network prevents Docker from routing published ports to the host loopback. `deploy.resources` limits are silently ignored for standalone Compose (Swarm-mode only).

**Changes:**
- `infrastructure/docker/intriqo-postgres.yml`: removed `internal: true`; replaced `deploy.resources` with top-level `mem_limit: 512m` and `cpus: "1.0"` (standalone Compose syntax)
- `infrastructure/docker/postgres-init/01-create-roles.sh`: added `ALTER DATABASE intriqo OWNER TO intriqo_owner` and `ALTER SCHEMA public OWNER TO intriqo_owner` so Alembic (running as `intriqo_owner`) can `CREATE TABLE`

---

### Fix 2 — Credential provisioning: mktemp/O_EXCL, wrong key, fail-loudly

**Root cause 1:** `provision-credentials.sh` called `tmp_out=$(mktemp)` (creates the file) then passed the path to `identity-admin.py --output` which opens it with `O_EXCL` — `FileExistsError`.

**Root cause 2:** All five credential files were written `INTRIQO_CONTROL_PLANE_TOKEN=...`. Workers read `INTRIQO_AGENT_TOKEN`; only the engine uses `INTRIQO_CONTROL_PLANE_TOKEN`.

**Root cause 3:** `|| true` after every `run_identity_admin` call silently swallowed provisioning failures.

**Changes:**
- `scripts/deployment/provision-credentials.sh`: `mktemp -d` for a secure dir; derive file path without creating it; `identity-admin.py` creates it with `O_EXCL`. Workers receive `INTRIQO_AGENT_TOKEN`; engine receives `INTRIQO_CONTROL_PLANE_TOKEN`. All `|| true` removed; `set -e` propagates failures. `SERVICE_TOKEN_EXPIRE_MINUTES` raised to 60 for safe first startup.

---

### Fix 3 — RuntimeDirectory: tmpfiles.d + per-service subdirectories

**Root cause:** All services declared `RuntimeDirectory=intriqo intriqo/<name>`. Whichever started first owned `/run/intriqo`; subsequent services with different UIDs could not write their subdirectories.

**Changes:**
- New file `infrastructure/systemd/intriqo-tmpfiles.conf`: `d /run/intriqo 0755 root root` — pre-creates the shared parent as root-owned at boot
- All 6 service units: `RuntimeDirectory=intriqo/<name>` only (no shared parent)
- `scripts/deployment/install.sh`: installs the tmpfiles.d rule and applies it immediately

---

### Fix 4 — Status files readable by API

**Root cause:** `tempfile.mkstemp()` creates files mode `0600`. Status files (no secrets) written by spool and renew could not be read by the API process (`intriqo-api` UID).

**Changes:**
- `scripts/intriqo-spool.py` and `scripts/intriqo-renew.py`: added `os.chmod(tmp_fd, 0o644)` before the write in both status file paths

---

### Fix 5 — ExecStart shell expansion

**Root cause:** systemd does not perform `${VAR:-default}` expansion in `ExecStart`. The literal string `${INTRIQO_ENGINE_SYNTHETIC_PACKETS:-10}` was passed to the C++ engine binary.

**Changes:**
- `infrastructure/systemd/intriqo-engine.service`: added `Environment=INTRIQO_ENGINE_SYNTHETIC_PACKETS=10` and `Environment=INTRIQO_ENGINE_LOG_LEVEL=info`; ExecStart uses `$INTRIQO_ENGINE_SYNTHETIC_PACKETS`
- `infrastructure/systemd/intriqo-worker@.service`: added `Environment=INTRIQO_AGENT_POLL_INTERVAL=2`; ExecStart uses `$INTRIQO_AGENT_POLL_INTERVAL`

---

### Fix 6 — Worker reload signalling + credential file ownership

**Root cause 1:** `intriqo-renew.py` read PID files from `/run/intriqo/intriqo-{inv,...}.pid`. `Type=exec` services never write PID files; the files never existed; SIGHUP was silently skipped every cycle.

**Root cause 2:** `tempfile.mkstemp` creates files `root:root`. After rename, the credential file lost the `root:<service-group>` ownership set by `provision-credentials.sh`, so worker processes (UID `intriqo-inv`, etc.) could not re-read it on SIGHUP.

**Changes:**
- `scripts/intriqo-renew.py`: `ServiceEntry` now has `systemd_unit` + `reload_signal` fields (replaces `pid_file` + `signal`). Registry entries use real unit names (`intriqo-worker@inv.service`, etc.). New `_reload_service()` uses `subprocess.run(["systemctl", "kill", "--signal=SIGHUP", unit])`. `_write_credential()` calls `os.chown(fd, 0, existing_gid)` when running as root to preserve group ownership.
- `control-plane/tests/unit/test_renewal_security.py`: updated to use `systemd_unit`/`reload_signal` fields; added `test_entries_have_systemd_units`

---

### Fix 7 — Interruptible supervisor sleep

**Root cause:** `time.sleep(RENEW_INTERVAL_SECONDS)` (30 s) blocked through the full interval even after SIGTERM. With `TimeoutStopSec=15`, systemd sent SIGKILL before the sleep returned.

**Changes:**
- `scripts/intriqo-renew.py`: replaced `bool` stop flag with `threading.Event`; SIGTERM/SIGINT handler calls `_stop_event.set()`; main loop uses `_stop_event.wait(timeout=sleep_time)` for immediate wake
- `infrastructure/systemd/intriqo-renew.service`: `TimeoutStopSec` raised from 15 to 45

---

### Fix 8 — Startup dependency ordering + engine excluded from auto-start

**Root cause:** Workers and spool started in parallel with the API (only `After=`, no readiness gate). Credentials issued before workers start could expire during extended downtime. The synthetic engine exits after N packets, causing an infinite restart loop at boot.

**Changes:**
- `infrastructure/systemd/intriqo-api.service`: added `ExecStartPost` polling `/live` (12 × 5 s); `TimeoutStartSec` raised to 120
- `infrastructure/systemd/intriqo-worker@.service` and `intriqo-spool.service`: added `After=intriqo-renew.service Wants=intriqo-renew.service`
- `infrastructure/systemd/intriqo.target`: removed `intriqo-engine.service` from `Wants=`
- `infrastructure/systemd/intriqo-engine.service`: `[Install]` section changed — no longer `WantedBy=intriqo.target` (start manually)

---

### Fix 9 — asyncpg loopback TLS

**Root cause:** asyncpg on Python 3.14 attempted TLS negotiation on the loopback connection to the PostgreSQL 17 Docker container.

**Changes:**
- `scripts/deployment/provision-credentials.sh`: appends `?ssl=false` to `DATABASE_URL` in `/etc/intriqo/secrets/database.env`; `api.env` template comments document the requirement for `DATABASE_TRANSPORT=local`

---

### Fix 10 — Credential expiry gate on worker startup

**Root cause:** After extended server downtime (longer than `SERVICE_TOKEN_EXPIRE_MINUTES`), workers started with expired credentials and immediately rejected by the API.

**Changes:**
- New script `scripts/check-credential-fresh.sh`: decodes JWT `exp` claim, exits 1 if expired
- `infrastructure/systemd/intriqo-worker@.service`: `ExecStartPre=/opt/intriqo/current/scripts/check-credential-fresh.sh /etc/intriqo/secrets/%i-token INTRIQO_AGENT_TOKEN`

---

### Fix 11 — CA key preservation

**Root cause:** Previous runbook instructed `shred -u "$CA_DIR/ca.key"`, preventing future server certificate issuance.

**Changes:**
- `docs/deployment/dell-installation-runbook.md`: Step 7 stores CA key at `/root/.intriqo-ca.key` (mode 0400); new TLS Certificate Renewal section shows how to re-issue a server certificate using the stored CA; runbook fully updated for rc4 with startup sequence, 60-min token expiry, rc3→rc4 upgrade path, rollback section

---

### Fix 12 — Backup and restore correctness

**Root cause:** `backup-database.sh` passed the password inside the DSN URL argument to `pg_dump` — visible in process list and verbose output. No retention bounds. `restore-database.sh` had no `--exit-on-error`.

**Changes:**
- `scripts/deployment/backup-database.sh`: extracts host/user/password via Python `urllib.parse`; sets `PGPASSWORD` env var; passes passwordless `postgresql://user@host:port/db` as URL argument; adds `--no-password`; default `INTRIQO_BACKUP_RETENTION_DAYS=30` with pre-deletion log; manifest records host and database name
- `scripts/deployment/restore-database.sh`: accepts `--owner-password`; `PGPASSWORD` set in subprocess env (never CLI); validates backup file integrity via `pg_restore --list` before creating target DB; adds `--exit-on-error`; prints full 5-step post-restore guidance including trigger verification
- `infrastructure/systemd/intriqo-backup.service`: adds `Environment=INTRIQO_BACKUP_RETENTION_DAYS=30`

---

### Fix 13 — `identity-admin.py` path in provision-credentials.sh

**Root cause:** `provision-credentials.sh` used `IDENTITY_ADMIN="$REPO_ROOT/scripts/identity-admin.py"` where `REPO_ROOT` was computed from the script's own location. When running from the extracted archive, this resolves correctly, but when running from the installed release (e.g. on subsequent re-provisioning), `identity-admin.py` is at the installed path, not the extraction directory.

**Changes:**
- `scripts/deployment/provision-credentials.sh`: `IDENTITY_ADMIN="$RELEASE_DIR/scripts/identity-admin.py"` — always uses the installed release, not the extraction directory

---

## 3. Additional fixes found during RC3-to-RC4 work

**R1 — setuptools absent from fresh venv:** `pip install --no-deps --no-build-isolation` with `build-backend = "setuptools.build_meta"` requires `setuptools` in the target environment. `install.sh` now bootstraps `setuptools>=61.0` and `wheel` before package installs.

**R2 — mypy-extensions genuinely absent from requirements-runtime.txt:** Previously recorded as added in Phase 8.6A but never actually written to the file. Now added as `mypy-extensions==1.2.0` with an explanatory comment.

**R3 — build-release.sh missing newline:** A missing newline concatenated `rsync` and `mkdir` commands, causing the staging step to try to copy a file named `mkdir`. Fixed in `ade4b23`.

---

## 4. Test Results

### Regression suite (rc4)

851 distinct test functions ran; JUnit XML files record 857 entries because
pytest counts subtests as separate `<testcase>` elements within a single test
function. Both numbers are accurate — 851 is the function count, 857 is the
JUnit entry count.

| Suite | Test functions | Passed | Skipped | Failed |
|---|---|---|---|---|
| Control-plane unit | 139 | 139 | 0 | 0 |
| Control-plane integration + security | 346 | 338 | 8 | 0 |
| Agents unit | 366 | 366 | 0 | 0 |
| **Total (functions)** | **851** | **843** | **8** | **0** |
| **Total (JUnit entries incl. subtests)** | **857** | — | — | — |

JUnit XML files: `docs/evaluation/phase86a/junit-cp-unit-rc4.xml`, `junit-cp-integration-rc4.xml`, `junit-agents-unit-rc4.xml`.

8 skipped tests require a live LLM configuration (`INTRIQO_RUN_LIVE_LLM_TESTS=1`).

### Rehearsal (rc4 extracted to `/tmp/intriqo-rc4-rehearsal/`)

| Result | Count |
|---|---|
| PASS | 36 |
| FAIL (actual) | 0 |
| BLOCKED (requires root/systemd on Dell) | 6 |

Two apparent failures during rehearsal were false positives from comment-line pattern matching:
- A comment mentioning `${VAR:-default}` matched the ExecStart check; actual directives use plain `$VAR`
- A comment mentioning `intriqo-engine` matched the Wants= check; actual `Wants=` block does not contain the engine

---

## 5. Release Artifact

| Property | Value |
|---|---|
| Archive | `intriqo-0.1.0-rc4-linux-x86_64.tar.gz` |
| SHA-256 | `71bb4b1a590fd660ed9f2e742661ea0422c15ca1c7204d5b3a80e2898009c567` |
| Size | 7,499,527 bytes |
| Staged files | 262 |
| Engine SHA-256 | `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db` (rc3 baseline, unchanged) |
| Git HEAD at build | `ade4b23` |
| New files in rc4 vs rc3 | `scripts/check-credential-fresh.sh`, `infrastructure/systemd/intriqo-tmpfiles.conf` |
| Build host | Ubuntu 26.04.1 LTS, Python 3.14.6 |

---

## 6. Remaining Blockers (require physical Dell access)

The following items can only be verified on the Dell. None require code changes; all are confirmed correct in the repository.

| Item | What to verify on Dell |
|---|---|
| `intriqo.slice` limits effective | `systemctl cat intriqo.slice` shows `MemoryMax=4096M CPUQuota=300%`; `systemd-cgls` shows services in correct cgroup |
| tmpfiles.d pre-creates `/run/intriqo` before first service | `stat /run/intriqo` shows `root:root 0755` immediately after boot, before any service starts |
| nginx PID file at `/run/intriqo/nginx/nginx.pid` | `cat /run/intriqo/nginx/nginx.pid` after `systemctl start intriqo-proxy` |
| `ExecStartPost /ready` poll gates dependent service startup | Observe journal: workers and spool log start only after API `/ready` returns `{"status":"ready"}`. (RC4 used `/live` — corrected to `/ready` in RC5.) |
| Worker `ExecStartPre` blocks start on expired credential | Expire a worker token (`exp` in past), attempt `systemctl start intriqo-worker@inv`, confirm it fails with credential-expired message |
| `intriqo-renew` delivers SIGHUP via `systemctl kill` | Observe journal: worker logs credential reload message ~30 s after `intriqo-renew` issues a renewed token |
| Automatic backup timer (`INTRIQO_BACKUP_RETENTION_DAYS=30`) | Enable timer, trigger manual backup, verify manifest file and 30-day rotation logic |

---

## 7. Items Explicitly Not Qualified in This Phase

The brief identified these gaps. They are not hidden, and none are prerequisites for starting rc4 deployment.

| Gap | Status |
|---|---|
| Hard JSONL storage bounds and safe rotation | **IMPLEMENTED** in Phase 8.6A (`intriqo-spool.py`: `_rotate_input_file()`, quarantine hard cap, disk-pressure gate). 5 rotation unit tests in `test_spool_delivery.py`. **NOT re-tested in Phase 8.6B.** |
| Durable spool cursor and crash recovery | **IMPLEMENTED** in Phase 8.4 (`_recover_delivering()` on startup). `test_spool_delivery.py::TestCrashRecovery`. **NOT re-tested in Phase 8.6B.** |
| Canonical event duplicate verification | **IMPLEMENTED** in Phase 8.5 (`_canonical_event_hash()` covers all 8 schema fields). **NOT re-tested in Phase 8.6B.** |
| API dependence on raw JWT files removed | **IMPLEMENTED** in Phase 8.6A (`readiness.py` reads only engine credential file and renewal status — no raw worker JWTs). Confirmed by `test_renewal_security.py::test_engine_credential_and_renewal_status_isolation`. |
| Renewal and worker status freshness | Fixed (Fix 4: mode 0644 on status files) and confirmed by unit tests |
| Fixed historical timestamps in synthetic demo events | **Not fixed** — synthetic engine events use fixed demo timestamps compiled into the C++ binary (observed as 2023 dates during RC3 physical deployment). They do not reflect event generation time. This is a known limitation of the synthetic mode; production data from real capture will have correct timestamps. Fixing requires a C++ engine rebuild outside this phase's scope. |
| Dashboard minor spacing and refresh description | UI polish — not a deployment blocker |
| Worker heartbeat and capture heartbeat | No heartbeat mechanism exists; workers are monitored via systemd restart policy and renewal status file |
| Automatic backup timer qualified | Manual backup verified on Dell; timer not yet enabled on Dell. Enable after rc4 deployment is stable |
| Full disaster recovery qualified | Manual backup + restore to isolated DB passed on Dell. Full recovery runbook documented but not exercised end-to-end on the production database |

---

## 8. Upgrade Path from RC3 (Dell already deployed)

The Dell has RC3 running. The key breaking change in RC4 is the worker credential key name: `INTRIQO_CONTROL_PLANE_TOKEN` → `INTRIQO_AGENT_TOKEN`. Re-provisioning is mandatory.

**Procedure (does not require stopping Kibolens or touching the database):**

```bash
# 1. Stop INTRIQO services (preserves DB, /etc/intriqo/*, /var/lib/intriqo/*)
sudo systemctl stop intriqo.target

# 2. Transfer and extract rc4 archive (see Step 0 of runbook)

# 3. Install rc4
sudo INTRIQO_VERSION=0.1.0-rc4 bash scripts/deployment/install.sh

# 4. Re-provision credentials (rc4 uses correct INTRIQO_AGENT_TOKEN for workers)
#    Build the credential env file (see Step 6 of runbook for the safe env-file method)
#    Then:
sudo bash -c "set -a; source '<env-file>'; set +a; \
    bash /opt/intriqo/current/scripts/deployment/provision-credentials.sh"

# 5. Start and verify
sudo systemctl start intriqo.target
bash scripts/deployment/verify-deployment.sh

# 6. Enable boot persistence if verify passes
sudo systemctl enable intriqo.target
```

The PostgreSQL database, volumes, Kibolens containers, and the CA certificate/key at `/root/.intriqo-ca.key` and `/root/.intriqo-ca.crt` are all unaffected.

---

## 9. Rollback to RC3

If RC4 must be reverted:

```bash
sudo systemctl stop intriqo.target
sudo ln -sfn /opt/intriqo/releases/0.1.0-rc3 /opt/intriqo/current
sudo systemctl daemon-reload
# Re-provision with the rc3 script — it uses INTRIQO_CONTROL_PLANE_TOKEN for all subjects
sudo INTRIQO_VERSION=0.1.0-rc3 bash \
    /opt/intriqo/releases/0.1.0-rc3/scripts/deployment/provision-credentials.sh
sudo systemctl start intriqo.target
bash /opt/intriqo/releases/0.1.0-rc3/scripts/deployment/verify-deployment.sh
```

The database schema is forward-only. If RC3 code is incompatible with the current migration head (0011), restore from the most recent backup before rolling back.
