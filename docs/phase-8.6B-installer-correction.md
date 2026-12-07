# Phase 8.6B — Installer Correction

**Status:** COMPLETE — rc3 approved for Phase 8.6B physical deployment  
**Date:** 2026-12-07  
**Trigger:** Operator inspection of RC2 scripts prior to Dell deployment  
**Git HEAD:** `a3c4400` (main)  
**Release candidate:** `intriqo-0.1.0-rc3-linux-x86_64.tar.gz`  
**SHA-256:** `15a91f4d26db367640ade5cd8de1e37a4bdbb8aec562ca90e737095ac977dbd1`  
**Size:** 7,487,135 bytes

---

## Context

Before physical deployment to the Dell, the operator inspected the RC2 scripts and identified 16 defects. None required new product features. All are corrections to the installation tooling, infrastructure configuration, and deployment runbook.

This document records each defect, its root cause, the exact fix applied, and the verification result.

---

## Defect Inventory and Fixes

### D1 — Engine path: dev repo reference in install.sh

**Symptom:** `install.sh` read the engine binary from `build/intriqo-runtime-release/engine/intriqo-engine` — a path that exists in the development repository but is absent from the extracted release archive.

**Root cause:** `install.sh` was written assuming it ran from the dev repo root rather than from the extracted archive directory.

**Fix:** Changed engine source path to `$REPO_ROOT/bin/intriqo-engine`, which is exactly where `build-release.sh` stages it in the archive.

**File:** `scripts/deployment/install.sh` — Step 4

**Verified:** Rehearsal AC1: engine SHA `82df5b19...` confirmed from `bin/intriqo-engine`, install.sh source path confirmed by grep.

---

### D2 — Python packages: editable install anchored to extraction directory

**Symptom:** `install.sh` used `pip install -e "$REPO_ROOT/control-plane"` (editable install). An editable install writes a `.pth` or `direct_url.json` pointing to the source directory. If `REPO_ROOT` is renamed, moved, or deleted after installation, imports fail.

**Root cause:** The original install script was designed for a persistent dev-repo deployment, not an archive-based one.

**Fix:** Changed to `pip install --no-deps --no-build-isolation "$REPO_ROOT/control-plane"` and likewise for agents. A non-editable install copies the package source into `site-packages`, making the venv permanently independent of `REPO_ROOT`.

Additionally, the install step now bootstraps `setuptools>=61.0` and `wheel` into the venv before the package install. Both `pyproject.toml` files declare `build-backend = "setuptools.build_meta"`. With `--no-build-isolation`, pip uses the environment's `setuptools` rather than downloading it into an isolated build env — if `setuptools` is absent the build fails with `BackendUnavailable`. This was found during rehearsal and fixed.

**File:** `scripts/deployment/install.sh` — Steps 1–2

**Verified:** Rehearsal AC2: `pip check` clean, no editable links to extraction dir. AC3: imports succeed after extraction dir renamed.

---

### D3 — Systemd loop: intriqo.slice absent from installed units

**Symptom:** The systemd unit installation loop in `install.sh` listed `intriqo-api.service` through `intriqo-backup.timer` but omitted `intriqo.slice`. Without the slice file, `MemoryMax=4096M` and `CPUQuota=300%` aggregate ceilings declared in every service unit have no effect — services run unconstrained.

**Root cause:** Oversight when the loop was originally written.

**Fix:** Added `intriqo.slice` as the first entry in the loop (so it is installed before any service that references it). Added a post-install belt check: install.sh now exits non-zero if `/etc/systemd/system/intriqo.slice` is absent after the loop.

**File:** `scripts/deployment/install.sh` — Step 9

**Verified:** Rehearsal AC5: `intriqo.slice` present in archive and in install.sh loop. Live enforcement requires running systemd — BLOCKED (must verify on Dell with `systemctl cat intriqo.slice`).

---

### D4 — nginx listen: not bound to loopback

**Symptom:** `nginx.conf` had `listen 18443 ssl;` — nginx would bind to all network interfaces, not just loopback.

**Root cause:** A `127.0.0.1:` prefix was missing. With the Dell accessible only via SSH local port forwarding, binding to all interfaces is unnecessary and widens the attack surface.

**Fix:** Changed to `listen 127.0.0.1:18443 ssl;`. Also changed the HTTP redirect server from `listen 18080;` to `listen 127.0.0.1:18080;` for consistency.

**File:** `infrastructure/nginx/intriqo.conf`

**Verified:** Rehearsal AC8: `grep "listen 127.0.0.1:18443 ssl;"` PASS; absence of bare `listen 18443 ssl;` confirmed.

---

### D5 — install.sh: infrastructure/docker/ and infrastructure/postgres/ not copied

**Symptom:** `install.sh` did not copy the PostgreSQL Docker Compose project (`infrastructure/docker/`) or the PostgreSQL provisioning files (`infrastructure/postgres/`) into the installed release directory. The runbook references both at `/opt/intriqo/current/infrastructure/...`.

**Root cause:** These directories were added in Phase 8.6A after `install.sh` was last updated.

**Fix:** Added Step 7 to `install.sh` that explicitly copies both directory trees. `infrastructure/docker/postgres-init/*.sh` are installed with mode 0755.

**File:** `scripts/deployment/install.sh` — Step 7

**Verified:** Rehearsal AC10: `install.sh copies infrastructure/docker/intriqo-postgres.yml` and `install.sh copies infrastructure/postgres/` confirmed by grep.

---

### D6 — install.sh: attempted npm build on target

**Symptom:** `install.sh` unconditionally ran `npm ci && npm run build` to build the frontend. This requires Node.js, npm, and internet access on the Dell — none of which are available or appropriate during deployment.

**Root cause:** The build script was used as a template for the install script without updating the frontend step.

**Fix:** Step 5 now installs from `$REPO_ROOT/frontend/dist/` directly using `rsync`. The build already happened during `build-release.sh` on the developer machine. The installer asserts that `frontend/dist/index.html` is present and exits non-zero if the archive is incomplete.

**File:** `scripts/deployment/install.sh` — Step 5

**Verified:** Rehearsal AC7: `install.sh contains no npm invocation` PASS; 10 frontend files installed.

---

### D7 — install.sh: recursive chmod 644 strips executable permissions

**Symptom:** `install.sh` ran `find "$RELEASE_DIR" -type f -exec chmod 644 {} \;` as a "baseline" then applied only a few selective `chmod 755` calls. Any file not in the explicit list — including all `scripts/deployment/*.sh`, `scripts/*.py`, and venv executables — ended up non-executable.

**Root cause:** Using a broad `chmod 644` on all files and trusting sparse corrections misses files. The pattern grows incorrect silently when new scripts are added.

**Fix:** Still set 644 baseline, but then explicitly restore +x for every named executable: each of the nine deployment scripts, four Python scripts, two postgres-init shell scripts, the engine binary, and all files under `venvs/control-plane/bin/` (via a targeted `find ... -exec chmod 755 {}`). No wildcard omissions.

**File:** `scripts/deployment/install.sh` — Step 8

**Verified:** Rehearsal AC6: 12 scripts checked for `+x` — all PASS.

---

### D8 — RuntimeDirectory=intriqo shared across different UIDs

**Symptom:** All seven service units declared `RuntimeDirectory=intriqo`. systemd creates `/run/intriqo/` owned by the UID of whichever service starts first. Services with different UIDs that try to write PID or status files there receive permission denied.

**Root cause:** A shared `RuntimeDirectory` name was used without considering that each service has a distinct UID.

**Fix:** Each service now declares two `RuntimeDirectory` entries: `intriqo` (creates the shared parent `/run/intriqo/`, needed by tools that probe it) and `intriqo/<name>` (creates a service-owned subdirectory). The per-service subdirectory is owned by that service's UID:

| Service | Subdirectory |
|---|---|
| `intriqo-api` | `/run/intriqo/api/` |
| `intriqo-engine` | `/run/intriqo/engine/` |
| `intriqo-spool` | `/run/intriqo/spool/` |
| `intriqo-renew` | `/run/intriqo/renew/` |
| `intriqo-proxy` | `/run/intriqo/nginx/` |
| `intriqo-worker@%i` | `/run/intriqo/worker-%i/` |

`ReadWritePaths` in each unit was updated to reference the per-service subdir. The spool status file (`INTRIQO_SPOOL_STATUS_FILE`) and renew status file (`INTRIQO_RENEW_STATUS_FILE`) environment variables in both service units and `readiness.py` defaults were updated to the new paths.

**Files:** All seven service units; `control-plane/src/intriqo/api/readiness.py`; `scripts/deployment/provision-credentials.sh` (api.env template adds the two env vars)

**Verified:** Rehearsal AC14: all five service-specific RuntimeDirectory subdirectories confirmed by grep.

---

### D9 — Backup path inconsistency

**Symptom:** `intriqo-backup.service` had `ReadWritePaths=/var/backups/intriqo`. `backup-database.sh` hardcodes `BACKUP_DIR=/var/lib/intriqo/backups`. `create-layout.sh` creates `/var/lib/intriqo/backups`. The service unit's `ReadWritePaths` pointed to a directory that is never created and that the backup script never writes to, so the backup would fail with a permission denied even if the directory existed.

**Fix:** Changed `intriqo-backup.service` `ReadWritePaths` to `/var/lib/intriqo/backups` to match `backup-database.sh` and `create-layout.sh`. Updated `create-layout.sh` comment to document the canonical path explicitly.

**Files:** `infrastructure/systemd/intriqo-backup.service`; `scripts/deployment/create-layout.sh`

**Verified:** Rehearsal AC11: backup-database.sh `BACKUP_DIR` and service unit `ReadWritePaths` both confirmed as `/var/lib/intriqo/backups`.

---

### D10 — nginx proxy: temp dirs, worker_processes, TLS key access

**Symptom:** Three related nginx configuration issues:
- `worker_processes auto;` — `auto` reads `/sys/devices/system/cpu/online`; with `NoNewPrivileges=yes` and a narrow `ReadOnlyPaths`, this may fail silently or return incorrect results.
- No `proxy_temp_path`, `client_body_temp_path`, etc. configured — nginx defaults these to `/var/lib/nginx/...` which is root-owned and unwritable by `intriqo-proxy`.
- No explicit TLS key permission guidance — the key at `/etc/intriqo/tls/server.key` must be `0640 root:intriqo-proxy` for the nginx worker to read it.

**Fix:**
- Changed `worker_processes 1;` — one worker is sufficient for a private single-operator management interface.
- Added all five nginx temp path directives pointing to `/run/intriqo/nginx/` (the per-service RuntimeDirectory, owned by `intriqo-proxy`): `client_body_temp_path`, `proxy_temp_path`, `fastcgi_temp_path`, `uwsgi_temp_path`, `scgi_temp_path`.
- Updated `intriqo-proxy.service` `ReadWritePaths` to include `/run/intriqo/nginx/` and `/var/log/intriqo/`.
- Added explicit comment in nginx.conf and runbook: TLS key must be `mode 0640 root:intriqo-proxy`.

**Files:** `infrastructure/nginx/intriqo.conf`; `infrastructure/systemd/intriqo-proxy.service`

**Verified:** Rehearsal AC9: `worker_processes 1`, `proxy_temp_path`, `client_body_temp_path`, PID in nginx subdir — all PASS. Live nginx start requires Dell — BLOCKED.

---

### D11 — nginx /health route vs SPA deep-links — VERIFIED CORRECT, NO CHANGE

**Investigation:** The existing nginx location block `location ~ ^/(api|auth|health|live|ready|docs|redoc)(/.*)?$` already proxies all backend health/API endpoints to uvicorn. The `location /` block with `try_files` only runs for paths not matched by that regex. `/health`, `/live`, `/ready` are proxied to the backend — not served as SPA deep-links. This is the correct behavior. The SPA must not define React routes at these paths.

**Decision:** No change needed. Added an explicit comment to `nginx.conf` documenting the routing contract.

---

### D12 — install.sh: no dependency checks

**Symptom:** `install.sh` called `rsync`, `sha256sum`, `install`, `python3.14`, `find`, and `systemctl` without first checking they exist. A missing `rsync` (not installed on a minimal Ubuntu server by default) would produce a cryptic error mid-install rather than a clear failure at the start.

**Fix:** Added a `check_dep()` function called at the top of `install.sh` for all six tools. Each missing tool produces a clear error message and exits 1 before any filesystem changes.

**File:** `scripts/deployment/install.sh` — dependency check block

**Verified:** `bash -n install.sh` syntax OK; check_dep calls for rsync, sha256sum, install, python3.14, find, systemctl confirmed by grep.

---

### D13 — Credential provisioning: secrets exposed in sudo CLI arguments

**Symptom:** The runbook instructed the operator to pass database URLs containing passwords directly as `sudo ... INTRIQO_DB_API_URL='postgresql+asyncpg://intriqo_api:<password>@...' bash scripts/...`. These values appear in `ps` output, shell history, and audit logs.

**Fix:** Runbook Step 6 now:
1. Generates passwords using `python3 -c "import secrets; print(secrets.token_urlsafe(32))"` — URL-safe output with no characters requiring percent-encoding.
2. Writes them to a `chmod 600` temp file (via `mktemp`).
3. Sources the temp file into the shell (`set -a; source "$CRED_ENV"; set +a`) so the values are in the environment but never on any command line.
4. Passes the env file path to `sudo bash -c "set -a; source ...; bash provision-credentials.sh"`.
5. Writes the owner/API passwords to root-only files (`/root/.intriqo-db-*-pw`, mode 0600) for safe hand-off between runbook steps, then deletes them when no longer needed.
6. The temp env file is deleted immediately after the `sudo` call.

**File:** `docs/deployment/dell-installation-runbook.md` — Step 6

---

### D14 — TLS: permanent browser certificate exceptions

**Symptom:** The runbook told the operator to "accept the browser security exception" for the self-signed TLS certificate. A permanent browser exception provides no meaningful security guarantee and cannot be scripted or verified.

**Fix:** Runbook Step 7 generates a local CA using `openssl` on the Dell:
1. Creates a 4096-bit CA key and self-signed CA certificate (10-year validity).
2. Generates a 2048-bit server key and CSR.
3. Signs the server certificate with the CA for 2 years, with `subjectAltName = IP:127.0.0.1, DNS:localhost` matching the SSH-tunnel access pattern.
4. Installs the CA to `/usr/local/share/ca-certificates/` and runs `update-ca-certificates`.
5. Provides workstation installation steps for macOS (security command), Linux (update-ca-certificates), and Firefox (certificate manager import).
6. Shreds the CA private key after use — the CA cert is kept for future re-issuance.

This gives verifiable TLS trust without permanent browser exceptions.

**File:** `docs/deployment/dell-installation-runbook.md` — Step 7

---

### D15 — Services enabled before verification

**Symptom:** The runbook ran `systemctl enable --now intriqo.target` in a single step, which both starts services and registers them for boot persistence simultaneously. If services fail to start, they are already registered for boot — the system will attempt to start broken services on every reboot.

**Fix:** Split into three ordered steps:
- Step 8: `systemctl start intriqo.target` (start only, no enable)
- Step 9: `verify-deployment.sh` (must pass before continuing)
- Step 10: `systemctl enable intriqo.target` (boot persistence — only after verify passes)

**File:** `docs/deployment/dell-installation-runbook.md` — Steps 8–10

---

### D16 — Runbook contradiction: verify before services started

**Symptom:** The runbook placed `verify-deployment.sh` before `systemctl start`, then described resolving failures — which is impossible if services were never started.

**Fix:** Same as D15 — the reordering of steps 8–10 eliminates the contradiction.

**File:** `docs/deployment/dell-installation-runbook.md` — Steps 8–10

---

## Additional Fixes Found During Rehearsal

Two further defects were discovered during the extraction rehearsal (Task 18) that were not in the original 16-item list.

### R1 — setuptools absent from fresh venv (install.sh)

`pip install --no-deps --no-build-isolation` with a `pyproject.toml` that declares `build-backend = "setuptools.build_meta"` requires `setuptools` to be present in the target environment. A venv created with `python3.14 -m venv` does not include `setuptools` by default in Python 3.14.

**Fix:** `install.sh` now installs `setuptools>=61.0` and `wheel` into the venv immediately after creation, before the runtime dependency install and package install steps.

### R2 — mypy-extensions genuinely absent from requirements-runtime.txt

Phase 8.6A context recorded `mypy-extensions==1.2.0` as added to `requirements-runtime.txt`, but the actual file on disk was never modified. The rehearsal confirmed: `pip check` reported `librt 0.17.0 requires mypy-extensions, which is not installed`.

**Fix:** `mypy-extensions==1.2.0` added to `control-plane/requirements-runtime.txt` with a comment explaining it is a runtime transitive dependency of `librt`. The comment in the file header was corrected to reflect that `mypy_extensions` is a runtime dep, not excluded.

---

## Phase 8.6A Requirements Confirmation

The brief required confirmation that Phase 8.6A's critical requirements were actually implemented. All three are confirmed in rc3:

| Requirement | Status | Evidence |
|---|---|---|
| Bounded storage (spool rotation, quarantine hard cap, disk-pressure gate) | **IMPLEMENTED** | `scripts/intriqo-spool.py` contains `_rotate_input_file()`, `_prune_expired_rotations()`, quarantine hard cap in `_ingest_line()`, and disk-pressure gate in main loop. 5 rotation tests in `tests/unit/test_spool_delivery.py` all pass. |
| Credential isolation (API reads engine credential only, not worker JWTs) | **IMPLEMENTED** | `control-plane/src/intriqo/api/readiness.py` exports `_engine_credential_remaining()` (reads engine file only) and `operational_signals()` uses the renewal status file — not individual worker token files. `test_engine_credential_and_renewal_status_isolation` passes. |
| Unattended credential renewal (intriqo-renew supervisor) | **IMPLEMENTED** | `scripts/intriqo-renew.py` runs as a systemd service, publishes `credential_expiry{subject}` and `min_expiry_seconds` to the renewal status file, sends SIGUSR1/SIGHUP to services on renewal. Status file path updated to `/run/intriqo/renew/renew-status.json` (D8 fix). |

There are **no remaining activation blockers** in the Python application code or deployment tooling that can be resolved without physical access to the Dell.

---

## Remaining Blockers (require Dell access)

These three items cannot be verified without root and a running systemd on the Dell:

| Item | What to check on Dell |
|---|---|
| `intriqo.slice` aggregate limits effective | `systemctl cat intriqo.slice` shows MemoryMax=4096M, CPUQuota=300%; `systemd-cgls` shows services in correct cgroup |
| nginx unprivileged startup | `systemctl start intriqo-proxy` exits 0; `ps aux` shows nginx as `intriqo-proxy`; `/run/intriqo/nginx/nginx.pid` exists |
| DB deployment files at `/opt/intriqo/current/` | After `install.sh` completes, `ls /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml` and `ls /opt/intriqo/current/infrastructure/postgres/runtime-role.sql` |

---

## Release Details

| Property | Value |
|---|---|
| Archive | `intriqo-0.1.0-rc3-linux-x86_64.tar.gz` |
| SHA-256 | `15a91f4d26db367640ade5cd8de1e37a4bdbb8aec562ca90e737095ac977dbd1` |
| Size | 7,487,135 bytes |
| Staged files | 259 |
| Engine SHA-256 | `82df5b196d9df53a417f5a4b01139ce3b181b56f72be2715447b46ffff9ec8db` (unchanged from baseline) |
| Git HEAD at build | `a3c4400` |
| Build host OS | Ubuntu 26.04.1 LTS |

---

## Rehearsal Results

Extracted archive to `/tmp/intriqo-rc3-rehearsal/intriqo-0.1.0-rc3-linux-x86_64` (fresh, never touched the development repo).

| Result | Count |
|---|---|
| PASS | 51 |
| FAIL | 0 |
| BLOCKED (requires root/systemd on Dell) | 3 |

All testable acceptance criteria pass. The three blocked items are documented above.

---

## Regression Tests

| Suite | Tests | Passed | Failed |
|---|---|---|---|
| Control-plane unit | 138 | 138 | 0 |
| Agents unit | 366 | 366 | 0 |

JUnit XML files: `docs/evaluation/phase86a/junit-cp-unit-86b.xml`, `docs/evaluation/phase86a/junit-agents-unit-86b.xml`.

The 21 credential isolation tests in `test_renewal_security.py` all pass, confirming the `readiness.py` status file path defaults changed correctly.

---

## Files Changed

| File | Defects fixed |
|---|---|
| `scripts/deployment/install.sh` | D1, D2, D3, D5, D6, D7, D12, R1 |
| `infrastructure/nginx/intriqo.conf` | D4, D10 |
| `infrastructure/systemd/intriqo-api.service` | D8 |
| `infrastructure/systemd/intriqo-engine.service` | D8 |
| `infrastructure/systemd/intriqo-worker@.service` | D8 |
| `infrastructure/systemd/intriqo-spool.service` | D8 |
| `infrastructure/systemd/intriqo-renew.service` | D8 |
| `infrastructure/systemd/intriqo-proxy.service` | D8, D10 |
| `infrastructure/systemd/intriqo-backup.service` | D9 |
| `scripts/deployment/create-layout.sh` | D9 (comment) |
| `scripts/deployment/provision-credentials.sh` | D8 (api.env env vars) |
| `control-plane/src/intriqo/api/readiness.py` | D8 (status file defaults) |
| `control-plane/requirements-runtime.txt` | R2 |
| `docs/deployment/dell-installation-runbook.md` | D13, D14, D15, D16 |
| `scripts/deployment/build-release.sh` | Updated required-files list, docs inclusion |
