# INTRIQO — Dell Installation Runbook

**Target:** Dell OptiPlex (i7-3770), Ubuntu 26.04.1 LTS  
**Release:** `intriqo-0.1.0-rc2-linux-x86_64.tar.gz`  
**Phase:** 8.6B (physical deployment — requires operator access to Dell)  
**Prerequisite:** Phase 8.6A qualification complete (`5a3bc6f`)

---

## Before You Start

This runbook is for the **first installation only**. For updates, use `rollback.sh` and re-run from Step 5.

**You will need:**
- SSH access to the Dell (or physical console)
- The rc2 archive transferred to the Dell (e.g. via `scp`)
- Chosen passwords for `postgres` superuser, `intriqo_owner`, and `intriqo_api` DB roles — generate with `openssl rand -base64 32`
- A JWT signing key — `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`
- A management hostname or IP for nginx (e.g. `soc.internal` or `127.0.0.1`)

**You must NOT:**
- Modify any Kibolens container, network, or compose project
- Change firewall rules or expose any INTRIQO port beyond `127.0.0.1`
- Run anything as root unless explicitly stated
- Proceed to Step 9 until `verify-deployment.sh` exits 0

**Ports used by INTRIQO (all loopback-only):**

| Service | Port | Protocol |
|---|---|---|
| API (uvicorn) | `127.0.0.1:18000` | HTTP |
| Management proxy (nginx) | `127.0.0.1:18443` | HTTPS |
| PostgreSQL 17 (Docker) | `127.0.0.1:15432` | TCP |
| Ollama tunnel (optional) | `127.0.0.1:11435` | TCP |

Access the dashboard from your workstation via SSH local port forwarding:
```
ssh -L 18443:127.0.0.1:18443 <dell-host>
```
Then open `https://127.0.0.1:18443` in your browser.

---

## Step 0 — Transfer archive

On your workstation:
```bash
scp dist/releases/intriqo-0.1.0-rc2-linux-x86_64.tar.gz <user>@<dell-host>:~
scp dist/releases/intriqo-0.1.0-rc2-linux-x86_64.tar.gz.sha256 <user>@<dell-host>:~
```

On the Dell — verify integrity before proceeding:
```bash
sha256sum -c ~/intriqo-0.1.0-rc2-linux-x86_64.tar.gz.sha256
# Expected: intriqo-0.1.0-rc2-linux-x86_64.tar.gz: OK
```

Extract to a working directory:
```bash
mkdir -p ~/intriqo-install
tar -xzf ~/intriqo-0.1.0-rc2-linux-x86_64.tar.gz -C ~/intriqo-install
cd ~/intriqo-install/intriqo-0.1.0-rc2-linux-x86_64
```

All subsequent commands in this runbook run from this directory unless otherwise stated.

---

## Step 1 — Preflight check

Run the preflight script. All FAIL items must be resolved before continuing. WARN items may proceed at operator discretion (review each one).

```bash
bash scripts/deployment/preflight.sh
```

Expected failures on a fresh Dell before provisioning (acceptable at this stage):
- Service accounts missing (resolved in Step 2)
- Credential files missing (resolved in Step 7)
- Config files missing (resolved in Step 7)
- nginx config missing (resolved in Step 7)

Expected PASS items that confirm Dell readiness:
- Ubuntu 26.04 >= 24.04 ✓
- glibc 2.43 >= 2.34 ✓
- GLIBCXX 3.4.35 >= 3.4.32 ✓
- Python 3.14.4 ✓
- Docker daemon reachable ✓
- Docker Compose v2 ✓
- Ports 18000, 18443, 15432, 11435 available ✓

If any of the binary compatibility checks (glibc, GLIBCXX, libpcap) fail, **stop and contact the operator**. Do not proceed.

---

## Step 2 — Create service accounts (once per machine)

```bash
sudo bash scripts/deployment/provision-users.sh
```

Creates system accounts: `intriqo-api`, `intriqo-engine`, `intriqo-inv`, `intriqo-ti`, `intriqo-cor`, `intriqo-res`, `intriqo-proxy`. All are nologin accounts with no shell.

Verify:
```bash
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy; do
    id "$acct" && echo "OK: $acct" || echo "MISSING: $acct"
done
```

---

## Step 3 — Create directory layout (once per machine)

```bash
sudo INTRIQO_VERSION=0.1.0-rc2 bash scripts/deployment/create-layout.sh
```

Creates: `/opt/intriqo/releases/0.1.0-rc2/`, `/var/lib/intriqo/`, `/var/log/intriqo/`, `/etc/intriqo/secrets/`, `/run/intriqo/`, `/var/backups/intriqo/`.

---

## Step 4 — Install release artifacts

```bash
sudo INTRIQO_VERSION=0.1.0-rc2 bash scripts/deployment/install.sh
```

This installs the Python virtualenv, engine binary, frontend, scripts, and systemd units. It activates the release by updating `/opt/intriqo/current` symlink. It does **not** start any services.

After installation, verify the symlink and import:
```bash
ls -la /opt/intriqo/current
/opt/intriqo/current/venvs/control-plane/bin/python -c \
    "from intriqo.api.app import create_app; print('Import OK')"
```

---

## Step 5 — Start the PostgreSQL 17 Docker container

The INTRIQO database runs as an isolated Docker Compose project. It is completely separate from Kibolens and any other Docker workload.

**Generate DB passwords** (store securely — you need them again in Step 7):
```bash
export INTRIQO_DB_SUPERUSER_PASSWORD=$(openssl rand -base64 32)
export INTRIQO_DB_OWNER_PASSWORD=$(openssl rand -base64 32)
export INTRIQO_DB_API_PASSWORD=$(openssl rand -base64 32)
```

Start the container (the `postgres-init/` scripts run once and create the roles):
```bash
docker compose \
    -p intriqo-db \
    -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml \
    up -d
```

Wait for healthy status (the health check takes up to 30 seconds):
```bash
docker compose -p intriqo-db ps
# postgres container should show "healthy" under STATUS
```

Verify roles were created:
```bash
PGPASSWORD="$INTRIQO_DB_SUPERUSER_PASSWORD" \
psql -h 127.0.0.1 -p 15432 -U postgres -c "\du" intriqo
# Should list: intriqo_owner, intriqo_api
```

---

## Step 6 — Apply database migrations

Run Alembic against the fresh database. Use `intriqo_owner` credentials (the owner has `CREATEDB` and can run DDL):

```bash
DATABASE_URL="postgresql+asyncpg://intriqo_owner:${INTRIQO_DB_OWNER_PASSWORD}@127.0.0.1:15432/intriqo" \
/opt/intriqo/current/venvs/control-plane/bin/python \
    -m alembic -c /opt/intriqo/current/control-plane/alembic.ini \
    upgrade head
```

Expected output: `Running upgrade ... -> 0011, Persist identity token revocation generation.`

Verify migration head:
```bash
PGPASSWORD="$INTRIQO_DB_OWNER_PASSWORD" \
psql -h 127.0.0.1 -p 15432 -U intriqo_owner -c "SELECT version_num FROM alembic_version;" intriqo
# Should return: 0011
```

---

## Step 7 — Apply runtime DML grants

The `intriqo_api` role can connect but has no table privileges until this step:

```bash
PGPASSWORD="$INTRIQO_DB_OWNER_PASSWORD" \
psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo \
    < /opt/intriqo/current/infrastructure/postgres/runtime-role.sql
```

This grants `SELECT/INSERT/UPDATE/DELETE` to `intriqo_runtime` and assigns `intriqo_api` as a member. Must be re-run after every schema migration that adds new tables.

---

## Step 8 — Issue service credentials

This step creates JWT tokens for all five service identities, writes the nginx TLS certificate, and writes all env files and secret files to `/etc/intriqo/`.

```bash
sudo INTRIQO_API_HOST='127.0.0.1' \
     INTRIQO_DB_API_URL="postgresql+asyncpg://intriqo_api:${INTRIQO_DB_API_PASSWORD}@127.0.0.1:15432/intriqo" \
     INTRIQO_DB_OWNER_URL="postgresql+asyncpg://intriqo_owner:${INTRIQO_DB_OWNER_PASSWORD}@127.0.0.1:15432/intriqo" \
     bash scripts/deployment/provision-credentials.sh
```

Verify credential files exist and have correct permissions:
```bash
for f in /etc/intriqo/secrets/api-signing-key /etc/intriqo/secrets/database.env \
         /etc/intriqo/secrets/engine-token /etc/intriqo/secrets/inv-token \
         /etc/intriqo/secrets/ti-token /etc/intriqo/secrets/cor-token \
         /etc/intriqo/secrets/res-token; do
    stat -c "%n %a" "$f"
    # Expect: mode 640 or 600
done
```

**Service credentials expire.** Run `provision-credentials.sh` again if services are restarted more than 15 minutes after credentialing.

---

## Step 9 — Enable and start services

```bash
sudo systemctl daemon-reload
sudo systemctl enable intriqo.target
sudo systemctl start intriqo.target
```

Watch startup:
```bash
journalctl -f -u intriqo-api -u intriqo-engine -u intriqo-spool -u intriqo-renew -u intriqo-proxy
```

Check all units are active:
```bash
systemctl status intriqo.target intriqo-api.service intriqo-engine.service \
    intriqo-proxy.service intriqo-renew.service intriqo-spool.service \
    intriqo-worker@inv.service intriqo-worker@ti.service \
    intriqo-worker@cor.service intriqo-worker@res.service
```

All units should show `active (running)` within 90 seconds.

---

## Step 10 — Verify deployment

```bash
bash scripts/deployment/verify-deployment.sh
```

This checks:
- API health endpoint responds (`/health`)
- API readiness endpoint passes all operational signals
- nginx proxy is reachable on `127.0.0.1:18443`
- Database connectivity confirmed

Expected output: `RESULT: DEPLOYMENT VERIFIED`

If any check fails, review `journalctl -xe` and the relevant service log before proceeding.

---

## Step 11 — Confirm Kibolens is unaffected

```bash
docker ps --format "table {{.Names}}\t{{.Status}}" | grep -v intriqo
```

All Kibolens containers should still show `Up` with their original uptime. INTRIQO services use only loopback addresses and the `intriqo-db` Docker project uses an `internal: true` bridge network — no routing conflicts.

---

## Step 12 — Enable daily backup timer

```bash
sudo systemctl enable --now intriqo-backup.timer
systemctl status intriqo-backup.timer
```

Backups run daily at 02:30 UTC with a ±10-minute random delay. They are written to `/var/backups/intriqo/` in `pg_dump` custom format.

---

## SSH Management Access

Access the INTRIQO dashboard from your workstation through an SSH tunnel (no Caddy or Tailscale changes required):

```bash
ssh -N -L 18443:127.0.0.1:18443 <user>@<dell-host>
```

Then open `https://127.0.0.1:18443` in your browser. The TLS certificate is self-signed (created by `provision-credentials.sh`); accept the browser security exception or install the CA to your local trust store.

The tunnel can be made persistent with `autossh` or an SSH config `LocalForward` entry.

---

## Stopping INTRIQO

```bash
sudo systemctl stop intriqo.target
```

This stops all INTRIQO services (`intriqo-api`, `intriqo-engine`, `intriqo-spool`, `intriqo-renew`, all workers, `intriqo-proxy`) via `PartOf=intriqo.target` propagation. Kibolens and all other Docker workloads are not affected.

The PostgreSQL container keeps running until explicitly stopped:
```bash
docker compose -p intriqo-db -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml down
```

**Do not run `docker compose down` on the Kibolens project.** Only operate the `intriqo-db` project.

---

## Rollback

```bash
sudo systemctl stop intriqo.target
sudo INTRIQO_ROLLBACK_VERSION=<previous-version> bash scripts/deployment/rollback.sh
sudo systemctl start intriqo.target
```

The rollback script updates the `/opt/intriqo/current` symlink to the previous version. Database migrations are not automatically reversed — if schema changes are incompatible, restore from backup.

---

## Resource Usage Expectations (Initial)

| Component | MemoryMax | CPUQuota |
|---|---|---|
| `intriqo-api` | 1200M | 200% |
| `intriqo-engine` (synthetic) | 512M | 100% |
| 4× workers | 512M each | 100% each |
| `intriqo-renew` | 256M | 50% |
| `intriqo-spool` | 256M | 50% |
| **Slice aggregate** | **4096M** | **300%** |
| PostgreSQL 17 (Docker) | 512M | 1.0 CPU |
| Kibolens (observed) | ~1024M | varies |

After the first week of production operation, measure actual usage and tune `intriqo.slice` `MemoryMax`/`CPUQuota` upward if p99 usage consistently stays well below the limits.

---

## Troubleshooting

**`intriqo-api` fails to start — `DATABASE_URL not set`**  
Run `provision-credentials.sh` again. Credentials expire after 15 minutes.

**nginx 502 Bad Gateway**  
The API is not yet ready. Check `systemctl status intriqo-api` and wait up to 90 seconds for startup.

**DB connection refused on `127.0.0.1:15432`**  
The `intriqo-db` container is not running. Run `docker compose -p intriqo-db ps` and restart if needed.

**`test_policy_tampering` or similar tests fail in a fresh test environment**  
Run `alembic upgrade head` before the test suite. `pytest` conftest uses `Base.metadata.create_all` which does not install DB triggers — the full Alembic chain is required for trigger-dependent tests.

**Workers show `AGENT_TOKEN expired`**  
Run `provision-credentials.sh` again. Tokens issued during provisioning have a 15-minute default lifetime. The `intriqo-renew` supervisor will automatically renew them once running, but the initial token must be valid at startup.

**Port conflict on startup**  
Run `ss -tlnp | grep -E '18000|18443|15432|11435'`. If a port is occupied by another service, check whether Kibolens has been reconfigured since the Phase 8.6A port audit. Adjust `api.env` and `nginx.conf` to use different ports (update `preflight.sh` checks to match).
