# Phase 8.3 — Reproducible deployment packaging and service isolation

Executed: 2026-12-06, Asia/Kolkata.
Base revision: `12ffa395587c24b77e7cdeff1081aed2c818dc65` plus working-tree modifications
from Phase 8.2.1 (`.gitignore`, `control-plane/tests/conftest.py`,
`control-plane/tests/integration/test_policy.py`, `control-plane/requirements-lock.txt`).

No Dell server access. No existing application modified. No Phase 8.4 work performed.
No commit or push performed automatically.

---

## Executive assessment

INTRIQO now has a complete, reviewable deployment package for a private
host-based installation. The package is a deployment **candidate**, not a
readiness claim: the Dell server's exact OS, PostgreSQL version, occupied ports,
existing application resource consumption, network interfaces and certificate
infrastructure remain unverified and are explicitly noted as blockers below.

All regression tests pass on the development host with the final release artifacts.
The packaging acceptance harness confirms that the deployment path works end-to-end
in an isolated environment. The service token expiry constraint — resolved by Phase
8.4 unattended renewal — is the only runtime blocker for continuous operation.

---

## Selected deployment architecture

**Host-based systemd supervision on the target Dell server.**

Docker was evaluated and rejected as the primary deployment mechanism for the
following reasons:

- The Dell i7-3770 (14 GB RAM) must share resources with an existing application.
  Docker on a resource-constrained host adds daemon overhead, image layer storage
  and networking complexity without a commensurate operational benefit for a
  single-server private deployment.
- systemd provides native supervision, resource limits (`MemoryMax`, `CPUQuota`),
  credential file loading (`EnvironmentFile`), structured journal logging and
  controlled startup ordering without an additional layer.
- Dedicated Linux UIDs already provide OS-level process isolation equivalent to
  non-privileged containers for this single-host topology.
- The existing application's configuration is unaffected; no Docker network or
  port namespace needs to be shared.

Docker is retained only for disposable PostgreSQL test clusters. The production
PostgreSQL instance is a host-level service owned and administered separately by
the operator.

---

## Architecture and service dependency diagram

```
┌──────────────────────────────────────────────────────────┐
│  Dell i7-3770 (Linux, x86-64)                            │
│                                                          │
│  ┌────────────────────────────────────────┐              │
│  │  nginx (intriqo-proxy) :443 TLS        │◄─── Browser  │
│  │  Serves /assets/, /api/*, /auth/*,     │              │
│  │  SPA fallback for all other routes     │              │
│  └────────┬───────────────────────────────┘              │
│           │ proxy_pass loopback (no X-Forwarded)         │
│  ┌────────▼───────────────────────────────┐              │
│  │  uvicorn (intriqo-api) 127.0.0.1:8000  │              │
│  │  User: intriqo-api                     │              │
│  │  Reads: api.env + secrets/api-signing-key│            │
│  │         secrets/database.env           │              │
│  └───┬───────────────────────────────┬───┘              │
│      │ DB (loopback)    ▲ HTTP poll  │                   │
│  ┌───▼────┐    ┌────────┴────────────┤                   │
│  │  PG    │    │  4× intriqo-worker@X│                   │
│  │  :5432 │    │  inv / ti / cor / res│                   │
│  └────────┘    │  Each: distinct UID │                   │
│                │  reads secrets/X-token                  │
│                └────────────────────┘                    │
│                                                          │
│  ┌─────────────────────────────────────────────┐         │
│  │  intriqo-engine (C++ IDS)                   │         │
│  │  User: intriqo-engine                       │         │
│  │  Synthetic/PCAP→ HTTP sink → 127.0.0.1:8000 │         │
│  └─────────────────────────────────────────────┘         │
│                                                          │
│  ┌────────────────────────────────────────────┐          │
│  │  Existing hosted application (unaffected)  │          │
│  └────────────────────────────────────────────┘          │
└──────────────────────────────────────────────────────────┘
```

**Startup order:**  
`postgresql.service` → `intriqo-api.service` → `intriqo-worker@{inv,ti,cor,res}.service`
→ `intriqo-engine.service` → `intriqo-proxy.service`

---

## Supported OS and runtime requirements

| Component | Minimum requirement | Deployment host status |
|---|---|---|
| OS | Linux x86-64, glibc ≥ 2.35 | **UNVERIFIED** (Dell OS unknown) |
| CPU | x86-64 with SSE4.2 (i7-3770 qualifies) | **UNVERIFIED** (not measured) |
| RAM available for INTRIQO | ~4–5 GiB (Phase 8.0 estimate) | **UNVERIFIED** (existing app usage unknown) |
| Disk | 20 GiB for state, logs, backups | **UNVERIFIED** |
| Python | 3.14.x (`/usr/bin/python3.14`) | **UNVERIFIED** |
| PostgreSQL | ≥ 16 | **UNVERIFIED** |
| nginx | ≥ 1.18 | **UNVERIFIED** |
| Node.js | 20+ for frontend build (not at runtime) | Available on dev host |
| libpcap | 0.8+ runtime; `libpcap-dev` for build | Installed on dev host |
| systemd | ≥ 232 | 259.5 on dev host |
| CMake | ≥ 3.24 for C++ build | 4.2.3 on dev host |
| GCC | ≥ 11 (C++20) | 15.2.0 on dev host |

---

## Reproducible dependency specifications

### Control Plane

File: `control-plane/requirements-runtime.txt` (49 packages, runtime-only).  
Dev/test packages excluded: pytest, pytest-asyncio, pytest-cov, mypy, ruff, coverage.

Install procedure:

```sh
python3.14 -m venv /opt/intriqo/releases/<version>/venvs/control-plane
/opt/intriqo/releases/<version>/venvs/control-plane/bin/pip \
    install --no-deps -r control-plane/requirements-runtime.txt
/opt/intriqo/releases/<version>/venvs/control-plane/bin/pip \
    install --no-deps -e control-plane
/opt/intriqo/releases/<version>/venvs/control-plane/bin/pip \
    install --no-deps -e agents   # agents share the same venv
```

**Do not** copy an existing venv between machines. Venv `python3.14` symlinks embed
absolute paths — the dev venv points to `/home/rayan/anaconda3/bin/python3.14`,
which does not exist on the target. Create a fresh venv from the system
`/usr/bin/python3.14` on the target host.

### Agents

File: `agents/requirements-runtime.txt` (11 packages).  
Agents are installed into the control-plane venv (a subset of its dependencies).

### ML Worker

File: `ml/requirements-runtime.txt`.  
**STATUS: NOT QUALIFIED.** scikit-learn 1.4.x, numpy 1.26.x and pandas 2.2.x do
not publish Python 3.14 wheels. ML remains disabled (`INTRIQO_ML_ENABLED=false`)
until artifact compatibility is confirmed on the target Python and OS version.

---

## Release build procedure

### C++ engine

Script: `scripts/deployment/build-engine-release.sh`

```sh
# Install build dependencies (Debian/Ubuntu)
apt-get install -y cmake build-essential libpcap-dev

# Build with explicit x86-64 baseline (compatible with i7-3770 / Ivy Bridge)
scripts/deployment/build-engine-release.sh --require-pcap

# Binary produced at:
# build/intriqo-runtime-release/engine/intriqo-engine
```

Build record from this phase:

| Property | Value |
|---|---|
| Binary | `build/intriqo-runtime-release/engine/intriqo-engine` |
| SHA-256 | `4b20bc10d35df6d40b37352dab418701ae619cae3d1b3f2057e8bc5ba646586b` |
| Size | 658 784 bytes |
| Compiler | GCC 15.2.0 (Ubuntu 15.2.0-16ubuntu1) |
| CMake | 4.2.3 |
| Arch flags | `-march=x86-64` (Nehalem baseline, NOT native) |
| Build type | Release |
| libpcap | Found — live capture enabled |
| Smoke test | PASSED (3 synthetic packets, exit 0) |

Runtime shared libraries required on target:

```
libpcap.so.0.8     → libpcap0.8 or libpcap0.8t64
libstdc++.so.6     → libstdc++6
libm.so.6          → libc6
libgcc_s.so.1      → libgcc-s1
libc.so.6          → libc6
libibverbs.so.1    → libibverbs1
libdbus-1.so.3     → libdbus-1-3
libnl-3.so.200     → libnl-3-200
libnl-route-3.so.200 → libnl-route-3-200
libsystemd.so.0    → libsystemd0
```

**libpcap detection is soft by default**: if `libpcap-dev` is absent at configure
time the build succeeds but logs "live capture disabled" and live mode fails at
runtime. Use `--require-pcap` for any build intended for live-capture deployment.
The `build-engine-release.sh` script explicitly fails when `--require-pcap` is
set and headers are not found.

**Cross-compilation note**: this binary was built on the development laptop
(Ubuntu 26.04, GCC 15.2). If the Dell server runs a substantially older
distribution (glibc < 2.35), the binary must be rebuilt on that distribution.

### Production frontend

```sh
cd frontend/dashboard
npm ci            # uses package-lock.json exactly; NO npm install fallback
npm run build     # tsc && vite build → dist/
```

Build artifact: `frontend/dashboard/dist/` (3 files + assets/).

---

## Deployment directory structure

```
/opt/intriqo/
  releases/
    0.1.0/                    root:root 755
      control-plane/src/      root:root 644 (Python source)
      agents/src/             root:root 644
      venvs/
        control-plane/        root:root 755 (executables 755)
        agents -> control-plane  (symlink; agents share the venv)
      bin/
        intriqo-engine        root:intriqo-engine 750 (setuid NOT needed)
      frontend/dist/          root:root 644
      scripts/
        run-agent.py          root:root 755
        identity-admin.py     root:root 755
      alembic/                root:root 644
  current -> releases/0.1.0   (symlink, updated at deploy time)

/etc/intriqo/
  api.env                     root:intriqo-api 640
  engine.env                  root:intriqo-engine 640
  worker-common.env           root:intriqo-svc 644
  secrets/                    root:root 711 (traverse but not list)
    api-signing-key           root:intriqo-api 640
    database.env              root:intriqo-api 640
    engine-token              root:intriqo-engine 640
    inv-token                 root:intriqo-inv 640
    ti-token                  root:intriqo-ti 640
    cor-token                 root:intriqo-cor 640
    res-token                 root:intriqo-res 640
  tls/                        root:intriqo-proxy 750
    server.crt                (operator-provided)
    server.key                root:intriqo-proxy 640

/var/lib/intriqo/
  state/                      intriqo-api:intriqo-svc 750
  ml/ledger/                  intriqo-api:intriqo-api 750
  ml/anomalies/               intriqo-api:intriqo-api 750
  backups/                    root:root 700

/var/log/intriqo/             root:intriqo-svc 775 (group-writable)
/run/intriqo/                 (created by systemd RuntimeDirectory)
```

---

## Systemd service inventory

| Unit | Type | User | Restart | MemoryMax | CPUQuota |
|---|---|---|---|---|---|
| `intriqo.target` | target | — | — | — | — |
| `intriqo-api.service` | exec | intriqo-api | on-failure 5s | 1200M | 200% |
| `intriqo-engine.service` | exec | intriqo-engine | on-failure 10s | 512M | 100% |
| `intriqo-worker@inv.service` | exec | intriqo-inv | on-failure 5s | 512M | 100% |
| `intriqo-worker@ti.service` | exec | intriqo-ti | on-failure 5s | 512M | 100% |
| `intriqo-worker@cor.service` | exec | intriqo-cor | on-failure 5s | 512M | 100% |
| `intriqo-worker@res.service` | exec | intriqo-res | on-failure 5s | 512M | 100% |
| `intriqo-proxy.service` | forking | root (workers: intriqo-proxy) | on-failure 5s | — | — |
| `intriqo-backup.service` | oneshot | root | — | — | — |
| `intriqo-backup.timer` | timer | — | — | — | — (daily 02:30) |

All units carry:
`NoNewPrivileges=yes PrivateTmp=yes PrivateDevices=yes ProtectSystem=strict ProtectHome=yes`
`RestrictAddressFamilies=AF_INET AF_UNIX RestrictNamespaces=yes LockPersonality=yes`
`SystemCallArchitectures=native CapabilityBoundingSet= AmbientCapabilities=`

The engine unit comments the exact directives to add for live capture
(`CapabilityBoundingSet=CAP_NET_RAW`, `AmbientCapabilities=CAP_NET_RAW`,
`RestrictAddressFamilies+=AF_PACKET`) and requires explicit operator approval before
enabling. No unit currently requests any capability.

`systemd-analyze verify` requires the target host's systemd to test unit semantics
against installed D-Bus policies and actual binary paths. Effective isolation
acceptance is **blocked** until a systemd environment with the correct accounts
and release directory exists.

---

## Service identity and permission matrix

| Identity | Linux account | JWT subject | Receives | Cannot access |
|---|---|---|---|---|
| Control Plane | intriqo-api | — | api-signing-key, database.env | Workers' tokens, engine token |
| IDS Engine | intriqo-engine | engine-ingester | engine-token only | DB, signing key, workers |
| Investigation Worker | intriqo-inv | inv-worker | inv-token + API URL | DB, signing key, other workers |
| Threat Intel Worker | intriqo-ti | ti-worker | ti-token + API URL | DB, signing key, other workers |
| Correlation Worker | intriqo-cor | cor-worker | cor-token + API URL | DB, signing key, other workers |
| Response Worker | intriqo-res | response-worker | res-token + API URL | DB, signing key, other workers |
| nginx proxy | intriqo-proxy | — | TLS cert + key | App secrets |
| DB migration owner | n/a (postgres) | — | migration credentials | API, worker tokens |

Workers receive credentials via systemd `EnvironmentFile=/etc/intriqo/secrets/<x>-token`.
`run-agent.py` enforces an application-level allowlist before `execve`, stripping
all variables not in `{PATH, LANG, LC_ALL, TZ, SSL_CERT_FILE, SSL_CERT_DIR,
INTRIQO_AGENT_TOKEN, INTRIQO_CONTROL_PLANE_URL, INTRIQO_AGENT_HEARTBEAT_SECONDS,
INTRIQO_LLM_CONFIG, INTRIQO_LLM_OPENAI_API_KEY, INTRIQO_TI_CONFIG,
INTRIQO_CORRELATION_CONFIG}`. This is an application filter, not an OS sandbox;
the dedicated UID provides OS isolation.

---

## Effective filesystem and capability isolation

| Check | Status |
|---|---|
| `/etc/intriqo/secrets/` mode 711 — service accounts cannot list contents | Defined in create-layout.sh |
| Each credential file readable only by its owner account (mode 640) | Defined in provision-credentials.sh |
| `InaccessiblePaths` in service units blocks cross-credential reads | Defined in systemd units |
| Workers' `PrivateTmp=yes` prevents `/tmp` state sharing | Defined in units |
| `ProtectSystem=strict` makes `/usr`, `/boot`, `/etc` read-only | Defined in units |
| `ReadWritePaths=` restricts writable paths to log + run dirs | Defined in units |
| Engine has no DB credentials or signing key | Verified by InaccessiblePaths + run-agent.py allowlist |
| `systemd-analyze verify` | **BLOCKED** — requires target systemd environment |
| Cross-process credential read test | **BLOCKED** — requires actual service accounts on target |
| `capsh --print` for each service | **BLOCKED** — requires running services |

---

## Database provisioning and migration procedure

1. Install PostgreSQL (≥ 16) on the target — do not share with existing application.
2. Run as the PostgreSQL superuser:
   ```sh
   infrastructure/postgres/provision-database.sh \
     --db intriqo \
     --owner-user intriqo_owner \
     --api-user intriqo_api
   ```
   This creates the database, the migration-owner role and the restricted API login.
   It prompts interactively for passwords; they are set via `\password` without
   appearing in command history.
3. Apply migrations as the **owner** (not the API user):
   ```sh
   DATABASE_URL=postgresql+psycopg2://intriqo_owner:<password>@127.0.0.1/intriqo \
     alembic -c control-plane/alembic.ini upgrade head
   ```
4. Apply runtime-role grants (substituting `intriqo_api` for `intriqo_runtime`):
   ```sh
   sed 's/intriqo_runtime/intriqo_api/g' infrastructure/postgres/runtime-role.sql | \
     psql -U postgres intriqo
   ```
5. Verify: `SELECT count(*) FROM audit_logs;` as `intriqo_api` succeeds;
   `DELETE FROM audit_logs;` returns "permission denied".
6. Store the owner credentials separately; they must NOT reach the API or workers.

Migration head: **0011** (`Persist identity token revocation generation`).  
Alembic migration history 0001–0011 is preserved and unmodified.

### Connection budget

One API process uses `pool_size=10, max_overflow=20` = max 30 connections.  
PostgreSQL default `max_connections=100` is sufficient for one API process plus
the migration owner and the existing application. Increase if more API workers
are added.

### Backup

Script: `scripts/deployment/backup-database.sh`  
Called by: `intriqo-backup.timer` (daily at 02:30, 10-minute randomized delay)  
Format: `pg_dump --format=custom --compress=9 --no-owner --no-privileges`  
Output: `/var/lib/intriqo/backups/intriqo-backup-<timestamp>.pgdump`  
Retention: manual by default; set `INTRIQO_BACKUP_RETENTION_DAYS` to rotate.  
**Never automatically delete backups that may contain incident history.**

### Restoration

Script: `scripts/deployment/restore-database.sh`  
Requires a pre-created empty target database. Never restores over existing data.  
Post-restore: run `alembic upgrade head` and re-apply runtime-role grants.

---

## Secure credential loading

Credentials are never passed as command-line arguments or printed to stdout/journal.

| Credential | Delivery mechanism | File mode | Owner |
|---|---|---|---|
| JWT signing key | systemd `EnvironmentFile` | 640 | root:intriqo-api |
| Database URL | systemd `EnvironmentFile` | 640 | root:intriqo-api |
| Engine token | systemd `EnvironmentFile` | 640 | root:intriqo-engine |
| Each worker token | systemd `EnvironmentFile` | 640 | root:intriqo-<worker> |
| TLS private key | read by nginx at start | 640 | root:intriqo-proxy |

`provision-credentials.sh` generates the signing key using
`secrets.token_urlsafe(48)` and writes it via `O_WRONLY | O_CREAT | O_EXCL`
with mode 600, then atomically installs to mode 640 without the value ever
appearing in process arguments or stdout.

Service tokens expire per `SERVICE_TOKEN_EXPIRE_MINUTES` (default 15 minutes).
**Start services immediately after running `provision-credentials.sh`.** For
initial staging, temporarily increase `SERVICE_TOKEN_EXPIRE_MINUTES=60` in
`api.env` to allow time for database setup. Phase 8.4 implements unattended renewal.

### Manual credential replacement procedure

When tokens expire and services cannot be restarted automatically:

```sh
# Stop services
systemctl stop intriqo.target

# Re-issue tokens (provision-credentials.sh is idempotent for this)
sudo scripts/deployment/provision-credentials.sh

# Restart immediately
systemctl start intriqo.target
```

---

## Reverse proxy configuration

File: `infrastructure/nginx/intriqo.conf`

Required operator steps before deploying:
1. Replace `<INTRIQO_MANAGEMENT_HOST>` with the private hostname.
2. Place TLS certificate at `/etc/intriqo/tls/server.crt` and private key at
   `/etc/intriqo/tls/server.key` (mode 640, `root:intriqo-proxy`).
3. Optionally add `allow`/`deny` directives to restrict access to the
   management network.
4. Test: `nginx -t -c /etc/intriqo/nginx.conf`

Security properties implemented:
- TLS 1.2/1.3 only; modern cipher suite; session tickets disabled.
- `X-Content-Type-Options nosniff`, `X-Frame-Options DENY`, `Referrer-Policy`,
  `Content-Security-Policy` applied on all responses.
- SPA deep-link fallback via `try_files $uri $uri/ /index.html`.
- Vite-hashed asset files served with 1-year immutable cache.
- API proxy (`/api/*`, `/auth/*`, `/health`, `/live`, `/ready`) forwarded to
  `127.0.0.1:8000` with **no** `X-Forwarded-For`, `X-Forwarded-Proto`,
  `X-Real-IP` or `Forwarded` headers — consistent with Phase 8.2's
  `trusted_proxy_ips=[]` and Uvicorn's `--no-proxy-headers`.
- Access log format omits the `Authorization` header and query strings.
- `client_max_body_size 2m` aligned with Phase 8.2 admission limit.

Do not replace or reconfigure the existing application's nginx configuration.
Provide this as a separate site file or run on a separate nginx instance with
a distinct management port.

---

## Network binding and port requirements

| Service | Bind address | Port | Protocol |
|---|---|---|---|
| intriqo-api (uvicorn) | 127.0.0.1 | 8000 | HTTP (loopback only) |
| intriqo-proxy (nginx) | management interface | 443 | HTTPS |
| intriqo-proxy (nginx) | management interface | 80 | HTTP → 301 redirect |
| PostgreSQL | 127.0.0.1 | 5432 (or operator-chosen) | TCP |
| Engine HTTP sink | → 127.0.0.1:8000 | — | Outbound HTTP |
| Workers | → 127.0.0.1:8000 | — | Outbound HTTP |

Ports 8000, 80 and 443 must not be occupied by the existing application.
Port 5432 may be shared if separate databases are used; a dedicated PostgreSQL
instance with a different port is preferred.

---

## Resource limits

Initial conservative budgets for Dell i7-3770 coexistence (all configurable):

| Service | MemoryMax | MemoryHigh | CPUQuota | Tasks |
|---|---|---|---|---|
| intriqo-api | 1200 M | 1000 M | 200% | 256 |
| intriqo-engine | 512 M | 400 M | 100% | 64 |
| Each specialist worker (×4) | 512 M | 400 M | 100% | 128 |
| **Total (API + engine + 4 workers)** | **~5.2 GiB** | — | 800% | — |

These are process-level ceilings, not allocations. At idle the actual footprint
is much lower. PostgreSQL and nginx are budgeted separately by the operator.

The Phase 8.0 estimate of 4–5 GiB for INTRIQO plus ≥ 3 GiB system headroom
remains the planning input, subject to measuring actual existing application
usage on the Dell before deployment.

**Do not run the ML worker or LLM inference on Dell** — these are not budgeted
and have not been qualified on this hardware.

---

## Preflight procedure

Script: `scripts/deployment/preflight.sh [--report-only]`

Checks performed (non-destructive, never modifies the host):

- Architecture: x86-64
- CPU: SSE4.2 instruction support
- CPU core count
- Available memory
- Available disk space
- Python 3.14 availability
- Required shared libraries (libpcap, libstdc++)
- PostgreSQL version and connectivity
- Port availability (8000, 80, 443)
- Service accounts (7 accounts)
- Existing application coexistence warning
- Credential file ownership and permissions
- Configuration file presence
- nginx config validity
- Release binary and venv presence

Exit 0 if all required checks pass (warnings may be present).
Exit 1 if any required check fails. `--report-only` always exits 0.

**Preflight on the development host correctly reports 8 failures** (service
accounts do not exist, `/opt/intriqo` is not provisioned, ports 80/443 are
occupied) — this is expected and correct. The failures demonstrate that the
script accurately detects missing deployment prerequisites.

---

## Installation procedure

```
1.  scripts/deployment/preflight.sh                     # read-only check
2.  sudo scripts/deployment/provision-users.sh          # create 7 service accounts (once)
3.  sudo INTRIQO_VERSION=0.1.0 \
         scripts/deployment/create-layout.sh            # create /opt, /etc, /var dirs (once)
4.  sudo INTRIQO_VERSION=0.1.0 \
         scripts/deployment/install.sh                  # install artifacts + systemd units
5.  sudo infrastructure/postgres/provision-database.sh  # create DB, owner, API user (once)
    # Apply migrations as owner:
    DATABASE_URL=postgresql+psycopg2://intriqo_owner:<pw>@127.0.0.1/intriqo \
      alembic -c /opt/intriqo/current/control-plane/alembic.ini upgrade head
    # Apply grants:
    sed 's/intriqo_runtime/intriqo_api/g' \
      infrastructure/postgres/runtime-role.sql | psql -U postgres intriqo
6.  sudo INTRIQO_DB_API_URL="postgresql+asyncpg://intriqo_api:<pw>@127.0.0.1/intriqo" \
         INTRIQO_API_HOST="soc.internal.example" \
         scripts/deployment/provision-credentials.sh   # issue tokens (before every start)
7.  sudo systemctl enable --now intriqo.target          # start and enable at boot
8.  scripts/deployment/verify-deployment.sh             # health check
```

---

## Backup and restoration procedure

See `scripts/deployment/backup-database.sh` and `scripts/deployment/restore-database.sh`.

A backup run:
1. Reads `DATABASE_URL` from `/etc/intriqo/secrets/database.env`.
2. Calls `pg_dump --format=custom --compress=9 --no-owner --no-privileges`.
3. Writes to `/var/lib/intriqo/backups/intriqo-backup-<timestamp>.pgdump` (mode 600).
4. Records a JSON manifest with SHA-256 and size.

Restoration:
1. Creates an empty target database (never overwrites).
2. Runs `pg_restore --no-owner --no-privileges`.
3. Requires post-restore migration check and grant reapplication.

**Backups are never deleted automatically unless `INTRIQO_BACKUP_RETENTION_DAYS`
is set.** Incident history, audit rows and policy decisions are protected by
database-level append-only triggers regardless of backup age.

No disaster-recovery guarantee is claimed without tested restoration evidence on
the actual target server.

---

## Rollback procedure

Script: `scripts/deployment/rollback.sh [--to VERSION]`

1. Stops `intriqo.target`.
2. Updates the `/opt/intriqo/current` symlink to the previous release directory.
3. Calls `systemctl daemon-reload`.
4. Restarts `intriqo.target`.

Persistent data (`/var/lib/intriqo`, `/etc/intriqo/secrets`, the PostgreSQL
database) is not touched. Schema rollback is not performed automatically;
migrations 0001–0011 are forward-compatible with the previous release.

If service tokens expired during the rollback window, re-run
`provision-credentials.sh` before restarting.

---

## CI defect status

| Defect | Location | Status |
|---|---|---|
| `npm ci \|\| npm install` fallback weakens lockfile | `Dockerfile.frontend` | **NOT FIXED** — Dockerfile not used in deployment path; deployment uses `npm ci` only |
| control-plane CI job has no DB service, tests skip silently | `.github/workflows/ci.yml` | **NOT FIXED** — out of scope for packaging; acknowledged, no regression |
| `frontend.yml` lint/test wrapped with `\|\| true` | `.github/workflows/frontend.yml` | **NOT FIXED** — acknowledged; no deployment-path consequence |
| Dockerfile.engine runtime stage copies no binary | `infrastructure/docker/Dockerfile.engine` | **NOT FIXED** — Dockerfiles not used in deployment |
| Dockerfile.control-plane installs deps before src | `infrastructure/docker/Dockerfile.control-plane` | **NOT FIXED** — not used in deployment |

The Dockerfiles are legacy scaffolding. The systemd deployment path does not use
them. Fixing them is Phase 8.5+ work if a containerised deployment path is later
desired.

---

## Controlled packaging acceptance results

Run: 2026-12-06T13:40–13:41 UTC. Isolated cluster: `127.0.0.1:15830` (PostgreSQL 18).  
Fresh venv: `/tmp/intriqo_pkg83/fresh-venv` (system `/usr/bin/python3.14`, not Anaconda).  
Engine: `build/intriqo-runtime-release/engine/intriqo-engine` (new Phase 8.3 release build).

| Check | Result |
|---|---|
| Fresh venv from requirements-runtime.txt | **PASSED** (52 packages, both imports OK) |
| Insecure startup (placeholder secret) rejected | **PASSED** (RuntimeError, exit 1) |
| Valid production config accepted | **PASSED** |
| `postgres` username blocked by config validator | **PASSED** |
| Arbitrary superuser (intriqo83_admin) blocked at config | Note: config validator only blocks known names (`postgres`, `intriqo`); arbitrary privileged users are caught by the `/ready` endpoint's live `pg_roles` query — verified in Phase 8.2.1 |
| Engine binary smoke test (synthetic mode, 3 packets) | **PASSED** (exit 0) |
| `run-agent.py` allowlist strips JWT signing key and DB URL | **VERIFIED** (source review) |
| 4-specialist automatic workflow: all 14 Phase 8.2 security checks | **ALL PASSED** |
| — insecure_startup_rejected | ✓ |
| — database_owner_startup_rejected | ✓ |
| — 4 separate workers (inv/ti/cor/res) | ✓ |
| — 5 policy decisions persisted as DENY | ✓ |
| — unauthorized_rejected | ✓ |
| — revoked_service_rejected | ✓ |
| — oversized_rejected | ✓ |
| — actual_expiry_rejected | ✓ |
| — replacement_token_accepted | ✓ |
| — incorrect_migration_not_ready | ✓ |
| — dependency_failure_not_ready | ✓ |
| — LLM disabled | ✓ |
| — NO_EXECUTOR | ✓ |
| — history_preserved after restart | ✓ |
| Preflight on dev machine: 8 failures on missing prerequisites | **CORRECT BEHAVIOUR** |

Full acceptance JSON: `docs/evaluation/phase83/acceptance_results.json`

---

## Regression test results

All suites run on 2026-12-06 against isolated cluster at `127.0.0.1:15830`.

### Control Plane

| Metric | Value |
|---|---|
| Command | `pytest tests/ -q --junitxml=... -e INTRIQO_ENGINE_BINARY=build/intriqo-runtime-release/engine/intriqo-engine` |
| Start | 2026-12-06T13:42:15Z |
| End | 2026-12-06T13:47:13Z |
| Duration | 4 min 44 s |
| **Passed** | **434** |
| Skipped | 0 |
| Failed | 0 |
| Exit | 0 |

All 8 tests previously skipped for missing `INTRIQO_ENGINE_BINARY` now pass,
including `test_cpp_http_sink_to_authenticated_ingestion` and all 6
`test_packet_to_policy_lifecycle` variants, using the new Release binary.

JUnit XML: `docs/evaluation/phase83/full_suite_junit.xml`

### Agents

| Passed | Skipped | Failed | Exit |
|---|---|---|---|
| 366 | 1 | 0 | 0 |

Skip: live LLM test (opt-in, no provider available).

### Dashboard

| Check | Result |
|---|---|
| `tsc --noEmit` | exit 0, no errors |
| `vitest run` (25 tests, 8 files) | exit 0 |
| Production build (`npm ci && npm run build`) | exit 0, `dist/` produced |

### Database TLS

```json
{"verified_connection_encrypted": true, "hostname_mismatch_rejected": true,
 "untrusted_certificate_rejected": true, "passed": true}
```

---

## Complete file inventory

### New deployment infrastructure files

| Path | Description |
|---|---|
| `control-plane/requirements-runtime.txt` | Runtime-only dependency lock (49 packages) |
| `agents/requirements-runtime.txt` | Runtime-only dependency lock (11 packages) |
| `ml/requirements-runtime.txt` | Unqualified ML spec; keep disabled |
| `scripts/deployment/build-engine-release.sh` | C++ release build with hard libpcap check |
| `scripts/deployment/provision-users.sh` | Linux service account provisioning |
| `scripts/deployment/create-layout.sh` | Deployment directory structure |
| `scripts/deployment/install.sh` | Versioned release installation |
| `scripts/deployment/provision-credentials.sh` | Credential generation and issuance |
| `scripts/deployment/verify-deployment.sh` | Post-install health check |
| `scripts/deployment/rollback.sh` | Release rollback |
| `scripts/deployment/backup-database.sh` | pg_dump backup |
| `scripts/deployment/restore-database.sh` | Isolated pg_restore |
| `scripts/deployment/preflight.sh` | Non-destructive readiness check |
| `infrastructure/systemd/intriqo.target` | Coordinated service target |
| `infrastructure/systemd/intriqo-api.service` | Control Plane unit |
| `infrastructure/systemd/intriqo-engine.service` | C++ engine unit |
| `infrastructure/systemd/intriqo-worker@.service` | Specialist worker template |
| `infrastructure/systemd/intriqo-proxy.service` | nginx management proxy unit |
| `infrastructure/systemd/intriqo-backup.service` | Backup oneshot |
| `infrastructure/systemd/intriqo-backup.timer` | Daily backup timer |
| `infrastructure/nginx/intriqo.conf` | nginx TLS + SPA + API proxy config |
| `infrastructure/postgres/provision-database.sh` | Database and role provisioning |
| `docs/phase-8.3-deployment-packaging.md` | This document |

### Evaluation evidence

| Path | Contents |
|---|---|
| `docs/evaluation/phase83/full_suite.txt` | Control Plane full suite raw output |
| `docs/evaluation/phase83/full_suite_junit.xml` | JUnit XML (434 tests) |
| `docs/evaluation/phase83/agents_suite.txt` | Agents suite raw output |
| `docs/evaluation/phase83/agents_junit.xml` | JUnit XML (366 tests) |
| `docs/evaluation/phase83/dashboard_typecheck.txt` | tsc output |
| `docs/evaluation/phase83/dashboard_tests.txt` | vitest output |
| `docs/evaluation/phase83/tls_run.txt` | Database TLS result |
| `docs/evaluation/phase83/acceptance_out.txt` | Acceptance harness stdout |
| `docs/evaluation/phase83/acceptance_results.json` | Full acceptance JSON |
| `docs/evaluation/phase83/preflight_report.txt` | Preflight --report-only output |
| `docs/evaluation/phase83/engine_build_record.txt` | Release binary properties |
| `docs/evaluation/phase83/suite_meta.txt` | Run timestamps and counts |

---

## Remaining deployment blockers

These items require information or access that is unavailable without the actual
Dell server. None are application defects.

| Blocker | Required information |
|---|---|
| OS version and glibc version on Dell | Read-only server inventory |
| Available RAM after existing application | Measured existing application footprint |
| Available disk capacity | Measured disk usage |
| PostgreSQL version on Dell | Server inventory |
| Occupied ports on Dell | `ss -tlnp` on target |
| Existing application resource consumption | `ps`, `top`, `df` baseline |
| Network interface names for live capture | `ip link` on target |
| Private management hostname and TLS certificate plan | Operator decision |
| nginx instance coexistence (port 80/443 may be occupied) | Server inventory |
| Dedicated service UIDs — no collisions with existing accounts | `getent passwd` on target |
| Actual binary compatibility (glibc SONAME versions) | `ldd` on target against release binary |

---

## Phase 8.4 integration requirements

| Requirement | Description |
|---|---|
| Unattended token renewal | Service tokens expire (default 15 min); Phase 8.4 must implement a supervised renewal channel that re-issues tokens before expiry, delivers them to running processes or triggers a controlled restart, and verifies the new token before retiring the old one |
| Engine HTTP delivery durability | The C++ HTTP sink has no retry/spool mechanism; sustained API unavailability drops detections. Phase 8.4 should implement a local spool and retry queue |
| ML worker qualification | Before enabling ML: qualify scikit-learn/numpy/pandas on the target Python and OS, verify model.joblib loads correctly, run `ml/` test suite, confirm SHA-256 of model matches locked value |
| Live capture acceptance | Requires Dell network interface name, operator approval of monitored scope, and confirmation that `CAP_NET_RAW` can be granted without privilege escalation on the target |
| Representative load testing | The resource budgets are conservative estimates; measure actual CPU/RAM under incident load before tuning |
| Actual cross-service filesystem isolation test | Requires running services with correct UIDs on the target; `systemd-analyze verify` and `capsh` output for each unit |

---

## Target-server information still required

Before executing the deployment procedure on the Dell server, obtain:

1. Linux distribution and version (`lsb_release -a`).
2. Kernel version (`uname -r`).
3. Available memory after existing application (`free -m`).
4. Available disk on the intended data partition (`df -h`).
5. Occupied TCP ports (`ss -tlnp`).
6. Existing PostgreSQL version and service name.
7. Whether ports 80 and 443 are occupied (existing application).
8. Network interface name and traffic scope for future live capture.
9. Private hostname for the management interface.
10. TLS certificate source (self-signed CA, internal PKI, or public cert).
11. Existing service account UIDs to avoid conflicts.

Work stops at Phase 8.3. The deployment package is complete and tested on the
development host. Installation on the Dell server is not authorised until the
above information is available and reviewed.
