# INTRIQO — Dell Installation Runbook

**Target:** Dell OptiPlex (i7-3770), Ubuntu 26.04.1 LTS  
**Release:** `intriqo-0.1.0-rc4-linux-x86_64.tar.gz`  
**Phase:** 8.6B physical deployment (rc4)  
**Prerequisite:** Phase 8.6B reconciliation applied (`rc4`)

---

## Before You Start

This runbook covers the **first installation** only. For updates, see the Upgrade/Rollback section at the end.

**You will need on the Dell before starting:**
- SSH access (or physical console)
- The rc4 archive transferred to the Dell (`scp` or USB)
- `openssl` and `python3.14` available (verified by preflight)
- Docker Engine and Compose v2 running

**Ports used by INTRIQO (all loopback-only):**

| Service | Port | Protocol |
|---|---|---|
| API (uvicorn) | `127.0.0.1:18000` | HTTP |
| Management proxy (nginx) | `127.0.0.1:18443` | HTTPS |
| PostgreSQL 17 (Docker) | `127.0.0.1:15432` | TCP |
| Ollama tunnel (optional) | `127.0.0.1:11435` | TCP |

**Dashboard access from your workstation:**
```
ssh -N -L 18443:127.0.0.1:18443 <user>@<dell-host>
```
Then open `https://127.0.0.1:18443`. See Step 7 for TLS trust setup.

**Service startup sequence (rc4):**
```
PostgreSQL ready → API ready → intriqo-renew (first cycle) → workers + spool → proxy
```
The engine is started manually when a capture run is needed; it does not auto-start.

**Hard constraints:**
- Do NOT modify Kibolens, its Docker networks, Caddy, or any existing service
- Do NOT expose any INTRIQO port beyond `127.0.0.1`
- Do NOT run Steps 9–11 until Step 10 (verify) passes

---

## Step 0 — Transfer and verify archive

On your workstation:
```bash
scp dist/releases/intriqo-0.1.0-rc4-linux-x86_64.tar.gz \
    dist/releases/intriqo-0.1.0-rc4-linux-x86_64.tar.gz.sha256 \
    <user>@<dell-host>:~
```

On the Dell:
```bash
cd ~
sha256sum -c intriqo-0.1.0-rc4-linux-x86_64.tar.gz.sha256
# Expected: intriqo-0.1.0-rc4-linux-x86_64.tar.gz: OK
```

Extract:
```bash
mkdir -p ~/intriqo-install
tar -xzf intriqo-0.1.0-rc4-linux-x86_64.tar.gz -C ~/intriqo-install
cd ~/intriqo-install/intriqo-0.1.0-rc4-linux-x86_64
```

All subsequent commands run from this directory unless stated otherwise.

---

## Step 1 — Preflight check

```bash
bash scripts/deployment/preflight.sh
```

Expected failures on a fresh unprovisioned Dell (acceptable):
- Service accounts missing (resolved in Step 2)
- Credential files missing (resolved in Step 6)
- nginx config missing (resolved in Step 7)

Expected PASS for Dell compatibility:
- Ubuntu 26.04 ≥ 24.04, glibc 2.43 ≥ 2.34, GLIBCXX ≥ 3.4.32, Python 3.14.4, Docker ≥ 24, cgroup v2, systemd ≥ 245

**If any binary compatibility check (glibc, GLIBCXX, libpcap) FAILS, stop and contact the operator.**

---

## Step 2 — Create service accounts (once per machine)

```bash
sudo bash scripts/deployment/provision-users.sh
```

Verify all accounts exist:
```bash
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor \
            intriqo-res intriqo-proxy; do
    id "$acct" && echo "OK" || echo "MISSING: $acct"
done
```

---

## Step 3 — Create directory layout (once per machine)

```bash
sudo INTRIQO_VERSION=0.1.0-rc4 bash scripts/deployment/create-layout.sh
```

Creates: `/opt/intriqo/releases/0.1.0-rc4/`, `/var/lib/intriqo/`, `/var/log/intriqo/`, `/etc/intriqo/secrets/`, `/etc/intriqo/tls/`, `/var/lib/intriqo/backups/`.

---

## Step 4 — Install release artifacts

```bash
sudo INTRIQO_VERSION=0.1.0-rc4 bash scripts/deployment/install.sh
```

This installs the Python virtualenv (non-editable, independent of the extraction directory), engine binary from `bin/intriqo-engine`, pre-built frontend assets, scripts, infrastructure files, systemd units, and tmpfiles.d rule.

Verify after install:
```bash
ls -la /opt/intriqo/current
/opt/intriqo/current/venvs/control-plane/bin/python -c \
    "from intriqo.api.app import create_app; print('Import OK')"
ls /etc/systemd/system/intriqo.slice && echo "slice: OK"
ls /etc/tmpfiles.d/intriqo.conf && echo "tmpfiles.d: OK"
ls /run/intriqo && echo "/run/intriqo: OK"
```

---

## Step 5 — Start and provision the PostgreSQL 17 container

**Generate DB passwords** (stored in a local file, never on the command line):

```bash
SECRETS_STAGING=$(mktemp)
chmod 600 "$SECRETS_STAGING"

python3 -c "import secrets; print('INTRIQO_DB_SUPERUSER_PASSWORD=' + secrets.token_urlsafe(32))" >> "$SECRETS_STAGING"
python3 -c "import secrets; print('INTRIQO_DB_OWNER_PASSWORD=' + secrets.token_urlsafe(32))"    >> "$SECRETS_STAGING"
python3 -c "import secrets; print('INTRIQO_DB_API_PASSWORD=' + secrets.token_urlsafe(32))"      >> "$SECRETS_STAGING"
```

Source and start the container:
```bash
set -a; source "$SECRETS_STAGING"; set +a

docker compose \
    -p intriqo-db \
    -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml \
    up -d
```

Wait for healthy status (up to 60 s):
```bash
for i in $(seq 1 12); do
    STATUS=$(docker inspect --format='{{.State.Health.Status}}' intriqo-db-postgres 2>/dev/null || echo "absent")
    echo "[$i/12] DB health: $STATUS"
    [[ "$STATUS" == "healthy" ]] && break
    sleep 5
done
[[ "$STATUS" == "healthy" ]] || { echo "ERROR: DB container did not become healthy"; exit 1; }
```

Verify roles:
```bash
PGPASSWORD="$INTRIQO_DB_SUPERUSER_PASSWORD" \
psql -h 127.0.0.1 -p 15432 -U postgres -c "\du" intriqo 2>/dev/null \
    | grep -E "intriqo_owner|intriqo_api" && echo "Roles: OK"
```

Save passwords for Steps 5a–6:
```bash
sudo install -o root -g root -m 0600 /dev/null /root/.intriqo-db-api-pw
echo "$INTRIQO_DB_API_PASSWORD" | sudo tee /root/.intriqo-db-api-pw > /dev/null

sudo install -o root -g root -m 0600 /dev/null /root/.intriqo-db-owner-pw
echo "$INTRIQO_DB_OWNER_PASSWORD" | sudo tee /root/.intriqo-db-owner-pw > /dev/null

rm -f "$SECRETS_STAGING"
unset INTRIQO_DB_SUPERUSER_PASSWORD INTRIQO_DB_OWNER_PASSWORD INTRIQO_DB_API_PASSWORD
```

---

## Step 5a — Apply database migrations

```bash
OWNER_PW=$(sudo cat /root/.intriqo-db-owner-pw)

DATABASE_URL="postgresql+asyncpg://intriqo_owner:${OWNER_PW}@127.0.0.1:15432/intriqo?ssl=false" \
/opt/intriqo/current/venvs/control-plane/bin/python \
    -m alembic -c /opt/intriqo/current/control-plane/alembic.ini \
    upgrade head

unset OWNER_PW
```

Expected final line: `Running upgrade ... -> 0011`

Verify:
```bash
PGPASSWORD=$(sudo cat /root/.intriqo-db-owner-pw) \
psql -h 127.0.0.1 -p 15432 -U intriqo_owner \
    -c "SELECT version_num FROM alembic_version;" intriqo
# Expected: 0011
```

---

## Step 5b — Apply runtime DML grants

```bash
PGPASSWORD=$(sudo cat /root/.intriqo-db-owner-pw) \
psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo \
    < /opt/intriqo/current/infrastructure/postgres/runtime-role.sql

sudo rm -f /root/.intriqo-db-owner-pw
```

---

## Step 6 — Issue service credentials

Credentials are provisioned via an env file (passwords never appear in CLI args):

```bash
API_PW=$(sudo cat /root/.intriqo-db-api-pw)

CRED_ENV=$(mktemp)
chmod 600 "$CRED_ENV"
cat > "$CRED_ENV" << ENV
INTRIQO_VERSION=0.1.0-rc4
INTRIQO_API_HOST=127.0.0.1
INTRIQO_DB_API_URL=postgresql+asyncpg://intriqo_api:${API_PW}@127.0.0.1:15432/intriqo
ENV

unset API_PW
sudo rm -f /root/.intriqo-db-api-pw

sudo bash -c "set -a; source '$CRED_ENV'; set +a; \
    bash /opt/intriqo/current/scripts/deployment/provision-credentials.sh"

rm -f "$CRED_ENV"
```

Verify credential files (mode 640, root:<service-group>):
```bash
for f in /etc/intriqo/secrets/api-signing-key /etc/intriqo/secrets/database.env \
         /etc/intriqo/secrets/engine-token /etc/intriqo/secrets/inv-token \
         /etc/intriqo/secrets/ti-token /etc/intriqo/secrets/cor-token \
         /etc/intriqo/secrets/res-token; do
    stat -c "%n %a %U:%G" "$f"
done
```

**Service tokens expire in 15 minutes. Start services within 15 minutes.**
Once `intriqo-renew` is running, tokens are renewed automatically.

---

## Step 7 — TLS: generate local CA and install server certificate

INTRIQO uses SSH-tunnelled loopback access. A local CA provides verifiable TLS without permanent browser certificate exceptions.

**Generate the CA and server certificate:**
```bash
CA_DIR=$(mktemp -d)
chmod 700 "$CA_DIR"

openssl genrsa -out "$CA_DIR/ca.key" 4096 2>/dev/null
openssl req -new -x509 -days 3650 \
    -key "$CA_DIR/ca.key" \
    -subj "/CN=INTRIQO Local CA/O=INTRIQO/OU=Management" \
    -out "$CA_DIR/ca.crt"

openssl genrsa -out "$CA_DIR/server.key" 2048 2>/dev/null
openssl req -new \
    -key "$CA_DIR/server.key" \
    -subj "/CN=127.0.0.1/O=INTRIQO/OU=Management" \
    -out "$CA_DIR/server.csr"

cat > "$CA_DIR/san.ext" << 'EXT'
[v3_req]
subjectAltName = IP:127.0.0.1, DNS:localhost
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EXT

openssl x509 -req -days 730 \
    -in "$CA_DIR/server.csr" \
    -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
    -extfile "$CA_DIR/san.ext" -extensions v3_req \
    -out "$CA_DIR/server.crt" 2>/dev/null

openssl verify -CAfile "$CA_DIR/ca.crt" "$CA_DIR/server.crt" && echo "Certificate chain: VALID"
```

**Install the server certificate and key for nginx:**
```bash
sudo install -o root -g root -m 0644 "$CA_DIR/server.crt" /etc/intriqo/tls/server.crt
sudo install -o root -g intriqo-proxy -m 0640 "$CA_DIR/server.key" /etc/intriqo/tls/server.key

sudo stat -c "%n %a %U:%G" /etc/intriqo/tls/server.crt /etc/intriqo/tls/server.key
```

**Store the CA key securely** (required for future certificate renewal — do NOT destroy it):
```bash
# Store the CA private key in root-only storage on the Dell.
# Mode 0400: readable only by root; never group-readable.
sudo install -o root -g root -m 0400 "$CA_DIR/ca.key" /root/.intriqo-ca.key
sudo install -o root -g root -m 0444 "$CA_DIR/ca.crt" /root/.intriqo-ca.crt

echo "CA key stored at /root/.intriqo-ca.key (mode 0400, root only)"
echo "CA cert stored at /root/.intriqo-ca.crt (mode 0444)"
```

**Copy the CA certificate to your workstation:**
```bash
cp "$CA_DIR/ca.crt" ~/intriqo-local-ca.crt
# scp <user>@<dell-host>:~/intriqo-local-ca.crt ~/intriqo-local-ca.crt
```

**Install to your workstation trust store:**

macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/intriqo-local-ca.crt`

Linux: `sudo cp ~/intriqo-local-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`

Firefox: Settings → Privacy & Security → View Certificates → Authorities → Import → tick "Trust for websites".

**Install the CA to the Dell system trust store:**
```bash
sudo cp "$CA_DIR/ca.crt" /usr/local/share/ca-certificates/intriqo-local-ca.crt
sudo update-ca-certificates
```

**Clean up the temp directory** (CA key already saved to /root/.intriqo-ca.key above):
```bash
shred -u "$CA_DIR/server.key" "$CA_DIR/server.csr" "$CA_DIR/san.ext" 2>/dev/null
rm -rf "$CA_DIR"
```

**Install the nginx configuration:**
```bash
sudo sed 's/<INTRIQO_MANAGEMENT_HOST>/127.0.0.1/g' \
    /opt/intriqo/current/infrastructure/nginx/intriqo.conf \
    > /tmp/intriqo-nginx.conf
sudo install -o root -g root -m 0644 /tmp/intriqo-nginx.conf /etc/intriqo/nginx.conf
rm -f /tmp/intriqo-nginx.conf

sudo nginx -t -c /etc/intriqo/nginx.conf && echo "nginx config: OK"
```

---

## Step 8 — Start services (start before enabling)

```bash
sudo systemctl start intriqo.target
```

Watch startup (allow up to 120 s — API polls /live before proceeding):
```bash
journalctl -f --output=short-iso \
    -u intriqo-api -u intriqo-spool -u intriqo-renew -u intriqo-proxy \
    -u "intriqo-worker@*" &
JOURNAL_PID=$!

for i in $(seq 1 24); do
    sleep 5
    curl --silent --fail --max-time 3 http://127.0.0.1:18000/live >/dev/null 2>&1 \
        && echo "API live after $((i * 5))s" && break
    echo "[$i/24] waiting for API..."
done

kill "$JOURNAL_PID" 2>/dev/null; wait "$JOURNAL_PID" 2>/dev/null; true
```

Expected startup order (rc4):
1. `intriqo-api` starts and passes `/live` check
2. `intriqo-renew` starts, issues first renewal cycle, signals workers
3. `intriqo-worker@*` and `intriqo-spool` start (ExecStartPre checks credential freshness)
4. `intriqo-proxy` starts

The engine does **not** start automatically. Start it manually when needed:
```bash
sudo systemctl start intriqo-engine.service
```

---

## Step 9 — Verify deployment

```bash
bash scripts/deployment/verify-deployment.sh
```

Expected: `RESULT: All checks passed`

If any check fails:
1. `journalctl -xe -u <failed-unit>`
2. If credentials expired, re-run Step 6 and restart: `sudo systemctl restart intriqo.target`
3. Do **not** proceed to Step 10 until all checks pass

---

## Step 10 — Enable boot persistence (only after verify passes)

```bash
sudo systemctl enable intriqo.target
sudo systemctl enable intriqo-backup.timer
```

Verify:
```bash
systemctl is-enabled intriqo.target
systemctl is-enabled intriqo-backup.timer
```

---

## Step 11 — Confirm Kibolens is unaffected

```bash
docker ps --format "table {{.Names}}\t{{.Status}}" | grep -v intriqo-db
```

All Kibolens containers should show their original `Up` status. The INTRIQO PostgreSQL container (`intriqo-db`) uses a separate Docker Compose project and a standard bridge network — it has no connectivity to Kibolens networks.

---

## Step 12 — Test dashboard access via SSH tunnel

```bash
ssh -N -L 18443:127.0.0.1:18443 <user>@<dell-host> &
TUNNEL_PID=$!

curl --cacert ~/intriqo-local-ca.crt \
     --fail --silent -o /dev/null -w "%{http_code}" \
     https://127.0.0.1:18443/live
# Expected: 200

kill "$TUNNEL_PID" 2>/dev/null; true
```

Open `https://127.0.0.1:18443` in your browser with the tunnel active.

---

## TLS Certificate Renewal

The server certificate is valid for 730 days (2 years). The CA is valid for 3650 days (10 years). Renew the server certificate before it expires:

```bash
# 1. Check expiry
openssl x509 -in /etc/intriqo/tls/server.crt -noout -dates

# 2. Generate a new server key and CSR
openssl genrsa -out /tmp/server-new.key 2048 2>/dev/null
openssl req -new \
    -key /tmp/server-new.key \
    -subj "/CN=127.0.0.1/O=INTRIQO/OU=Management" \
    -out /tmp/server-new.csr

cat > /tmp/san.ext << 'EXT'
[v3_req]
subjectAltName = IP:127.0.0.1, DNS:localhost
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EXT

# 3. Sign with the stored CA key
sudo openssl x509 -req -days 730 \
    -in /tmp/server-new.csr \
    -CA /root/.intriqo-ca.crt \
    -CAkey /root/.intriqo-ca.key \
    -CAcreateserial \
    -extfile /tmp/san.ext -extensions v3_req \
    -out /tmp/server-new.crt 2>/dev/null

openssl verify -CAfile /root/.intriqo-ca.crt /tmp/server-new.crt && echo "New cert: VALID"

# 4. Install new cert and key
sudo install -o root -g root -m 0644 /tmp/server-new.crt /etc/intriqo/tls/server.crt
sudo install -o root -g intriqo-proxy -m 0640 /tmp/server-new.key /etc/intriqo/tls/server.key

# 5. Reload nginx (no restart needed)
sudo systemctl reload intriqo-proxy.service 2>/dev/null || sudo systemctl restart intriqo-proxy.service

# 6. Clean up
shred -u /tmp/server-new.key /tmp/server-new.csr /tmp/san.ext 2>/dev/null
rm -f /tmp/server-new.crt
```

If the CA has also expired (after 10 years), generate a new CA from scratch (Step 7) and redistribute `intriqo-local-ca.crt` to all operator workstations.

---

## Stopping INTRIQO

```bash
sudo systemctl stop intriqo.target
```

Stops all INTRIQO services via `PartOf=intriqo.target` propagation. Kibolens is unaffected.

Stop the DB container separately:
```bash
docker compose -p intriqo-db \
    -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml down
```

**Never run `docker compose down` on the Kibolens project.**

---

## Backup

Backup timer fires daily at 02:30 UTC. Canonical backup path: `/var/lib/intriqo/backups/`.

Manual backup:
```bash
sudo systemctl start intriqo-backup.service
journalctl -u intriqo-backup --no-pager | tail -20
ls -lh /var/lib/intriqo/backups/
```

---

## Upgrade from RC3

If RC3 is already deployed and running:

```bash
# 1. Stop services (preserves DB, credentials, and /etc/intriqo)
sudo systemctl stop intriqo.target

# 2. Transfer and extract rc4 archive (see Step 0)

# 3. Install new release (preserves /opt/intriqo/current symlink update)
sudo INTRIQO_VERSION=0.1.0-rc4 bash scripts/deployment/install.sh

# 4. Re-run provision-credentials.sh to get rc5 defaults (15-min tokens, correct key names)
sudo bash -c "set -a; source '<env-file>'; set +a; \
    bash /opt/intriqo/current/scripts/deployment/provision-credentials.sh"

# 5. Start and verify
sudo systemctl start intriqo.target
bash scripts/deployment/verify-deployment.sh

# 6. Enable if verify passes
sudo systemctl enable intriqo.target
```

The PostgreSQL database, volumes, and all data are unaffected by the upgrade.
Credentials must be re-provisioned because rc4 changes the worker key name from
`INTRIQO_CONTROL_PLANE_TOKEN` to `INTRIQO_AGENT_TOKEN` in worker credential files.

---

## Rollback to RC3

```bash
sudo systemctl stop intriqo.target
sudo ln -sfn /opt/intriqo/releases/0.1.0-rc3 /opt/intriqo/current
sudo systemctl daemon-reload
# Re-provision credentials with the rc3 script (uses INTRIQO_CONTROL_PLANE_TOKEN for workers)
sudo INTRIQO_VERSION=0.1.0-rc3 bash \
    /opt/intriqo/releases/0.1.0-rc3/scripts/deployment/provision-credentials.sh
sudo systemctl start intriqo.target
bash /opt/intriqo/releases/0.1.0-rc3/scripts/deployment/verify-deployment.sh
```

The database is not rolled back — schema is forward-only. If the rc3 code is incompatible with the current schema, restore from backup.

---

## Resource Budget

| Component | MemoryMax | CPUQuota |
|---|---|---|
| `intriqo-api` | 1200M | 200% |
| `intriqo-engine` (synthetic, manual) | 512M | 100% |
| 4× workers | 512M each | 100% each |
| `intriqo-renew` | 256M | 50% |
| `intriqo-spool` | 256M | 50% |
| **`intriqo.slice` aggregate** | **4096M** | **300%** |
| PostgreSQL 17 (Docker, outside slice) | 512M | 1.0 CPU |
| Kibolens (observed, outside slice) | ~1024M | varies |

---

## Troubleshooting

**Workers fail to start — `credential expired`**  
`check-credential-fresh.sh` blocked the worker because the token already expired. Re-run Step 6, then `sudo systemctl start intriqo.target`. If `intriqo-renew` is running, tokens will refresh automatically within 30 s and workers will start on their next restart cycle.

**`intriqo-api` fails — `DATABASE_URL not set`**  
Re-run Step 6 and restart: `sudo systemctl restart intriqo-api`.

**Workers start but reject API requests (401)**  
Credential key mismatch: check `/etc/intriqo/secrets/inv-token` contains `INTRIQO_AGENT_TOKEN=` (not `INTRIQO_CONTROL_PLANE_TOKEN=`). If wrong, re-run Step 6.

**nginx 502 Bad Gateway**  
API not ready. Wait up to 120 s (rc4 `TimeoutStartSec`). Check `journalctl -xe -u intriqo-api`.

**DB connection refused on `127.0.0.1:15432`**  
Container not running. `docker compose -p intriqo-db ps` and restart if needed. Verify `internal: true` is NOT set in the Compose file (rc4 fix — it blocked port publishing in rc3).

**nginx fails to start — permission denied on PID file**  
`/run/intriqo/nginx/` missing. Verify `/etc/tmpfiles.d/intriqo.conf` exists and run `sudo systemd-tmpfiles --create /etc/tmpfiles.d/intriqo.conf`.

**nginx fails to start — cannot read server.key**  
`sudo stat -c "%a %U:%G" /etc/intriqo/tls/server.key` → must be `640 root:intriqo-proxy`.

**`intriqo-renew` stops in <15 s after SIGTERM**  
rc3 `TimeoutStopSec=15` was shorter than the sleep interval. rc4 raises it to 45 s. Verify the installed unit has `TimeoutStopSec=45`.

**`intriqo.slice` not found**  
Re-run `install.sh` — it now checks and exits non-zero if the slice is absent.

**Workers receive SIGHUP but don't reload**  
Verify `systemctl kill --signal=SIGHUP intriqo-worker@inv.service` works manually. rc4 replaces PID-file signalling with `systemctl kill`; if it returns non-zero the worker unit may not be active.

**Status files not found by API readiness**  
Status files are written mode 0644 (rc4 fix). Allow 30 s after startup for the spool and renew services to complete their first cycle.
