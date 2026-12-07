# INTRIQO — Dell Installation Runbook

**Target:** Dell OptiPlex (i7-3770), Ubuntu 26.04.1 LTS  
**Release:** `intriqo-0.1.0-rc3-linux-x86_64.tar.gz`  
**Phase:** 8.6B (physical deployment — requires operator access to Dell)  
**Prerequisite:** Phase 8.6B installer corrections applied (`rc3`)

---

## Before You Start

This runbook covers the **first installation** only. For updates, see the Rollback section at the end.

**You will need on the Dell before starting:**
- SSH access (or physical console)
- The rc3 archive transferred to the Dell (`scp` or USB)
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
Then open `https://127.0.0.1:18443`. See Step 7 for TLS trust setup (no permanent browser exceptions).

**Hard constraints:**
- Do NOT modify Kibolens, its Docker networks, Caddy, or any existing service
- Do NOT expose any INTRIQO port beyond `127.0.0.1`
- Do NOT run Steps 9–11 until Step 10 (verify) passes

---

## Step 0 — Transfer and verify archive

On your workstation:
```bash
scp dist/releases/intriqo-0.1.0-rc3-linux-x86_64.tar.gz \
    dist/releases/intriqo-0.1.0-rc3-linux-x86_64.tar.gz.sha256 \
    <user>@<dell-host>:~
```

On the Dell:
```bash
cd ~
sha256sum -c intriqo-0.1.0-rc3-linux-x86_64.tar.gz.sha256
# Expected: intriqo-0.1.0-rc3-linux-x86_64.tar.gz: OK
```

Extract:
```bash
mkdir -p ~/intriqo-install
tar -xzf intriqo-0.1.0-rc3-linux-x86_64.tar.gz -C ~/intriqo-install
cd ~/intriqo-install/intriqo-0.1.0-rc3-linux-x86_64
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

**If any binary compatibility check (glibc, GLIBCXX, libpcap) FAILS, stop and contact the operator. Do not continue.**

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
sudo INTRIQO_VERSION=0.1.0-rc3 bash scripts/deployment/create-layout.sh
```

Creates: `/opt/intriqo/releases/0.1.0-rc3/`, `/var/lib/intriqo/`, `/var/log/intriqo/`, `/etc/intriqo/secrets/`, `/etc/intriqo/tls/`, `/var/lib/intriqo/backups/`.

---

## Step 4 — Install release artifacts

```bash
sudo INTRIQO_VERSION=0.1.0-rc3 bash scripts/deployment/install.sh
```

This installs the Python virtualenv (non-editable, independent of the extraction directory), engine binary from `bin/intriqo-engine`, pre-built frontend assets, scripts, infrastructure files, and systemd units including `intriqo.slice`. It does **not** start any services and does **not** run npm.

Verify after install:
```bash
ls -la /opt/intriqo/current
/opt/intriqo/current/venvs/control-plane/bin/python -c \
    "from intriqo.api.app import create_app; print('Import OK')"
# Check intriqo.slice was installed:
ls /etc/systemd/system/intriqo.slice && echo "slice: OK"
```

---

## Step 5 — Start and provision the PostgreSQL 17 container

**Generate DB passwords** (D13 — stored in a local file, never passed on the command line):

```bash
# Create a secrets staging file readable only by this user session.
# This file is temporary — delete it at the end of this step.
SECRETS_STAGING=$(mktemp)
chmod 600 "$SECRETS_STAGING"

# Generate passwords using python3 for URL-safe output.
# python3 -c "import secrets; print(secrets.token_urlsafe(32))" produces
# strings safe for use directly in PostgreSQL connection URLs (no % encoding needed).
python3 -c "import secrets; print('INTRIQO_DB_SUPERUSER_PASSWORD=' + secrets.token_urlsafe(32))" >> "$SECRETS_STAGING"
python3 -c "import secrets; print('INTRIQO_DB_OWNER_PASSWORD=' + secrets.token_urlsafe(32))"    >> "$SECRETS_STAGING"
python3 -c "import secrets; print('INTRIQO_DB_API_PASSWORD=' + secrets.token_urlsafe(32))"      >> "$SECRETS_STAGING"

echo "Passwords written to $SECRETS_STAGING (delete after Step 5)"
```

Source the passwords and start the container:
```bash
# Source into current shell — values never appear in sudo CLI args or ps output.
set -a; source "$SECRETS_STAGING"; set +a

docker compose \
    -p intriqo-db \
    -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml \
    up -d
```

Wait for healthy status (up to 60 seconds):
```bash
for i in $(seq 1 12); do
    STATUS=$(docker inspect --format='{{.State.Health.Status}}' intriqo-db-postgres 2>/dev/null || echo "absent")
    echo "[$i/12] DB health: $STATUS"
    [[ "$STATUS" == "healthy" ]] && break
    sleep 5
done
[[ "$STATUS" == "healthy" ]] || { echo "ERROR: DB container did not become healthy"; exit 1; }
```

Verify roles were created by the init script:
```bash
PGPASSWORD="$INTRIQO_DB_SUPERUSER_PASSWORD" \
psql -h 127.0.0.1 -p 15432 -U postgres -c "\du" intriqo 2>/dev/null \
    | grep -E "intriqo_owner|intriqo_api" && echo "Roles: OK"
```

**Save the API password for Step 6** — write it to a file now before discarding `$SECRETS_STAGING`:
```bash
# Write only the API password in a form usable by provision-credentials.sh.
# This file is owned root-only and deleted after Step 6.
sudo install -o root -g root -m 0600 /dev/null /root/.intriqo-db-api-pw
echo "$INTRIQO_DB_API_PASSWORD" | sudo tee /root/.intriqo-db-api-pw > /dev/null

# Save owner password for migrations (Step 5a):
sudo install -o root -g root -m 0600 /dev/null /root/.intriqo-db-owner-pw
echo "$INTRIQO_DB_OWNER_PASSWORD" | sudo tee /root/.intriqo-db-owner-pw > /dev/null

# Delete the staging file — the passwords are now in root-only files.
rm -f "$SECRETS_STAGING"
unset INTRIQO_DB_SUPERUSER_PASSWORD INTRIQO_DB_OWNER_PASSWORD INTRIQO_DB_API_PASSWORD
```

---

## Step 5a — Apply database migrations

```bash
OWNER_PW=$(sudo cat /root/.intriqo-db-owner-pw)

DATABASE_URL="postgresql+asyncpg://intriqo_owner:${OWNER_PW}@127.0.0.1:15432/intriqo" \
/opt/intriqo/current/venvs/control-plane/bin/python \
    -m alembic -c /opt/intriqo/current/control-plane/alembic.ini \
    upgrade head

unset OWNER_PW
```

Expected final line: `Running upgrade ... -> 0011, Persist identity token revocation generation.`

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

# Clean up owner password now that migrations and grants are done.
sudo rm -f /root/.intriqo-db-owner-pw
```

---

## Step 6 — Issue service credentials

`provision-credentials.sh` reads the DB API password from an env file, not from CLI arguments (D13):

```bash
# Build the credential env file for provision-credentials.sh.
# DB_API_URL is constructed here without passing passwords through sudo args.
API_PW=$(sudo cat /root/.intriqo-db-api-pw)

CRED_ENV=$(mktemp)
chmod 600 "$CRED_ENV"
cat > "$CRED_ENV" << ENV
INTRIQO_VERSION=0.1.0-rc3
INTRIQO_API_HOST=127.0.0.1
INTRIQO_DB_API_URL=postgresql+asyncpg://intriqo_api:${API_PW}@127.0.0.1:15432/intriqo
ENV

unset API_PW
sudo rm -f /root/.intriqo-db-api-pw

# Run as root sourcing the env file — no secrets in CLI args.
sudo bash -c "set -a; source '$CRED_ENV'; set +a; \
    bash scripts/deployment/provision-credentials.sh"

rm -f "$CRED_ENV"
```

Verify credential files exist and have correct permissions:
```bash
for f in /etc/intriqo/secrets/api-signing-key /etc/intriqo/secrets/database.env \
         /etc/intriqo/secrets/engine-token /etc/intriqo/secrets/inv-token \
         /etc/intriqo/secrets/ti-token /etc/intriqo/secrets/cor-token \
         /etc/intriqo/secrets/res-token; do
    stat -c "%n %a %U:%G" "$f"
    # Expected: mode 640, owned root:<service-account>
done
```

**Service credentials expire in 15 minutes (default). Start services in Step 8 without delay.**

---

## Step 7 — TLS: generate local CA and install server certificate (D14)

INTRIQO uses a private management interface (SSH-tunnelled loopback). A local CA gives the operator verifiable TLS without permanent browser certificate exceptions.

**Generate the CA and server certificate:**
```bash
CA_DIR=$(mktemp -d)
chmod 700 "$CA_DIR"

# 1. Generate CA key and self-signed CA certificate (10-year validity for the CA)
openssl genrsa -out "$CA_DIR/ca.key" 4096 2>/dev/null
openssl req -new -x509 -days 3650 \
    -key "$CA_DIR/ca.key" \
    -subj "/CN=INTRIQO Local CA/O=INTRIQO/OU=Management" \
    -out "$CA_DIR/ca.crt"

# 2. Generate server key and CSR
openssl genrsa -out "$CA_DIR/server.key" 2048 2>/dev/null
openssl req -new \
    -key "$CA_DIR/server.key" \
    -subj "/CN=127.0.0.1/O=INTRIQO/OU=Management" \
    -out "$CA_DIR/server.csr"

# 3. Sign the server certificate with the CA (2-year validity)
#    SAN covers 127.0.0.1 and localhost for SSH-tunnel access.
cat > "$CA_DIR/san.ext" << EXT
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

echo "CA and server certificate generated in $CA_DIR"
openssl verify -CAfile "$CA_DIR/ca.crt" "$CA_DIR/server.crt" && echo "Certificate chain: VALID"
```

**Install the server certificate and key for nginx:**
```bash
# Certificate: readable by all (nginx reads it before dropping privileges)
sudo install -o root -g root -m 0644 "$CA_DIR/server.crt" /etc/intriqo/tls/server.crt

# Private key: readable only by intriqo-proxy
sudo install -o root -g intriqo-proxy -m 0640 "$CA_DIR/server.key" /etc/intriqo/tls/server.key

echo "TLS material installed:"
sudo stat -c "%n %a %U:%G" /etc/intriqo/tls/server.crt /etc/intriqo/tls/server.key
```

**Install the CA to the Dell system trust store:**
```bash
sudo cp "$CA_DIR/ca.crt" /usr/local/share/ca-certificates/intriqo-local-ca.crt
sudo update-ca-certificates
# Expected: "1 added" in output
```

**Copy the CA certificate to your workstation for browser/system trust:**
```bash
# On Dell — keep the CA cert accessible
cp "$CA_DIR/ca.crt" ~/intriqo-local-ca.crt

# On your workstation (run this locally):
# scp <user>@<dell-host>:~/intriqo-local-ca.crt ~/intriqo-local-ca.crt
```

**Install to your workstation browser/OS trust store:**

macOS:
```bash
# On your workstation:
sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain ~/intriqo-local-ca.crt
```

Linux (Debian/Ubuntu):
```bash
# On your workstation:
sudo cp ~/intriqo-local-ca.crt /usr/local/share/ca-certificates/intriqo-local-ca.crt
sudo update-ca-certificates
```

Firefox: Settings → Privacy & Security → View Certificates → Import → select `intriqo-local-ca.crt` → tick "Trust for websites".

**Clean up:**
```bash
# Shred the CA private key — keep only the CA certificate for future re-issuance.
# If you need to re-issue a server certificate, regenerate from scratch.
shred -u "$CA_DIR/ca.key" "$CA_DIR/server.key" "$CA_DIR/server.csr" "$CA_DIR/san.ext" 2>/dev/null
cp "$CA_DIR/ca.crt" ~/intriqo-local-ca.crt  # already done above
rm -rf "$CA_DIR"
```

**Install the nginx configuration:**
```bash
# Replace placeholder with actual hostname/IP.
# For SSH-tunnel-only access, 127.0.0.1 is correct.
sudo sed 's/<INTRIQO_MANAGEMENT_HOST>/127.0.0.1/g' \
    /opt/intriqo/current/infrastructure/nginx/intriqo.conf \
    > /tmp/intriqo-nginx.conf
sudo install -o root -g root -m 0644 /tmp/intriqo-nginx.conf /etc/intriqo/nginx.conf
rm -f /tmp/intriqo-nginx.conf

# Test the configuration before starting nginx:
sudo nginx -t -c /etc/intriqo/nginx.conf && echo "nginx config: OK"
```

---

## Step 8 — Start services (D15 — start before enabling)

**Start services without enabling boot persistence yet.** Only enable after Step 9 (verify) passes.

```bash
sudo systemctl start intriqo.target
```

Watch startup (allow up to 90 seconds):
```bash
journalctl -f --output=short-iso \
    -u intriqo-api -u intriqo-engine -u intriqo-spool \
    -u intriqo-renew -u intriqo-proxy &
JOURNAL_PID=$!

# Wait for the API to respond
for i in $(seq 1 18); do
    sleep 5
    curl --silent --fail --max-time 3 http://127.0.0.1:18000/live >/dev/null 2>&1 \
        && echo "API live after $((i * 5))s" && break
    echo "[$i/18] waiting for API..."
done

kill "$JOURNAL_PID" 2>/dev/null; wait "$JOURNAL_PID" 2>/dev/null; true
```

Check all units are active:
```bash
systemctl status intriqo.target intriqo-api.service intriqo-engine.service \
    intriqo-proxy.service intriqo-renew.service intriqo-spool.service \
    intriqo-worker@inv.service intriqo-worker@ti.service \
    intriqo-worker@cor.service intriqo-worker@res.service
```

---

## Step 9 — Verify deployment (D16 — verify before enabling)

```bash
bash scripts/deployment/verify-deployment.sh
```

Expected output: `RESULT: All checks passed`

If any check fails:
1. Review `journalctl -xe -u <failed-unit>`
2. Check credential freshness — re-run `provision-credentials.sh` if tokens expired
3. Do **not** proceed to Step 10 until all checks pass

---

## Step 10 — Enable boot persistence (D15/D16 — only after verify passes)

```bash
sudo systemctl enable intriqo.target
sudo systemctl enable intriqo-backup.timer
```

Confirm:
```bash
systemctl is-enabled intriqo.target
systemctl is-enabled intriqo-backup.timer
```

---

## Step 11 — Confirm Kibolens is unaffected

```bash
docker ps --format "table {{.Names}}\t{{.Status}}" | grep -v intriqo-db
```

All Kibolens containers should show their original `Up` status. INTRIQO uses only `127.0.0.1` addresses and an `internal: true` Docker bridge — no Kibolens network routes are affected.

---

## Step 12 — Test dashboard access via SSH tunnel

On your workstation:
```bash
ssh -N -L 18443:127.0.0.1:18443 <user>@<dell-host> &
TUNNEL_PID=$!

# Verify HTTPS with the installed CA
curl --cacert ~/intriqo-local-ca.crt \
     --fail --silent -o /dev/null -w "%{http_code}" \
     https://127.0.0.1:18443/live
# Expected: 200

curl --cacert ~/intriqo-local-ca.crt \
     --fail --silent https://127.0.0.1:18443/live
# Expected: {"status":"ok"} or similar

kill "$TUNNEL_PID" 2>/dev/null; true
```

Open the dashboard in your browser with the tunnel active: `https://127.0.0.1:18443`

---

## Stopping INTRIQO

```bash
sudo systemctl stop intriqo.target
```

Stops all INTRIQO services via `PartOf=intriqo.target` propagation. Kibolens and all other workloads are unaffected.

Stop the DB container separately (it is not in `intriqo.target`):
```bash
docker compose -p intriqo-db \
    -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml down
```

**Never run `docker compose down` on the Kibolens project.** Only operate `intriqo-db`.

---

## Backup

The backup timer fires daily at 02:30 UTC. The canonical backup path is `/var/lib/intriqo/backups/` on the Dell host.

Manual backup:
```bash
sudo systemctl start intriqo-backup.service
journalctl -u intriqo-backup --no-pager | tail -20
ls -lh /var/lib/intriqo/backups/
```

---

## Rollback

```bash
sudo systemctl stop intriqo.target
sudo INTRIQO_ROLLBACK_VERSION=<previous-version> bash scripts/deployment/rollback.sh
sudo systemctl start intriqo.target
bash scripts/deployment/verify-deployment.sh
# If verify passes:
sudo systemctl enable intriqo.target
```

Database migrations are not automatically reversed. If the previous version is incompatible with the current schema, restore from the most recent backup:
```bash
bash scripts/deployment/restore-database.sh \
    --backup-file /var/lib/intriqo/backups/<backup-file>.pgdump \
    --target-db intriqo_restore_test
```

---

## Resource Budget

| Component | MemoryMax | CPUQuota |
|---|---|---|
| `intriqo-api` | 1200M | 200% |
| `intriqo-engine` (synthetic) | 512M | 100% |
| 4× workers | 512M each | 100% each |
| `intriqo-renew` | 256M | 50% |
| `intriqo-spool` | 256M | 50% |
| **`intriqo.slice` aggregate** | **4096M** | **300%** |
| PostgreSQL 17 (Docker, outside slice) | 512M | 1.0 CPU |
| Kibolens (observed, outside slice) | ~1024M | varies |

After the first week, check actual usage and tune `intriqo.slice` limits upward if consistently underused.

---

## Troubleshooting

**`intriqo-api` fails — `DATABASE_URL not set`**  
Credentials expired (15-minute default). Re-run Step 6 and restart: `sudo systemctl restart intriqo-api`.

**nginx 502 Bad Gateway**  
The API is not ready. Check `systemctl status intriqo-api` and wait up to 90 seconds. If persistently failing, check `journalctl -xe -u intriqo-api`.

**DB connection refused on `127.0.0.1:15432`**  
Container not running. Run `docker compose -p intriqo-db ps` and restart if needed.

**nginx fails to start — permission denied on PID file**  
`/run/intriqo/nginx/` may not exist yet. systemd creates it at service start via `RuntimeDirectory`. Check the service unit has `RuntimeDirectory=intriqo intriqo/nginx` and that `systemctl daemon-reload` has been run since install.

**nginx fails to start — cannot read server.key**  
Verify: `sudo stat -c "%a %U:%G" /etc/intriqo/tls/server.key` → must be `640 root:intriqo-proxy`.

**Browser shows TLS error after installing CA**  
Restart the browser fully after CA installation. For Firefox, verify the CA was imported under "Authorities" (not "Servers"). For curl, confirm `--cacert` points to `intriqo-local-ca.crt` (not the server cert).

**`intriqo.slice` not found after `systemctl daemon-reload`**  
Verify `/etc/systemd/system/intriqo.slice` exists. If missing, re-run `install.sh` — it now checks for the slice file and exits non-zero if absent.

**Workers show `AGENT_TOKEN expired`**  
Tokens expire 15 minutes after issuance. Re-run Step 6 immediately before Step 8. The `intriqo-renew` supervisor renews tokens automatically once running — the initial token only needs to be valid at first startup.

**Port conflict at startup**  
Run `ss -tlnp | grep -E '18000|18443|15432|11435'`. If a port is occupied by a Kibolens service that changed since the Phase 8.6A port audit, do **not** change Kibolens — instead update `api.env` and `nginx.conf` to use different INTRIQO ports, then re-run `preflight.sh`.

**`intriqo-spool` or `intriqo-renew` status files not found by API readiness**  
The API reads status files from `/run/intriqo/spool/spool-status.json` and `/run/intriqo/renew/renew-status.json`. These are only written after the spool and renew services have started and completed at least one loop cycle. Allow up to 30 seconds after all services start. The readiness check treats absent files as a warning, not a hard failure.
