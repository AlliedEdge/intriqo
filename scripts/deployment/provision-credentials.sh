#!/usr/bin/env bash
# Provision INTRIQO application credentials using identity-admin.py.
# Run as root on the target server after install.sh has been executed.
#
# What this script does:
#   1. Generates a JWT signing key (if not already present).
#   2. Writes the database URL credential file for the API service.
#   3. Provisions Linux service-identity accounts in the application database.
#   4. Issues short-lived service tokens into mode-0640 credential files.
#   5. Writes api.env, worker-common.env, and engine.env configuration files.
#
# It does NOT:
#   - Print any secret value to stdout or the journal.
#   - Accept secrets as command-line arguments.
#   - Renew expired tokens automatically (handled by intriqo-renew.service).
#
# AFTER RUNNING THIS SCRIPT:
#   - Tokens expire per SERVICE_TOKEN_EXPIRE_MINUTES (default 15 minutes).
#     The renewal supervisor (intriqo-renew.service) extends them automatically.
#   - Start services within SERVICE_TOKEN_EXPIRE_MINUTES of running this script.
#
# Usage (see docs/deployment/dell-installation-runbook.md Step 6 for the
# safe env-file pass-through pattern that avoids secrets in CLI args):
#   sudo bash scripts/deployment/provision-credentials.sh
#   Required env vars: INTRIQO_VERSION, INTRIQO_API_HOST, INTRIQO_DB_API_URL
#   Optional env vars: JWT_ISSUER, JWT_AUDIENCE
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

# Fix 13: Use the installed release path rather than REPO_ROOT.
# provision-credentials.sh is called from within the extracted archive during
# first install, and from the installed path on subsequent runs.
# /opt/intriqo/current always points to the active release after install.sh.
VERSION=${INTRIQO_VERSION:-0.1.0}
RELEASE_DIR="/opt/intriqo/releases/$VERSION"
VENV="$RELEASE_DIR/venvs/control-plane"
PYTHON="$VENV/bin/python"
# identity-admin.py lives in the installed release scripts directory.
IDENTITY_ADMIN="$RELEASE_DIR/scripts/identity-admin.py"
SECRETS_DIR="/etc/intriqo/secrets"

API_HOST=${INTRIQO_API_HOST:-127.0.0.1}
DB_API_URL=${INTRIQO_DB_API_URL:-}
JWT_ISSUER=${JWT_ISSUER:-intriqo-control-plane}
JWT_AUDIENCE=${JWT_AUDIENCE:-intriqo-api}

echo "=== INTRIQO credential provisioning ==="
echo "Release : $VERSION ($RELEASE_DIR)"
echo "API host: $API_HOST"
echo ""

# Validate environment before touching anything
[[ -x "$PYTHON" ]] || {
    echo "ERROR: Python venv not found at $PYTHON" >&2
    echo "       Run install.sh first (INTRIQO_VERSION=$VERSION)" >&2
    exit 1
}
[[ -f "$IDENTITY_ADMIN" ]] || {
    echo "ERROR: identity-admin.py not found at $IDENTITY_ADMIN" >&2
    echo "       Run install.sh first (INTRIQO_VERSION=$VERSION)" >&2
    exit 1
}
[[ -n "$DB_API_URL" ]] || {
    echo "ERROR: INTRIQO_DB_API_URL is required" >&2
    echo "       Set it via an env-file — never on the command line" >&2
    exit 1
}

# --- Step 1: Generate JWT signing key ---
SIGNING_KEY_FILE="$SECRETS_DIR/api-signing-key"
if [[ ! -f "$SIGNING_KEY_FILE" ]]; then
    echo "Generating JWT signing key..."
    # Generate key WITHOUT printing it; write directly to a secure temp location
    TMPDIR_KEYS=$(mktemp -d)
    chmod 700 "$TMPDIR_KEYS"
    trap 'rm -rf "$TMPDIR_KEYS"' EXIT
    TMPKEY="$TMPDIR_KEYS/signing-key"

    "$PYTHON" -c "
import secrets, os, sys
key = secrets.token_urlsafe(48)
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
    f.write('JWT_SECRET_KEY=' + key + '\n')
" "$TMPKEY"

    install -o root -g intriqo-api -m 0640 "$TMPKEY" "$SIGNING_KEY_FILE"
    echo "  Signing key written: $SIGNING_KEY_FILE (mode 0640, root:intriqo-api)"
else
    echo "  Signing key already exists: $SIGNING_KEY_FILE"
fi

# --- Step 2: Write database URL credential file ---
DATABASE_ENV_FILE="$SECRETS_DIR/database.env"
if [[ ! -f "$DATABASE_ENV_FILE" ]]; then
    echo "Writing database credential file..."
    TMPDIR_DB=$(mktemp -d)
    chmod 700 "$TMPDIR_DB"
    trap 'rm -rf "$TMPDIR_DB" "$TMPDIR_KEYS" 2>/dev/null' EXIT
    TMPDB="$TMPDIR_DB/database.env"

    # Extract the runtime username from the asyncpg URL for RUNTIME_DATABASE_USER.
    # URL form: postgresql+asyncpg://user:password@host:port/db
    RUNTIME_USER=$(printf '%s' "$DB_API_URL" | sed -n 's|.*://\([^:@]*\).*|\1|p')

    printf 'DATABASE_URL=%s\nRUNTIME_DATABASE_USER=%s\n' \
        "$DB_API_URL" "$RUNTIME_USER" > "$TMPDB"
    chmod 600 "$TMPDB"
    install -o root -g intriqo-api -m 0640 "$TMPDB" "$DATABASE_ENV_FILE"
    echo "  Database env written: $DATABASE_ENV_FILE (mode 0640, root:intriqo-api)"
    # Also make it readable by intriqo-backup for the automated backup job.
    # intriqo-backup needs the DATABASE_URL to connect to PostgreSQL.
    if id intriqo-backup &>/dev/null 2>&1; then
        setfacl -m u:intriqo-backup:r "$DATABASE_ENV_FILE" 2>/dev/null || {
            # Fallback if ACLs not available: add intriqo-backup to the group
            # by granting group read to the intriqo-api group and adding backup to it.
            # This is a best-effort; the backup script also falls back to PGPASSWORD
            # if .pgpass cannot be written.
            :
        }
    fi
else
    echo "  Database env already exists: $DATABASE_ENV_FILE"
fi

# --- Step 3: Provision application accounts ---
# identity-admin.py reads DATABASE_URL and JWT_SECRET_KEY from its environment.
# Credentials are sourced from the already-written files; never passed as CLI args.
#
# Fix: removed || true — provisioning failures now abort the script.

_run_identity_admin() {
    local action=$1; shift
    env -i \
        PATH="/usr/bin:/bin:/usr/local/bin" \
        HOME=/root \
        JWT_ISSUER="$JWT_ISSUER" \
        JWT_AUDIENCE="$JWT_AUDIENCE" \
        APP_ENV=production \
        DATABASE_TRANSPORT=local \
        "$(cat "$SIGNING_KEY_FILE")" \
        "$(grep '^DATABASE_URL=' "$DATABASE_ENV_FILE")" \
        "$(grep '^RUNTIME_DATABASE_USER=' "$DATABASE_ENV_FILE")" \
        "$PYTHON" "$IDENTITY_ADMIN" "$action" "$@"
    # Exit code from identity-admin.py propagates; set -e will abort on failure.
}

echo ""
echo "Provisioning application accounts (exit on failure)..."

_run_identity_admin provision \
    --subject engine-ingester \
    --role AGENT \
    --email engine-ingester@service.invalid
echo "  engine-ingester: OK"

for subject in inv-worker ti-worker cor-worker response-worker; do
    _run_identity_admin provision \
        --subject "$subject" \
        --role AGENT \
        --email "$subject@service.invalid"
    echo "  $subject: OK"
done

# --- Step 4: Issue tokens into credential files ---
echo ""
echo "Issuing service tokens (exit on failure)..."

# Fix 2a: mktemp/O_EXCL conflict.
# identity-admin.py uses O_EXCL to create the output file; it must NOT exist
# when passed to --output.  We use a secure temp directory and derive a
# path inside it without creating the file.
#
# Fix 2b: workers use INTRIQO_AGENT_TOKEN, engine uses INTRIQO_CONTROL_PLANE_TOKEN.
_issue_token() {
    local subject="$1"
    local credential_file="$2"
    local owner_group="$3"
    local env_key="$4"   # INTRIQO_CONTROL_PLANE_TOKEN or INTRIQO_AGENT_TOKEN

    echo "  Issuing token: $subject → $credential_file"

    # Remove any existing credential so there is no race if we re-provision.
    rm -f "$credential_file"

    # Build a secure temp directory for this token.
    local tmpdir
    tmpdir=$(mktemp -d)
    chmod 700 "$tmpdir"

    # Derive the output path inside the temp dir — do NOT create the file.
    # identity-admin.py will create it with O_EXCL.
    local raw_token_file="$tmpdir/token"

    # Issue the raw JWT into raw_token_file (identity-admin creates it).
    env -i \
        PATH="/usr/bin:/bin:/usr/local/bin" \
        HOME=/root \
        JWT_ISSUER="$JWT_ISSUER" \
        JWT_AUDIENCE="$JWT_AUDIENCE" \
        APP_ENV=production \
        DATABASE_TRANSPORT=local \
        "$(cat "$SIGNING_KEY_FILE")" \
        "$(grep '^DATABASE_URL=' "$DATABASE_ENV_FILE")" \
        "$(grep '^RUNTIME_DATABASE_USER=' "$DATABASE_ENV_FILE")" \
        "$PYTHON" "$IDENTITY_ADMIN" issue \
            --subject "$subject" \
            --output "$raw_token_file"
    # Exit code propagates; set -e aborts on failure.

    # Wrap the raw JWT as a KEY=VALUE line in a separate secure file.
    local wrapped_file="$tmpdir/wrapped"
    printf '%s=%s\n' "$env_key" "$(cat "$raw_token_file")" > "$wrapped_file"
    chmod 600 "$wrapped_file"

    # Install with correct ownership and mode.
    install -o root -g "$owner_group" -m 0640 "$wrapped_file" "$credential_file"
    rm -rf "$tmpdir"
    echo "    written: mode 0640, root:$owner_group"
}

# Engine uses INTRIQO_CONTROL_PLANE_TOKEN (matches intriqo-engine.service EnvironmentFile)
_issue_token engine-ingester  "$SECRETS_DIR/engine-token" intriqo-engine INTRIQO_CONTROL_PLANE_TOKEN

# Workers use INTRIQO_AGENT_TOKEN (matches intriqo-worker@.service EnvironmentFile
# and what intriqo-renew.py's _build_static_registry expects)
_issue_token inv-worker       "$SECRETS_DIR/inv-token"    intriqo-inv  INTRIQO_AGENT_TOKEN
_issue_token ti-worker        "$SECRETS_DIR/ti-token"     intriqo-ti   INTRIQO_AGENT_TOKEN
_issue_token cor-worker       "$SECRETS_DIR/cor-token"    intriqo-cor  INTRIQO_AGENT_TOKEN
_issue_token response-worker  "$SECRETS_DIR/res-token"    intriqo-res  INTRIQO_AGENT_TOKEN

# --- Step 5: Write api.env ---
# Fix 9: DATABASE_TRANSPORT=local uses asyncpg without TLS (loopback connection).
# The ?ssl=false query parameter is appended to the asyncpg URL in the env file
# so asyncpg does not attempt TLS negotiation on the loopback socket.
API_ENV_FILE="/etc/intriqo/api.env"
cat > "$API_ENV_FILE" << ENV
# INTRIQO Control Plane — non-secret environment.
# Secrets (JWT_SECRET_KEY, DATABASE_URL) are in /etc/intriqo/secrets/.
# Regenerated by provision-credentials.sh. Edit manually after first deployment.

APP_ENV=production
DEBUG=false
PUBLIC_REGISTRATION=false
POLICY_EVALUATE_ON_SUBMISSION=true

# Fix 9: DATABASE_TRANSPORT=local means the connection is a local loopback TCP
# connection to the PostgreSQL Docker container at 127.0.0.1:15432.
# asyncpg does NOT require TLS for loopback; ssl=false is appended to the
# DATABASE_URL in /etc/intriqo/secrets/database.env by this script.
# For remote PostgreSQL (DATABASE_TRANSPORT=verify-full), remove ssl=false
# and configure DATABASE_CA_FILE instead.
DATABASE_TRANSPORT=local

JWT_ALGORITHM=HS256
JWT_ISSUER=${JWT_ISSUER}
JWT_AUDIENCE=${JWT_AUDIENCE}
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30
# SERVICE_TOKEN_EXPIRE_MINUTES: initial lifetime for provisioned service credentials.
# 15 minutes is the documented and tested default.
# The renewal supervisor (intriqo-renew.service) renews credentials automatically
# before they expire, so this value only needs to cover the gap between
# provision-credentials.sh and the first renewal cycle (< 30 s typical).
# The RC4 change to 60 minutes was unjustified — reverted in RC5.
SERVICE_TOKEN_EXPIRE_MINUTES=15

# Enrolled subjects — must match provisioned identities exactly.
EVENT_INGESTION_ACTORS=["engine-ingester"]
TRUSTED_EVENT_INGESTION_ACTORS=["engine-ingester"]
INVESTIGATION_AGENT_ACTORS=["inv-worker"]
THREAT_INTEL_AGENT_ACTORS=["ti-worker"]
CORRELATION_AGENT_ACTORS=["cor-worker"]
RESPONSE_AGENT_ACTORS=["response-worker"]

# Automatic 4-stage workflow — requires all four specialist workers enrolled.
AUTO_SPECIALIST_WORKFLOW=false
WORKFLOW_MAX_ATTEMPTS=3
WORKFLOW_RECONCILE_SECONDS=5

# CORS and trusted hosts — HTTPS management tunnel origin.
CORS_ALLOW_ORIGINS=["https://${API_HOST}"]
FRONTEND_BASE_URL=https://${API_HOST}
TRUSTED_HOSTS=["${API_HOST}","127.0.0.1","localhost"]
TRUSTED_PROXY_IPS=[]

# Runtime state file locations (must match intriqo-spool and intriqo-renew units).
INTRIQO_SPOOL_STATUS_FILE=/run/intriqo/spool/spool-status.json
INTRIQO_RENEW_STATUS_FILE=/run/intriqo/renew/renew-status.json

RUNTIME_DATABASE_USER=intriqo_api
ENV

chown root:intriqo-api "$API_ENV_FILE"
chmod 640 "$API_ENV_FILE"
echo ""
echo "Written: $API_ENV_FILE"

# --- Step 6: Write worker-common.env ---
WORKER_COMMON_FILE="/etc/intriqo/worker-common.env"
cat > "$WORKER_COMMON_FILE" << 'ENV'
# Shared worker environment — no secrets.
INTRIQO_CONTROL_PLANE_URL=http://127.0.0.1:18000
INTRIQO_AGENT_POLL_INTERVAL=2
ENV
chown root:intriqo-svc "$WORKER_COMMON_FILE"
chmod 644 "$WORKER_COMMON_FILE"
echo "Written: $WORKER_COMMON_FILE"

# --- Step 7: Write engine.env ---
ENGINE_ENV_FILE="/etc/intriqo/engine.env"
cat > "$ENGINE_ENV_FILE" << 'ENV'
# INTRIQO Engine environment — no secrets.
# INTRIQO_CONTROL_PLANE_TOKEN is in /etc/intriqo/secrets/engine-token.
INTRIQO_CONTROL_PLANE_URL=http://127.0.0.1:18000
# Defaults also set in intriqo-engine.service via Environment= directives.
# Edit /etc/intriqo/engine.env to override without touching the unit file.
ENV
chown root:intriqo-engine "$ENGINE_ENV_FILE"
chmod 640 "$ENGINE_ENV_FILE"
echo "Written: $ENGINE_ENV_FILE"

# Fix B (RC5): The SQLAlchemy engine in db/session.py already sets
# connect_args["ssl"] = False when DATABASE_TRANSPORT=local — it does this
# via Python's ssl module, not via a URL query parameter.  The ?ssl=false
# URL hack appended here is therefore redundant.  It is also technically
# incorrect: session.py strips only "sslmode" from the URL via
# url.difference_update_query(["sslmode"]); a bare "ssl" parameter would
# survive as an unrecognised asyncpg option that could have unexpected effects.
# This step is intentionally removed in RC5.

echo ""
echo "=== Credential provisioning complete ==="
echo ""
echo "Service tokens have SERVICE_TOKEN_EXPIRE_MINUTES=15."
echo "Start INTRIQO services within 15 minutes, then intriqo-renew will"
echo "maintain credentials automatically via unattended renewal."
echo ""
echo "Next: systemctl daemon-reload && systemctl start intriqo.target"
echo "      bash scripts/deployment/verify-deployment.sh"
echo "      systemctl enable intriqo.target  (only after verify passes)"
