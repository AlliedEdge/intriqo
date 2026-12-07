#!/usr/bin/env bash
# Provision INTRIQO application credentials using identity-admin.py.
# Run as root on the target server after the layout has been created.
#
# What this script does:
#   1. Generates a JWT signing key (if not already present).
#   2. Provisions database application accounts in PostgreSQL.
#   3. Provisions Linux application accounts (api, engine, 4 workers).
#   4. Issues short-lived service tokens into mode-0600 credential files.
#   5. Creates the api.env and worker-common.env configuration files.
#
# It does NOT:
#   - Print any secret value to stdout or the journal.
#   - Accept secrets as command-line arguments.
#   - Renew expired tokens automatically (Phase 8.4).
#   - Provision human accounts — use identity-admin.py manually for those.
#
# AFTER RUNNING THIS SCRIPT:
#   - Tokens expire per SERVICE_TOKEN_EXPIRE_MINUTES (default 15 minutes).
#   - You must start services QUICKLY after provisioning, or re-run this
#     script before each deployment until Phase 8.4 implements renewal.
#   - For testing, set SERVICE_TOKEN_EXPIRE_MINUTES=60 in api.env temporarily.
#
# Usage:
#   sudo INTRIQO_VERSION=0.1.0 \
#        INTRIQO_API_HOST=soc.internal.example \
#        INTRIQO_DB_OWNER_URL="postgresql://intriqo_owner:...@127.0.0.1/intriqo" \
#        INTRIQO_DB_API_URL="postgresql+asyncpg://intriqo_api:...@127.0.0.1/intriqo" \
#        scripts/deployment/provision-credentials.sh
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")"/../.. && pwd)
VERSION=${INTRIQO_VERSION:-0.1.0}
RELEASE_DIR="/opt/intriqo/releases/$VERSION"
VENV="$RELEASE_DIR/venvs/control-plane"
PYTHON="$VENV/bin/python"
IDENTITY_ADMIN="$REPO_ROOT/scripts/identity-admin.py"
SECRETS_DIR="/etc/intriqo/secrets"

API_HOST=${INTRIQO_API_HOST:-soc.internal.example}
DB_API_URL=${INTRIQO_DB_API_URL:-}
DB_OWNER_URL=${INTRIQO_DB_OWNER_URL:-}
JWT_ISSUER=${JWT_ISSUER:-intriqo-control-plane}
JWT_AUDIENCE=${JWT_AUDIENCE:-intriqo-api}

echo "=== INTRIQO credential provisioning ==="
echo "Release : $VERSION ($RELEASE_DIR)"
echo "API host: $API_HOST"
echo ""

# Validate environment
[[ -x "$PYTHON" ]] || { echo "ERROR: Python not found at $PYTHON. Install venv first." >&2; exit 1; }
[[ -f "$IDENTITY_ADMIN" ]] || { echo "ERROR: identity-admin.py not found at $IDENTITY_ADMIN" >&2; exit 1; }
[[ -n "$DB_API_URL" ]] || { echo "ERROR: INTRIQO_DB_API_URL is required" >&2; exit 1; }

# --- Step 1: Generate JWT signing key ---
SIGNING_KEY_FILE="$SECRETS_DIR/api-signing-key"
if [[ ! -f "$SIGNING_KEY_FILE" ]]; then
    echo "Generating JWT signing key..."
    # Generate key WITHOUT printing it; write directly to file at mode 0600
    TMPKEY=$(mktemp)
    trap 'rm -f "$TMPKEY"' EXIT
    chmod 600 "$TMPKEY"
    # Use Python for cryptographic generation (not shell random sources)
    "$PYTHON" -c "
import secrets, os, sys
key = secrets.token_urlsafe(48)
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
    f.write('JWT_SECRET_KEY=' + key + '\n')
" "$TMPKEY"
    # Atomic move to final location
    install -o root -g intriqo-api -m 0640 "$TMPKEY" "$SIGNING_KEY_FILE"
    echo "  Signing key written: $SIGNING_KEY_FILE (readable by intriqo-api only)"
else
    echo "  Signing key already exists: $SIGNING_KEY_FILE"
fi

# --- Step 2: Write database URL credential file ---
DATABASE_ENV_FILE="$SECRETS_DIR/database.env"
if [[ ! -f "$DATABASE_ENV_FILE" ]]; then
    echo "Writing database credential..."
    TMPDB=$(mktemp)
    trap 'rm -f "$TMPDB" "$TMPKEY" 2>/dev/null' EXIT
    chmod 600 "$TMPDB"
    printf 'DATABASE_URL=%s\nRUNTIME_DATABASE_USER=%s\n' \
        "$DB_API_URL" \
        "$(echo "$DB_API_URL" | sed -n 's|.*://\([^:@]*\).*|\1|p')" > "$TMPDB"
    install -o root -g intriqo-api -m 0640 "$TMPDB" "$DATABASE_ENV_FILE"
    echo "  Database env written: $DATABASE_ENV_FILE"
else
    echo "  Database env already exists: $DATABASE_ENV_FILE"
fi

# --- Step 3: Provision application accounts via identity-admin.py ---
# identity-admin.py uses DATABASE_URL and JWT_SECRET_KEY from its environment.
# Source the credential files into a temporary subshell; never export to this PID's env.

run_identity_admin() {
    local action=$1; shift
    # Source credentials into a minimal clean environment for identity-admin.py
    env -i \
        PATH="/usr/bin:/bin" \
        HOME=/root \
        JWT_ISSUER="$JWT_ISSUER" \
        JWT_AUDIENCE="$JWT_AUDIENCE" \
        APP_ENV=production \
        DATABASE_TRANSPORT=local \
        "$(cat "$SIGNING_KEY_FILE")" \
        "$(grep '^DATABASE_URL=' "$DATABASE_ENV_FILE")" \
        "$(grep '^RUNTIME_DATABASE_USER=' "$DATABASE_ENV_FILE")" \
        "$PYTHON" "$IDENTITY_ADMIN" "$action" "$@"
}

echo ""
echo "Provisioning application accounts..."

# Engine ingester
run_identity_admin provision \
    --subject engine-ingester \
    --role AGENT \
    --email engine-ingester@service.invalid \
    2>&1 | grep -v "password\|secret\|key" || true

# Four specialist workers
for subject in inv-worker ti-worker cor-worker response-worker; do
    run_identity_admin provision \
        --subject "$subject" \
        --role AGENT \
        --email "$subject@service.invalid" \
        2>&1 | grep -v "password\|secret\|key" || true
done

# --- Step 4: Issue tokens into credential files ---
echo ""
echo "Issuing service tokens..."

issue_token() {
    local subject=$1 credential_file=$2 owner=$3
    echo "  Issuing token for $subject → $credential_file"
    # Tokens expire (default 15 min); this output goes directly to a file
    # at mode 0600 via identity-admin.py's O_EXCL file creation.
    # Remove old file first if it exists (re-issuance).
    rm -f "$credential_file"
    local tmp_out
    tmp_out=$(mktemp)
    chmod 600 "$tmp_out"
    env -i \
        PATH="/usr/bin:/bin" \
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
            --output "$tmp_out" \
        2>&1 | grep -v "password\|secret\|key" || true
    # Read the raw token and wrap it as a KEY=VALUE line
    local raw_token
    raw_token=$(cat "$tmp_out")
    rm -f "$tmp_out"
    local tmpfile
    tmpfile=$(mktemp)
    chmod 600 "$tmpfile"
    printf 'INTRIQO_CONTROL_PLANE_TOKEN=%s\n' "$raw_token" > "$tmpfile"
    install -o root -g "$owner" -m 0640 "$tmpfile" "$credential_file"
    rm -f "$tmpfile"
}

issue_token engine-ingester "$SECRETS_DIR/engine-token" intriqo-engine
issue_token inv-worker       "$SECRETS_DIR/inv-token"    intriqo-inv
issue_token ti-worker        "$SECRETS_DIR/ti-token"     intriqo-ti
issue_token cor-worker       "$SECRETS_DIR/cor-token"    intriqo-cor
issue_token response-worker  "$SECRETS_DIR/res-token"    intriqo-res

# --- Step 5: Write api.env ---
API_ENV_FILE="/etc/intriqo/api.env"
cat > "$API_ENV_FILE" << ENV
# INTRIQO Control Plane — non-secret environment.
# Secrets (JWT_SECRET_KEY, DATABASE_URL) are in /etc/intriqo/secrets/.
# Regenerated by provision-credentials.sh. Edit manually after first deployment.

APP_ENV=production
DEBUG=false
PUBLIC_REGISTRATION=false
POLICY_EVALUATE_ON_SUBMISSION=true
DATABASE_TRANSPORT=local

JWT_ALGORITHM=HS256
JWT_ISSUER=${JWT_ISSUER}
JWT_AUDIENCE=${JWT_AUDIENCE}
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30
SERVICE_TOKEN_EXPIRE_MINUTES=15

# Enrolled subjects — must match provisioned identities
EVENT_INGESTION_ACTORS=["engine-ingester"]
TRUSTED_EVENT_INGESTION_ACTORS=["engine-ingester"]
INVESTIGATION_AGENT_ACTORS=["inv-worker"]
THREAT_INTEL_AGENT_ACTORS=["ti-worker"]
CORRELATION_AGENT_ACTORS=["cor-worker"]
RESPONSE_AGENT_ACTORS=["response-worker"]

# Automatic 4-stage workflow — set to true to enable
AUTO_SPECIALIST_WORKFLOW=false
WORKFLOW_MAX_ATTEMPTS=3
WORKFLOW_RECONCILE_SECONDS=5

# Frontend origin (must match your HTTPS management origin exactly)
CORS_ALLOW_ORIGINS=["https://${API_HOST}"]
FRONTEND_BASE_URL=https://${API_HOST}
TRUSTED_HOSTS=["${API_HOST}","127.0.0.1","localhost"]
TRUSTED_PROXY_IPS=[]

# LLM disabled
# INTRIQO_LLM_CONFIG=

# Runtime state file locations (must match intriqo-spool and intriqo-renew service units)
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
cat > "$WORKER_COMMON_FILE" << ENV
# Shared worker environment — no secrets.
INTRIQO_CONTROL_PLANE_URL=http://127.0.0.1:18000
INTRIQO_AGENT_POLL_INTERVAL=2
ENV
chown root:intriqo-svc "$WORKER_COMMON_FILE"
chmod 644 "$WORKER_COMMON_FILE"
echo "Written: $WORKER_COMMON_FILE"

# --- Step 7: Write engine.env ---
ENGINE_ENV_FILE="/etc/intriqo/engine.env"
cat > "$ENGINE_ENV_FILE" << ENV
# INTRIQO Engine environment — no secrets.
# INTRIQO_CONTROL_PLANE_TOKEN is in /etc/intriqo/secrets/engine-token.
INTRIQO_CONTROL_PLANE_URL=http://127.0.0.1:18000
INTRIQO_ENGINE_LOG_LEVEL=info
# Default: synthetic mode (safe, no capture privilege needed)
# To enable live capture:
#   1. Set INTRIQO_ENGINE_MODE=interface
#   2. Set INTRIQO_ENGINE_SOURCE=<interface>
#   3. Add AmbientCapabilities=CAP_NET_RAW to intriqo-engine.service
#   4. Run: systemctl daemon-reload && systemctl restart intriqo-engine
#   5. Confirm the interface and traffic scope with the network operator.
INTRIQO_ENGINE_MODE=synthetic
INTRIQO_ENGINE_SYNTHETIC_PACKETS=10
ENV
chown root:intriqo-engine "$ENGINE_ENV_FILE"
chmod 640 "$ENGINE_ENV_FILE"
echo "Written: $ENGINE_ENV_FILE"

echo ""
echo "=== Credential provisioning complete ==="
echo ""
echo "WARNING: Service tokens expire in SERVICE_TOKEN_EXPIRE_MINUTES (default 15)."
echo "         Start INTRIQO services immediately, OR"
echo "         increase SERVICE_TOKEN_EXPIRE_MINUTES in api.env for initial staging."
echo ""
echo "         Phase 8.4 will implement unattended token renewal."
echo ""
echo "Next: systemctl daemon-reload"
echo "      systemctl enable --now intriqo.target"
