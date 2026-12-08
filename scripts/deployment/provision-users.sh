#!/usr/bin/env bash
# Provision dedicated Linux service accounts for INTRIQO.
# Run as root on the target server ONCE before deploying.
#
# This script is IDEMPOTENT: running it again is safe.
# It does NOT set passwords; service accounts are noninteractive (nologin).
# It does NOT create home directories with secrets inside them.
#
# Service accounts created:
#   intriqo-api      Control Plane (FastAPI / uvicorn)
#   intriqo-engine   C++ IDS engine (may need CAP_NET_RAW for live capture)
#   intriqo-inv      Investigation specialist worker
#   intriqo-ti       Threat Intelligence specialist worker
#   intriqo-cor      Correlation specialist worker
#   intriqo-res      Response specialist worker
#   intriqo-proxy    nginx reverse proxy (if nginx is managed by INTRIQO)
#
# The optional ML worker reuses intriqo-api for now (keep disabled until qualified).
# No account for PostgreSQL — use the system postgres account or existing service.
#
# Usage: sudo scripts/deployment/provision-users.sh [--dry-run]
#
set -euo pipefail

DRY_RUN=false
while (($#)); do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        *) echo "provision-users: unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

run() {
    if [[ "$DRY_RUN" == true ]]; then
        echo "DRY-RUN: $*"
    else
        "$@"
    fi
}

# Create a system account with no login shell and no home directory.
ensure_account() {
    local name=$1 comment=$2
    if id "$name" &>/dev/null; then
        echo "Account exists: $name"
    else
        echo "Creating: $name"
        run useradd \
            --system \
            --no-create-home \
            --shell /usr/sbin/nologin \
            --comment "$comment" \
            "$name"
    fi
}

# Create the shared group for log access
ensure_group() {
    local name=$1
    if getent group "$name" &>/dev/null; then
        echo "Group exists: $name"
    else
        echo "Creating group: $name"
        run groupadd --system "$name"
    fi
}

echo "=== INTRIQO service account provisioning ==="
[[ "$DRY_RUN" == true ]] && echo "(DRY-RUN mode — no changes will be made)"
echo ""

ensure_group intriqo-svc

ensure_account intriqo-api    "INTRIQO Control Plane"
ensure_account intriqo-engine "INTRIQO IDS Engine"
ensure_account intriqo-inv    "INTRIQO Investigation Worker"
ensure_account intriqo-ti     "INTRIQO Threat Intel Worker"
ensure_account intriqo-cor    "INTRIQO Correlation Worker"
ensure_account intriqo-res    "INTRIQO Response Worker"
ensure_account intriqo-proxy  "INTRIQO Reverse Proxy"
# Dedicated account for the automated backup job.
# Requires read access to /etc/intriqo/secrets/database.env and
# write access to /var/lib/intriqo/backups/ — no other privileges.
ensure_account intriqo-backup "INTRIQO Automated Backup"

# Add all INTRIQO accounts to the shared service group
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy; do
    if id "$acct" &>/dev/null; then
        if ! id -nG "$acct" | grep -qw intriqo-svc; then
            run usermod -aG intriqo-svc "$acct"
            echo "  Added $acct to intriqo-svc"
        fi
    fi
done

echo ""
echo "=== INTRIQO service accounts ==="
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy; do
    if id "$acct" &>/dev/null; then
        printf "  %-20s UID=%-6s GID=%-6s shell=%s\n" \
            "$acct" "$(id -u "$acct")" "$(id -g "$acct")" "$(getent passwd "$acct" | cut -d: -f7)"
    fi
done

echo ""
echo "Next step: scripts/deployment/create-layout.sh (creates /opt, /etc, /var directories)"
echo ""
echo "Identity-to-permission matrix:"
echo "  intriqo-api      reads /etc/intriqo/api.env, /etc/intriqo/secrets/api-signing-key"
echo "  intriqo-engine   reads /etc/intriqo/secrets/engine-token"
echo "  intriqo-inv      reads /etc/intriqo/secrets/inv-token"
echo "  intriqo-ti       reads /etc/intriqo/secrets/ti-token"
echo "  intriqo-cor      reads /etc/intriqo/secrets/cor-token"
echo "  intriqo-res      reads /etc/intriqo/secrets/res-token"
echo "  intriqo-proxy    reads /etc/intriqo/tls/ (cert + key)"
echo ""
echo "  NONE of the above receive:"
echo "    - PostgreSQL migration-owner credentials"
echo "    - Other workers' credential files"
echo "    - The JWT signing key (except intriqo-api)"
echo "    - Database credentials (except intriqo-api)"
