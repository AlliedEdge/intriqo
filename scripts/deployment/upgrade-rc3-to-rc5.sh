#!/usr/bin/env bash
# Upgrade from physically-corrected RC3 to RC5 on the Dell production target.
#
# PRECONDITIONS (all true for the Dell deployment as of 2026-12-08):
#   1. All five service identities (engine-ingester, inv-worker, ti-worker,
#      cor-worker, response-worker) already exist in the database.
#   2. Worker credential files already contain INTRIQO_AGENT_TOKEN (not
#      INTRIQO_CONTROL_PLANE_TOKEN) — corrected manually during RC3 deployment.
#   3. CA material exists at /etc/intriqo/ca-private/ (not /root/.intriqo-ca.key).
#   4. The PostgreSQL 17 Compose project is running independently of the release
#      directory, using an operator-managed override file.
#   5. Local manual corrections may exist in /etc/systemd/system/intriqo-*.service.d/
#      or /opt/intriqo/local/ — these must be inventoried and preserved.
#
# WHAT THIS SCRIPT DOES:
#   1. Inventories local overrides and reports conflicts.
#   2. Installs the new RC5 release without touching credentials or the database.
#   3. Preserves /etc/intriqo/, database volumes, spool state, and CA material.
#   4. Does NOT re-provision identities or rotate the JWT signing key.
#   5. Does NOT modify the PostgreSQL Compose project.
#   6. Saves the previous release state for rollback.
#
# WHAT THIS SCRIPT DOES NOT DO:
#   - It does not modify Kibolens.
#   - It does not change the database schema.
#   - It does not re-issue service tokens (tokens are managed by intriqo-renew).
#   - It does not enable the backup timer (must be verified first).
#
# Usage:
#   INTRIQO_VERSION=0.1.0-rc5 sudo bash scripts/deployment/upgrade-rc3-to-rc5.sh
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")"/../.. && pwd)
NEW_VERSION=${INTRIQO_VERSION:-0.1.0-rc5}
NEW_RELEASE_DIR="/opt/intriqo/releases/$NEW_VERSION"
CURRENT_LINK="/opt/intriqo/current"

echo "=== INTRIQO RC5 Upgrade ==="
echo "New release : $NEW_VERSION"
echo "Source      : $REPO_ROOT"
echo ""

# --- Step 1: Determine previous release ---
PREV_VERSION=""
PREV_RELEASE_DIR=""
if [[ -L "$CURRENT_LINK" ]]; then
    PREV_RELEASE_DIR=$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)
    PREV_VERSION=$(basename "$PREV_RELEASE_DIR" 2>/dev/null || true)
    echo "Previous release: $PREV_VERSION ($PREV_RELEASE_DIR)"
else
    echo "WARNING: $CURRENT_LINK is not a symlink — cannot determine previous release" >&2
fi

# --- Step 2: Inventory local overrides ---
echo ""
echo "── Inventorying local overrides ──"
CONFLICTS=0

# Check for systemd drop-in directories
for unit in intriqo-api intriqo-engine intriqo-renew intriqo-spool intriqo-proxy \
            "intriqo-worker@inv" "intriqo-worker@ti" "intriqo-worker@cor" "intriqo-worker@res"; do
    DROPIN_DIR="/etc/systemd/system/${unit}.service.d"
    if [[ -d "$DROPIN_DIR" ]]; then
        echo "  DROPIN  $DROPIN_DIR (preserved — not modified by this upgrade)"
        ls "$DROPIN_DIR/" 2>/dev/null | sed 's/^/           /'
    fi
done

# Check for local override directory
if [[ -d "/opt/intriqo/local" ]]; then
    echo "  LOCAL   /opt/intriqo/local/ (preserved — not modified)"
    find /opt/intriqo/local -type f 2>/dev/null | sort | sed 's/^/           /'
fi

# Check for operator-managed DB compose override
echo ""
echo "  Searching for PostgreSQL Compose override files outside release dir..."
for candidate in \
    /etc/intriqo/intriqo-postgres.yml \
    /etc/intriqo/docker-compose-db.yml \
    /opt/intriqo/intriqo-postgres.yml \
    /home/*/intriqo-postgres.yml; do
    if [[ -f "$candidate" ]]; then
        echo "  COMPOSE $candidate (preserved — not modified)"
    fi
done
echo "  (If your override is elsewhere, verify it manually)"

# Check for CA material location
echo ""
echo "── CA material ──"
if [[ -d "/etc/intriqo/ca-private" ]]; then
    echo "  CA directory: /etc/intriqo/ca-private/ (preserved)"
    ls /etc/intriqo/ca-private/ 2>/dev/null | sed 's/^/    /'
elif [[ -f "/root/.intriqo-ca.key" ]]; then
    echo "  CA key: /root/.intriqo-ca.key (RC4 runbook location — preserved)"
else
    echo "  WARNING: CA material location unknown — verify before proceeding" >&2
    CONFLICTS=$((CONFLICTS + 1))
fi

if [[ "$CONFLICTS" -gt 0 ]]; then
    echo ""
    echo "ERROR: $CONFLICTS conflict(s) found — resolve before continuing" >&2
    exit 1
fi

# --- Step 3: Pre-upgrade backup ---
echo ""
echo "── Pre-upgrade backup ──"
echo "STRONGLY RECOMMENDED: take a manual database backup before proceeding."
echo "Run: sudo systemctl start intriqo-backup.service"
echo "Verify: ls -lh /var/lib/intriqo/backups/"
echo ""
read -r -p "Has a pre-upgrade backup been taken? [yes/no] " BACKUP_CONFIRM
if [[ "$BACKUP_CONFIRM" != "yes" ]]; then
    echo "Upgrade aborted — take a backup first." >&2
    exit 1
fi

# --- Step 4: Stop services ---
echo ""
echo "── Stopping INTRIQO services ──"
systemctl stop intriqo.target 2>/dev/null || true
echo "  Services stopped (database container and credentials preserved)"

# --- Step 5: Save previous release state for rollback ---
if [[ -n "$PREV_RELEASE_DIR" && -d "$PREV_RELEASE_DIR" ]]; then
    ROLLBACK_MANIFEST="/opt/intriqo/releases/.rollback-${PREV_VERSION}.txt"
    echo ""
    echo "── Saving rollback manifest ──"
    {
        echo "previous_version=$PREV_VERSION"
        echo "previous_release_dir=$PREV_RELEASE_DIR"
        echo "upgrade_timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "new_version=$NEW_VERSION"
        echo "current_symlink_before_upgrade=$(readlink "$CURRENT_LINK" 2>/dev/null || echo none)"
        # Record installed systemd unit mtimes for rollback verification
        for unit_file in /etc/systemd/system/intriqo*.service /etc/systemd/system/intriqo*.target \
                         /etc/systemd/system/intriqo*.slice /etc/systemd/system/intriqo*.timer \
                         /etc/tmpfiles.d/intriqo.conf; do
            [[ -f "$unit_file" ]] && echo "unit_mtime=$(stat -c '%Y %n' "$unit_file")"
        done
    } > "$ROLLBACK_MANIFEST"
    echo "  Rollback manifest: $ROLLBACK_MANIFEST"
fi

# --- Step 6: Install RC5 ---
echo ""
echo "── Installing RC5 ──"
INTRIQO_VERSION="$NEW_VERSION" bash "$REPO_ROOT/scripts/deployment/install.sh"

# --- Step 7: Verify credentials are still valid (renewal supervisor will refresh) ---
echo ""
echo "── Credential check ──"
CRED_OK=true
for cred_file in \
    /etc/intriqo/secrets/engine-token \
    /etc/intriqo/secrets/inv-token \
    /etc/intriqo/secrets/ti-token \
    /etc/intriqo/secrets/cor-token \
    /etc/intriqo/secrets/res-token; do
    if [[ ! -f "$cred_file" ]]; then
        echo "  MISSING: $cred_file" >&2
        CRED_OK=false
    fi
done

if [[ "$CRED_OK" != "true" ]]; then
    echo ""
    echo "WARNING: Some credential files are missing." >&2
    echo "         Run provision-credentials.sh to re-issue credentials." >&2
    echo "         Do NOT re-provision identities — they already exist." >&2
    echo "         Use --no-provision flag if available, or run manually:" >&2
    echo "           INTRIQO_VERSION=$NEW_VERSION sudo bash scripts/deployment/provision-credentials.sh" >&2
fi

# --- Step 8: Start services ---
echo ""
echo "── Starting RC5 services ──"
systemctl daemon-reload
systemctl start intriqo.target

echo ""
echo "=== Upgrade complete ==="
echo ""
echo "Active release: $CURRENT_LINK -> $(readlink "$CURRENT_LINK")"
echo ""
echo "NEXT STEPS:"
echo "  1. Verify deployment: bash scripts/deployment/verify-deployment.sh"
echo "  2. If verify passes: systemctl enable intriqo.target"
echo "  3. Check journal for any startup warnings:"
echo "     journalctl -u intriqo-api -u intriqo-renew --since '5 minutes ago'"
echo ""
echo "ROLLBACK:"
echo "  sudo bash scripts/deployment/rollback-rc5-to-rc3.sh"
