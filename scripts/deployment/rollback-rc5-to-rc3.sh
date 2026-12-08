#!/usr/bin/env bash
# Roll back from RC5 to the previous physically-corrected RC3 release.
#
# WHAT THIS DOES:
#   1. Stops all INTRIQO services.
#   2. Restores the previous systemd unit files from /etc/systemd/system/.
#   3. Restores the previous scripts from the previous release directory.
#   4. Updates /opt/intriqo/current symlink to the previous release.
#   5. Reloads systemd.
#   6. Starts services with the previous release.
#
# WHAT THIS DOES NOT DO:
#   - It does NOT restore a database snapshot. The database is never rolled back
#     as part of a routine application rollback — schema changes are forward-only.
#   - It does NOT touch /etc/intriqo/ credentials, signing keys, or CA material.
#   - It does NOT modify the PostgreSQL Compose project.
#   - It does NOT modify Kibolens.
#
# If the RC5 schema migration is incompatible with RC3 code, restore the most
# recent database backup MANUALLY using scripts/deployment/restore-database.sh
# BEFORE running this script. Consult the DBA before any schema restoration.
#
# Usage:
#   sudo bash scripts/deployment/rollback-rc5-to-rc3.sh
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

CURRENT_LINK="/opt/intriqo/current"
RELEASES_DIR="/opt/intriqo/releases"

echo "=== INTRIQO Rollback ==="
echo ""

# --- Find the rollback manifest ---
MANIFEST=$(ls -t "$RELEASES_DIR"/.rollback-*.txt 2>/dev/null | head -1 || true)
if [[ -z "$MANIFEST" ]]; then
    echo "ERROR: no rollback manifest found in $RELEASES_DIR" >&2
    echo "       Cannot determine previous release safely." >&2
    echo "       If you know the previous version, run:" >&2
    echo "         sudo ln -sfn $RELEASES_DIR/<version> $CURRENT_LINK" >&2
    echo "         sudo systemctl daemon-reload && sudo systemctl start intriqo.target" >&2
    exit 1
fi

echo "Using rollback manifest: $MANIFEST"

PREV_VERSION=$(grep "^previous_version=" "$MANIFEST" | cut -d= -f2-)
PREV_RELEASE_DIR=$(grep "^previous_release_dir=" "$MANIFEST" | cut -d= -f2-)

[[ -n "$PREV_VERSION" ]] || { echo "ERROR: previous_version missing from manifest" >&2; exit 1; }
[[ -d "$PREV_RELEASE_DIR" ]] || {
    echo "ERROR: previous release directory not found: $PREV_RELEASE_DIR" >&2
    exit 1
}

echo "Rolling back from: $(basename "$(readlink "$CURRENT_LINK" 2>/dev/null || echo unknown)")"
echo "Rolling back to  : $PREV_VERSION ($PREV_RELEASE_DIR)"
echo ""

# --- Stop RC5 services ---
echo "── Stopping RC5 services ──"
systemctl stop intriqo.target 2>/dev/null || true
echo "  Services stopped"

# --- Restore systemd units from the previous release ---
echo ""
echo "── Restoring systemd units from $PREV_VERSION ──"
SYSTEMD_DIR=/etc/systemd/system

UNITS_RESTORED=0
for unit_src in \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo.slice" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo.target" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-api.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-engine.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-worker@.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-proxy.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-renew.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-spool.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-backup.service" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-backup.timer" \
    "$PREV_RELEASE_DIR/infrastructure/systemd/intriqo-tmpfiles.conf"; do
    if [[ -f "$unit_src" ]]; then
        unit_name=$(basename "$unit_src")
        if [[ "$unit_name" == "intriqo-tmpfiles.conf" ]]; then
            install -m 0644 "$unit_src" /etc/tmpfiles.d/intriqo.conf
            echo "  Restored: /etc/tmpfiles.d/intriqo.conf"
        else
            install -m 0644 "$unit_src" "$SYSTEMD_DIR/$unit_name"
            echo "  Restored: $unit_name"
        fi
        UNITS_RESTORED=$((UNITS_RESTORED + 1))
    else
        echo "  SKIP (not in $PREV_VERSION): $(basename "$unit_src")"
    fi
done
echo "  $UNITS_RESTORED unit files restored"

# --- Restore systemd drop-in warning ---
echo ""
echo "NOTE: Operator drop-in directories (/etc/systemd/system/intriqo-*.service.d/)"
echo "      are NOT touched by this rollback. If RC5 drop-ins conflict with RC3"
echo "      unit files, review and remove them manually before starting services."

# --- Update symlink ---
echo ""
echo "── Updating active release symlink ──"
ln -sfn "$PREV_RELEASE_DIR" "$CURRENT_LINK"
echo "  $CURRENT_LINK -> $PREV_RELEASE_DIR"

# --- Reload systemd ---
systemctl daemon-reload
echo "  systemd daemon reloaded"

# --- Re-apply tmpfiles.d ---
systemd-tmpfiles --create /etc/tmpfiles.d/intriqo.conf 2>/dev/null || true

# --- Start previous release services ---
echo ""
echo "── Starting $PREV_VERSION services ──"
systemctl start intriqo.target

echo ""
echo "=== Rollback complete ==="
echo ""
echo "Active release: $CURRENT_LINK -> $(readlink "$CURRENT_LINK")"
echo ""
echo "VERIFY:"
echo "  bash /opt/intriqo/releases/$PREV_VERSION/scripts/deployment/verify-deployment.sh"
echo ""
echo "IMPORTANT: The database schema has NOT been changed."
echo "  - If $PREV_VERSION code is incompatible with the current migration head (0011),"
echo "    the application may malfunction."
echo "  - In that case, restore from a pre-upgrade database backup MANUALLY."
echo "  - See scripts/deployment/restore-database.sh"
echo ""
echo "CREDENTIALS: intriqo-renew will refresh credentials automatically."
echo "  Tokens issued before the rollback remain valid until expiry (~15 min)."
