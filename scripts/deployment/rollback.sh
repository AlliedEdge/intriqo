#!/usr/bin/env bash
# Roll back INTRIQO to the previous installed release.
# This only changes the active release symlink and restarts services.
# It does NOT touch persistent data, database schema, or credentials.
#
# Rollback is only safe when:
#   - The previous release has compatible migration 0001-0011 schema.
#   - No forward-only migration has been applied to the database.
#   - New credentials have NOT been issued for a schema-breaking change.
#
# NEVER downgrade Alembic migrations automatically.
# If the rollback target requires a different migration head, stop and
# resolve the schema manually before attempting rollback.
#
# Usage: sudo scripts/deployment/rollback.sh [--to VERSION]
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

TARGET_VERSION=""
while (($#)); do
    case "$1" in
        --to) TARGET_VERSION=$2; shift 2 ;;
        *) echo "rollback: unknown option: $1" >&2; exit 2 ;;
    esac
done

CURRENT_LINK="/opt/intriqo/current"
RELEASES_DIR="/opt/intriqo/releases"

if [[ ! -L "$CURRENT_LINK" ]]; then
    echo "ERROR: $CURRENT_LINK is not a symlink; cannot determine current release." >&2
    exit 1
fi

CURRENT_VERSION=$(readlink "$CURRENT_LINK" | xargs basename)
echo "Current release: $CURRENT_VERSION"

if [[ -z "$TARGET_VERSION" ]]; then
    # Find the previous release (sorted, take the one before current)
    mapfile -t AVAILABLE < <(ls -d "$RELEASES_DIR"/*/ 2>/dev/null | xargs -n1 basename | sort)
    PREV=""
    for v in "${AVAILABLE[@]}"; do
        [[ "$v" == "$CURRENT_VERSION" ]] && break
        PREV="$v"
    done
    if [[ -z "$PREV" ]]; then
        echo "ERROR: No previous release found in $RELEASES_DIR" >&2
        ls "$RELEASES_DIR" >&2
        exit 1
    fi
    TARGET_VERSION="$PREV"
fi

TARGET_DIR="$RELEASES_DIR/$TARGET_VERSION"
if [[ ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: Release directory not found: $TARGET_DIR" >&2
    exit 1
fi

echo "Target release : $TARGET_VERSION"
echo ""
echo "WARNING: This will restart all INTRIQO services."
echo "         Persistent data (database, credentials) will NOT be changed."
echo "         Service tokens will NOT be re-issued; if they expired, re-run provision-credentials.sh."
echo ""
read -rp "Confirm rollback to $TARGET_VERSION? [yes/NO] " CONFIRM
[[ "$CONFIRM" == "yes" ]] || { echo "Rollback cancelled."; exit 0; }

echo ""
echo "Stopping services..."
systemctl stop intriqo.target 2>/dev/null || true
sleep 2

echo "Switching to release $TARGET_VERSION..."
ln -sfn "$TARGET_DIR" "$CURRENT_LINK"
echo "  $CURRENT_LINK -> $TARGET_DIR"

systemctl daemon-reload
echo ""
echo "Starting services..."
systemctl start intriqo.target

echo ""
echo "=== Rollback complete ==="
echo "Active release: $(readlink "$CURRENT_LINK")"
echo ""
echo "If service tokens expired during the rollback, run:"
echo "  sudo scripts/deployment/provision-credentials.sh"
echo "  sudo systemctl restart intriqo.target"
