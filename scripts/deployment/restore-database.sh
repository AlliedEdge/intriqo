#!/usr/bin/env bash
# Restore an INTRIQO database backup into an isolated target database.
# NEVER restore over an existing database with live incident data.
# This script requires a pre-created empty target database.
#
# Usage:
#   PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres \
#     scripts/deployment/restore-database.sh \
#     --backup-file /var/lib/intriqo/backups/intriqo-backup-20261206-030000Z.pgdump \
#     --target-db intriqo_restore_test \
#     --target-owner intriqo_owner
#
set -euo pipefail

BACKUP_FILE=""
TARGET_DB=""
TARGET_OWNER=""

while (($#)); do
    case "$1" in
        --backup-file) BACKUP_FILE=$2; shift 2 ;;
        --target-db)   TARGET_DB=$2;   shift 2 ;;
        --target-owner) TARGET_OWNER=$2; shift 2 ;;
        *) echo "restore-database: unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ -n "$BACKUP_FILE" ]] || { echo "ERROR: --backup-file is required" >&2; exit 1; }
[[ -n "$TARGET_DB" ]]   || { echo "ERROR: --target-db is required" >&2; exit 1; }
[[ -f "$BACKUP_FILE" ]] || { echo "ERROR: backup file not found: $BACKUP_FILE" >&2; exit 1; }

PSQL_ARGS=()
[[ -n "${PGHOST:-}" ]] && PSQL_ARGS+=(-h "$PGHOST")
[[ -n "${PGPORT:-}" ]] && PSQL_ARGS+=(-p "$PGPORT")
[[ -n "${PGUSER:-}" ]] && PSQL_ARGS+=(-U "$PGUSER")

echo "=== INTRIQO database restore ==="
echo "Backup file : $BACKUP_FILE"
echo "Target DB   : $TARGET_DB"
echo "Target owner: ${TARGET_OWNER:-<no reassignment>}"
echo ""

# Refuse to overwrite an existing database
if psql "${PSQL_ARGS[@]}" -tAc "SELECT 1 FROM pg_database WHERE datname='$TARGET_DB'" postgres | grep -q 1; then
    echo "ERROR: Target database '$TARGET_DB' already exists." >&2
    echo "       Restoration refused. Create an empty target database first:" >&2
    echo "       CREATE DATABASE $TARGET_DB;" >&2
    exit 1
fi

# Create the target database
psql "${PSQL_ARGS[@]}" postgres -c "CREATE DATABASE $TARGET_DB;"

# Restore with --no-owner --role if specified
RESTORE_ARGS=(--no-owner --no-privileges --verbose --dbname "$TARGET_DB")
[[ -n "${PGHOST:-}" ]] && RESTORE_ARGS+=(-h "$PGHOST")
[[ -n "${PGPORT:-}" ]] && RESTORE_ARGS+=(-p "$PGPORT")
[[ -n "${PGUSER:-}" ]] && RESTORE_ARGS+=(-U "$PGUSER")
[[ -n "$TARGET_OWNER" ]] && RESTORE_ARGS+=(--role "$TARGET_OWNER")

pg_restore "${RESTORE_ARGS[@]}" "$BACKUP_FILE"

echo ""
echo "=== Restore complete ==="
echo "Target database: $TARGET_DB"
echo ""
echo "Post-restore steps:"
echo "  1. Verify row counts: SELECT count(*) FROM incidents, audit_logs, security_events;"
echo "  2. Run alembic upgrade head with owner credentials to confirm migration head."
echo "  3. Apply runtime-role.sql grants for the restored database."
echo "  4. Test application connectivity before using for production."
echo "  5. Drop $TARGET_DB when testing is complete."
