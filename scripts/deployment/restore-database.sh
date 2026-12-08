#!/usr/bin/env bash
# Restore an INTRIQO database backup into an isolated target database.
#
# SAFETY RULES:
#   - NEVER restore over an existing database with live incident data.
#   - The target database must be freshly created and empty.
#   - This script creates the target database if it does not exist.
#   - pg_restore runs with --exit-on-error; any restore failure aborts.
#   - After restore, ownership, DML grants, and security triggers must be
#     reapplied manually (see POST-RESTORE STEPS below).
#
# USAGE:
#   PGHOST=127.0.0.1 PGPORT=15432 PGUSER=postgres \
#     PGPASSWORD=<superuser-password> \
#     scripts/deployment/restore-database.sh \
#     --backup-file /var/lib/intriqo/backups/intriqo-backup-20261208-030000Z.pgdump \
#     --target-db intriqo_restore_test \
#     --owner-user intriqo_owner \
#     --owner-password <intriqo_owner-password>
#
# POST-RESTORE STEPS (manual):
#   1. Verify row counts:
#        psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo_restore_test \
#          -c "SELECT count(*) FROM incidents, audit_logs, security_events;"
#   2. Verify migration head:
#        psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo_restore_test \
#          -c "SELECT version_num FROM alembic_version;"
#      Expected: 0011
#   3. Reapply runtime grants (required — pg_restore --no-privileges strips them):
#        PGPASSWORD=<owner-pw> psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo_restore_test \
#          < infrastructure/postgres/runtime-role.sql
#   4. Verify security triggers were restored (they come from migration 0008):
#        PGPASSWORD=<owner-pw> psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo_restore_test \
#          -c "SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema='public';"
#      Expected: at least audit_logs_no_mutation, policy_decisions_immutable,
#               security_policy_versions_immutable, policy_review_guard,
#               policy_review_no_delete, policy_approvals_no_delete
#   5. Test API connectivity against the restored database before using in production.
#   6. Drop the restore database when verification is complete.
#
set -euo pipefail

BACKUP_FILE=""
TARGET_DB=""
OWNER_USER=""
OWNER_PASSWORD=""

while (($#)); do
    case "$1" in
        --backup-file)    BACKUP_FILE=$2;    shift 2 ;;
        --target-db)      TARGET_DB=$2;      shift 2 ;;
        --owner-user)     OWNER_USER=$2;     shift 2 ;;
        --owner-password) OWNER_PASSWORD=$2; shift 2 ;;
        *) echo "restore-database: unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ -n "$BACKUP_FILE" ]]    || { echo "ERROR: --backup-file is required" >&2; exit 1; }
[[ -n "$TARGET_DB" ]]      || { echo "ERROR: --target-db is required" >&2; exit 1; }
[[ -n "$OWNER_USER" ]]     || { echo "ERROR: --owner-user is required" >&2; exit 1; }
[[ -n "$OWNER_PASSWORD" ]] || { echo "ERROR: --owner-password is required" >&2; exit 1; }
[[ -f "$BACKUP_FILE" ]]    || { echo "ERROR: backup file not found: $BACKUP_FILE" >&2; exit 1; }

# Validate backup file integrity before starting
echo "=== INTRIQO database restore ==="
echo "Backup file : $BACKUP_FILE"
echo "Target DB   : $TARGET_DB (new, must not already exist)"
echo "Owner user  : $OWNER_USER"
echo ""

# Validate backup file is not corrupt (pg_restore --list reads the TOC only)
echo "Validating backup file (TOC read)..."
PGPASSWORD="$OWNER_PASSWORD" \
pg_restore --list "$BACKUP_FILE" > /dev/null 2>&1 || {
    echo "ERROR: backup file is corrupt or unreadable by pg_restore" >&2
    exit 1
}
echo "  Backup file: OK"

# Connection args for the superuser (creates the target database)
SU_ARGS=()
[[ -n "${PGHOST:-}" ]] && SU_ARGS+=(-h "$PGHOST")
[[ -n "${PGPORT:-}" ]] && SU_ARGS+=(-p "$PGPORT")
[[ -n "${PGUSER:-}" ]] && SU_ARGS+=(-U "$PGUSER")

# Refuse to overwrite an existing database
EXISTING=$(PGPASSWORD="${PGPASSWORD:-}" \
    psql "${SU_ARGS[@]}" -tAc \
    "SELECT 1 FROM pg_database WHERE datname='$TARGET_DB'" postgres 2>/dev/null \
    || echo "")
if [[ "$EXISTING" == "1" ]]; then
    echo "ERROR: Target database '$TARGET_DB' already exists." >&2
    echo "       Restoration refused. Drop it first or choose a different target." >&2
    exit 1
fi

# Create the target database, owned by owner-user so grants work correctly
echo "Creating target database: $TARGET_DB (owned by $OWNER_USER)..."
PGPASSWORD="${PGPASSWORD:-}" \
    psql "${SU_ARGS[@]}" postgres \
    -c "CREATE DATABASE $TARGET_DB OWNER $OWNER_USER;"

# Restore with --exit-on-error so a partial restore is never silently accepted
echo "Restoring backup..."
OWNER_ARGS=()
[[ -n "${PGHOST:-}" ]] && OWNER_ARGS+=(-h "$PGHOST")
[[ -n "${PGPORT:-}" ]] && OWNER_ARGS+=(-p "$PGPORT")
OWNER_ARGS+=(-U "$OWNER_USER")

PGPASSWORD="$OWNER_PASSWORD" \
pg_restore \
    "${OWNER_ARGS[@]}" \
    --dbname "$TARGET_DB" \
    --no-owner \
    --no-privileges \
    --exit-on-error \
    "$BACKUP_FILE"

unset OWNER_PASSWORD

echo ""
echo "=== Restore complete ==="
echo ""
echo "POST-RESTORE STEPS (required before using this database):"
echo ""
echo "1. Verify row counts:"
echo "   psql -h ${PGHOST:-127.0.0.1} -p ${PGPORT:-15432} -U $OWNER_USER $TARGET_DB \\"
echo "     -c \"SELECT count(*) FROM incidents;\""
echo ""
echo "2. Verify migration head = 0011:"
echo "   psql -h ${PGHOST:-127.0.0.1} -p ${PGPORT:-15432} -U $OWNER_USER $TARGET_DB \\"
echo "     -c \"SELECT version_num FROM alembic_version;\""
echo ""
echo "3. Reapply runtime grants (pg_restore --no-privileges strips them):"
echo "   PGPASSWORD=<owner-pw> psql -h ${PGHOST:-127.0.0.1} -p ${PGPORT:-15432} \\"
echo "     -U $OWNER_USER $TARGET_DB \\"
echo "     < infrastructure/postgres/runtime-role.sql"
echo ""
echo "4. Verify 6 security triggers are present:"
echo "   psql -h ${PGHOST:-127.0.0.1} -p ${PGPORT:-15432} -U $OWNER_USER $TARGET_DB \\"
echo "     -c \"SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema='public';\""
echo ""
echo "5. Test API connectivity, then drop this database when done:"
echo "   psql -h ${PGHOST:-127.0.0.1} -p ${PGPORT:-15432} postgres \\"
echo "     -c \"DROP DATABASE $TARGET_DB;\""
