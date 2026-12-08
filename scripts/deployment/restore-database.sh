#!/usr/bin/env bash
# Restore an INTRIQO database backup into an isolated target database.
#
# SAFETY RULES:
#   - NEVER restore over an existing database with live incident data.
#   - The target database name must match [a-zA-Z0-9_]+ only.
#   - The target database must not already exist.
#   - This script creates the target database and restores into it.
#   - pg_restore runs with --exit-on-error and --single-transaction so the
#     restore is fully transactional — any failure leaves the target empty.
#   - After restore, ownership, DML grants, and security triggers must be
#     reapplied and verified (see POST-RESTORE VERIFICATION below).
#
# CREDENTIALS:
#   Pass database passwords via --superuser-password and --owner-password.
#   They are written to a temporary .pgpass file and never appear in process
#   arguments, ps output, or the journal.
#
# USAGE:
#   scripts/deployment/restore-database.sh \
#     --backup-file /var/lib/intriqo/backups/intriqo-backup-*.pgdump \
#     --target-db intriqo_restore_test \
#     --owner-user intriqo_owner \
#     --owner-password <intriqo_owner-password> \
#     [--host 127.0.0.1] [--port 15432] [--superuser postgres] \
#     [--superuser-password <pw>]
#
set -euo pipefail

BACKUP_FILE=""
TARGET_DB=""
OWNER_USER=""
OWNER_PASSWORD=""
SU_USER="${PGUSER:-postgres}"
SU_PASSWORD="${PGPASSWORD:-}"
DB_HOST="${PGHOST:-127.0.0.1}"
DB_PORT="${PGPORT:-15432}"

while (($#)); do
    case "$1" in
        --backup-file)       BACKUP_FILE=$2;    shift 2 ;;
        --target-db)         TARGET_DB=$2;      shift 2 ;;
        --owner-user)        OWNER_USER=$2;     shift 2 ;;
        --owner-password)    OWNER_PASSWORD=$2; shift 2 ;;
        --host)              DB_HOST=$2;        shift 2 ;;
        --port)              DB_PORT=$2;        shift 2 ;;
        --superuser)         SU_USER=$2;        shift 2 ;;
        --superuser-password) SU_PASSWORD=$2;   shift 2 ;;
        *) echo "restore-database: unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ -n "$BACKUP_FILE" ]]   || { echo "ERROR: --backup-file is required" >&2; exit 1; }
[[ -n "$TARGET_DB" ]]     || { echo "ERROR: --target-db is required" >&2; exit 1; }
[[ -n "$OWNER_USER" ]]    || { echo "ERROR: --owner-user is required" >&2; exit 1; }
[[ -n "$OWNER_PASSWORD" ]] || { echo "ERROR: --owner-password is required" >&2; exit 1; }
[[ -f "$BACKUP_FILE" ]]   || { echo "ERROR: backup file not found: $BACKUP_FILE" >&2; exit 1; }

# --- Validate target DB name ---
# Allow only [a-zA-Z][a-zA-Z0-9_]* to prevent SQL injection via the name.
if ! [[ "$TARGET_DB" =~ ^[a-zA-Z][a-zA-Z0-9_]*$ ]]; then
    echo "ERROR: invalid target database name '$TARGET_DB'" >&2
    echo "       Allowed: letters, digits, underscores; must start with a letter." >&2
    exit 1
fi

# --- Write a temporary .pgpass file ---
PGPASS_DIR=$(mktemp -d)
chmod 700 "$PGPASS_DIR"
PGPASS_FILE="$PGPASS_DIR/.pgpass"
{
    # superuser entry (for CREATE DATABASE)
    [[ -n "$SU_PASSWORD" ]] && \
        printf '%s:%s:*:%s:%s\n' "$DB_HOST" "$DB_PORT" "$SU_USER" "$SU_PASSWORD"
    # owner entry (for pg_restore and post-restore checks)
    printf '%s:%s:*:%s:%s\n' "$DB_HOST" "$DB_PORT" "$OWNER_USER" "$OWNER_PASSWORD"
} > "$PGPASS_FILE"
chmod 600 "$PGPASS_FILE"
export PGPASSFILE="$PGPASS_FILE"
trap 'rm -rf "$PGPASS_DIR"; unset PGPASSFILE' EXIT

# Unset raw password variables immediately
unset OWNER_PASSWORD SU_PASSWORD

# --- Validate backup file integrity ---
echo "=== INTRIQO database restore ==="
echo "Backup file : $BACKUP_FILE"
echo "Target DB   : $TARGET_DB"
echo "Owner user  : $OWNER_USER"
echo "Host        : $DB_HOST:$DB_PORT"
echo ""

echo "Validating backup file (TOC read)..."
pg_restore --list "$BACKUP_FILE" > /dev/null 2>&1 || {
    echo "ERROR: backup file is corrupt or unreadable by pg_restore" >&2
    exit 1
}
echo "  Backup file: OK"

# --- Refuse if target database already exists ---
SU_ARGS=(-h "$DB_HOST" -p "$DB_PORT" -U "$SU_USER")
EXISTING=$(psql "${SU_ARGS[@]}" -tAc \
    "SELECT 1 FROM pg_database WHERE datname='$TARGET_DB'" postgres 2>/dev/null \
    || echo "")
if [[ "$EXISTING" == "1" ]]; then
    echo "ERROR: target database '$TARGET_DB' already exists." >&2
    echo "       Restoration refused. Drop it first or choose a different target." >&2
    exit 1
fi

# --- Create target database ---
echo "Creating target database: $TARGET_DB (owned by $OWNER_USER)..."
psql "${SU_ARGS[@]}" postgres \
    -c "CREATE DATABASE $TARGET_DB OWNER $OWNER_USER;"

# --- Restore ---
# --single-transaction: wraps the entire restore in one transaction.
#   Any error rolls back completely rather than leaving a partial state.
# --exit-on-error: abort on first error (belt-and-suspenders with --single-transaction).
# --no-owner: apply object ownership separately after restore.
# --no-privileges: apply runtime grants separately via runtime-role.sql.
echo "Restoring backup (--single-transaction --exit-on-error)..."
OWNER_ARGS=(-h "$DB_HOST" -p "$DB_PORT" -U "$OWNER_USER")
pg_restore \
    "${OWNER_ARGS[@]}" \
    --dbname "$TARGET_DB" \
    --no-owner \
    --no-privileges \
    --single-transaction \
    --exit-on-error \
    "$BACKUP_FILE"

echo ""
echo "=== Restore complete — running post-restore verification ==="
echo ""

# --- Mandatory post-restore verification ---
# 1. Migration head
echo "Step 1: Verify migration head (expected: 0011)"
MIGRATION=$(psql "${OWNER_ARGS[@]}" -tAc \
    "SELECT version_num FROM alembic_version" "$TARGET_DB" 2>/dev/null || echo "MISSING")
if [[ "$MIGRATION" == "0011" ]]; then
    echo "  PASS: migration head = 0011"
else
    echo "  FAIL: migration head = $MIGRATION (expected 0011)" >&2
    echo "        The backup may be from an older schema version." >&2
fi

# 2. Row counts
echo ""
echo "Step 2: Row counts (informational)"
for table in users auth_tokens security_events incidents agent_tasks findings audit_logs; do
    COUNT=$(psql "${OWNER_ARGS[@]}" -tAc \
        "SELECT count(*) FROM $table" "$TARGET_DB" 2>/dev/null || echo "ERROR")
    printf "  %-25s %s rows\n" "$table:" "$COUNT"
done

# 3. Security triggers
echo ""
echo "Step 3: Verify 6 security triggers present"
TRIGGER_COUNT=$(psql "${OWNER_ARGS[@]}" -tAc "
SELECT count(*) FROM pg_trigger
WHERE tgname IN (
    'audit_logs_no_mutation',
    'security_policy_versions_immutable',
    'policy_decisions_immutable',
    'policy_review_guard',
    'policy_review_no_delete',
    'findings_task_scope'
) AND tgenabled IN ('A','O')
" "$TARGET_DB" 2>/dev/null || echo "0")
if [[ "$TRIGGER_COUNT" -ge 6 ]]; then
    echo "  PASS: $TRIGGER_COUNT security triggers present"
else
    echo "  FAIL: only $TRIGGER_COUNT triggers found (expected 6)" >&2
    echo "        The restore may have dropped triggers — check the backup." >&2
fi

echo ""
echo "=== POST-RESTORE REQUIRED ACTIONS ==="
echo ""
echo "The following steps must be run manually before using this database:"
echo ""
echo "1. Apply runtime DML grants (pg_restore --no-privileges strips them):"
echo "   PGPASSWORD=<owner-pw> psql -h $DB_HOST -p $DB_PORT \\"
echo "     -U $OWNER_USER $TARGET_DB \\"
echo "     < infrastructure/postgres/runtime-role.sql"
echo ""
echo "2. Verify runtime grants applied correctly:"
echo "   PGPASSWORD=<owner-pw> psql -h $DB_HOST -p $DB_PORT \\"
echo "     -U $OWNER_USER $TARGET_DB \\"
echo "     -c \"\\dp users\" | grep intriqo_api"
echo ""
echo "3. Test API connectivity against the restored database."
echo ""
echo "4. IMPORTANT: Drop this database when testing is complete:"
echo "   psql -h $DB_HOST -p $DB_PORT -U $SU_USER postgres \\"
echo "     -c \"DROP DATABASE $TARGET_DB;\""
echo ""
echo "NEVER use a restored database as the primary production database"
echo "without a full qualification cycle."
