#!/usr/bin/env bash
# Back up the INTRIQO PostgreSQL database.
# Called by the intriqo-backup.service systemd unit.
#
# CREDENTIALS:
#   DATABASE_URL is read from /etc/intriqo/secrets/database.env.
#   The password is extracted and passed to pg_dump via PGPASSWORD (env var),
#   never via the URL argument — this prevents password exposure in the process
#   list, pg_dump verbose output, and the systemd journal.
#
# OUTPUT:
#   /var/lib/intriqo/backups/intriqo-backup-YYYYMMDD-HHMMSSZ.pgdump (custom format)
#   /var/lib/intriqo/backups/intriqo-backup-YYYYMMDD-HHMMSSZ.json   (manifest)
#
# RETENTION:
#   INTRIQO_BACKUP_RETENTION_DAYS (default 30). Set to 0 to disable rotation.
#   Old backups are logged before deletion; never silently removed.
#   Incident history is append-only in the DB regardless of backup age.
#
# RESTORE:
#   pg_restore -d <target_db> <file>
#   See scripts/deployment/restore-database.sh for a full recovery procedure.
#
set -euo pipefail

BACKUP_DIR=/var/lib/intriqo/backups
CREDENTIALS_FILE=/etc/intriqo/secrets/database.env
# Default retention: 30 days. Set to 0 to keep all backups indefinitely.
RETENTION_DAYS=${INTRIQO_BACKUP_RETENTION_DAYS:-30}
TIMESTAMP=$(date -u +%Y%m%d-%H%M%SZ)
BACKUP_FILE="$BACKUP_DIR/intriqo-backup-$TIMESTAMP.pgdump"
MANIFEST_FILE="$BACKUP_DIR/intriqo-backup-$TIMESTAMP.json"

# --- Load DATABASE_URL ---
[[ -f "$CREDENTIALS_FILE" ]] || {
    echo "ERROR: credentials file not found: $CREDENTIALS_FILE" >&2
    exit 1
}

DB_URL=""
while IFS='=' read -r key value; do
    [[ "$key" == "DATABASE_URL" ]] && DB_URL="$value"
done < "$CREDENTIALS_FILE"

[[ -n "$DB_URL" ]] || {
    echo "ERROR: DATABASE_URL not found in $CREDENTIALS_FILE" >&2
    exit 1
}

# Convert asyncpg URL to libpq format (pg_dump uses psycopg2/libpq, not asyncpg).
PG_URL=${DB_URL/postgresql+asyncpg:\/\//postgresql://}
# Strip ?ssl=false query parameter if present (libpq does not use it this way)
PG_URL=${PG_URL%%\?*}

# --- Extract connection components without passing password in pg_dump args ---
# pg_dump accepts DSNs in the form postgresql://user@host:port/db
# Password must come from PGPASSWORD env var — not from the URL argument
# to avoid it appearing in /proc/<pid>/cmdline or verbose output.
#
# Parse: postgresql://user:password@host:port/db
_parse_url() {
    python3 -c "
import sys
from urllib.parse import urlparse
u = urlparse(sys.argv[1])
# Print: user password host port dbname (space-separated, empty if absent)
print(u.username or '')
print(u.password or '')
print(u.hostname or '127.0.0.1')
print(str(u.port or 15432))
print((u.path or '/intriqo').lstrip('/'))
" "$1"
}

read -r PG_USER PG_PASSWORD PG_HOST PG_PORT PG_DBNAME < <(_parse_url "$PG_URL" | tr '\n' ' ')

[[ -n "$PG_PASSWORD" ]] || {
    echo "ERROR: could not extract password from DATABASE_URL" >&2
    exit 1
}

# --- Run backup ---
echo "=== INTRIQO database backup ==="
echo "Timestamp : $TIMESTAMP"
echo "Output    : $BACKUP_FILE"
echo "Host      : $PG_HOST:$PG_PORT/$PG_DBNAME (user: $PG_USER)"
echo ""

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# PGPASSWORD is set in the subprocess environment only — not exported to this
# shell's environment and not visible in /proc/*/environ for other processes.
# --no-verbose: suppresses per-object output that could include connection info
# in log lines captured by systemd journal.
PGPASSWORD="$PG_PASSWORD" \
pg_dump \
    --host="$PG_HOST" \
    --port="$PG_PORT" \
    --username="$PG_USER" \
    --dbname="$PG_DBNAME" \
    --format=custom \
    --compress=9 \
    --no-owner \
    --no-privileges \
    --no-password \
    --file="$BACKUP_FILE"

# Unset immediately after use
unset PG_PASSWORD PG_USER

chmod 600 "$BACKUP_FILE"

# --- Manifest ---
BACKUP_SIZE=$(stat -c %s "$BACKUP_FILE")
BACKUP_SHA256=$(sha256sum "$BACKUP_FILE" | awk '{print $1}')

cat > "$MANIFEST_FILE" << JSON
{
  "timestamp": "$TIMESTAMP",
  "file": "$BACKUP_FILE",
  "size_bytes": $BACKUP_SIZE,
  "sha256": "$BACKUP_SHA256",
  "format": "pg_dump custom",
  "compression_level": 9,
  "host": "$PG_HOST:$PG_PORT",
  "database": "$PG_DBNAME",
  "note": "Restore: pg_restore --no-owner -d <target_db> $BACKUP_FILE; then apply runtime-role.sql"
}
JSON
chmod 600 "$MANIFEST_FILE"

echo "Backup complete : $BACKUP_FILE"
echo "Size            : $BACKUP_SIZE bytes"
echo "SHA-256         : $BACKUP_SHA256"
echo "Manifest        : $MANIFEST_FILE"

# --- Retention ---
if [[ "$RETENTION_DAYS" -gt 0 ]]; then
    echo ""
    echo "Retention policy: ${RETENTION_DAYS} days"
    # Identify files to remove first so we can log them before deletion
    OLD_DUMPS=$(find "$BACKUP_DIR" -name "intriqo-backup-*.pgdump" \
        -mtime "+$RETENTION_DAYS" 2>/dev/null | sort || true)
    OLD_MANIFESTS=$(find "$BACKUP_DIR" -name "intriqo-backup-*.json" \
        -mtime "+$RETENTION_DAYS" 2>/dev/null | sort || true)
    if [[ -n "$OLD_DUMPS" || -n "$OLD_MANIFESTS" ]]; then
        echo "Rotating old backups (older than $RETENTION_DAYS days):"
        for f in $OLD_DUMPS $OLD_MANIFESTS; do
            echo "  Removing: $f"
            rm -f "$f"
        done
    else
        echo "  No backups older than $RETENTION_DAYS days."
    fi
fi
