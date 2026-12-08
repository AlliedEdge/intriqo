#!/usr/bin/env bash
# Back up the INTRIQO PostgreSQL database.
# Called by the intriqo-backup.service systemd unit (runs as intriqo-backup).
#
# CREDENTIALS:
#   DATABASE_URL is read from /etc/intriqo/secrets/database.env (via EnvironmentFile=
#   in the service unit).  The password is extracted and written to a restrictive
#   temporary .pgpass file — NEVER passed as PGPASSWORD in the process environment
#   or as a URL argument to pg_dump.  The .pgpass file is removed immediately
#   after pg_dump exits.
#
# STORAGE BOUNDS (two independent mechanisms):
#   1. Time-based retention: INTRIQO_BACKUP_RETENTION_DAYS (default 30).
#      Removes backups older than N days.  Set to 0 to disable.
#   2. Hard storage limit: INTRIQO_BACKUP_MAX_BYTES (default 5 GiB).
#      If the backup directory exceeds this limit AFTER a successful backup,
#      the oldest backup(s) are removed until the directory is within bounds.
#      This is enforced independently of time-based retention and cannot be
#      disabled by setting RETENTION_DAYS=0.
#
# OUTPUT:
#   /var/lib/intriqo/backups/intriqo-backup-YYYYMMDD-HHMMSSZ.pgdump (custom format)
#   /var/lib/intriqo/backups/intriqo-backup-YYYYMMDD-HHMMSSZ.json   (manifest)
#
# RESTORE:
#   See scripts/deployment/restore-database.sh
#
set -euo pipefail

BACKUP_DIR=/var/lib/intriqo/backups
CREDENTIALS_FILE=/etc/intriqo/secrets/database.env
RETENTION_DAYS=${INTRIQO_BACKUP_RETENTION_DAYS:-30}
# 5 GiB hard maximum — prevents the backup directory filling the volume
BACKUP_MAX_BYTES=${INTRIQO_BACKUP_MAX_BYTES:-$((5 * 1024 * 1024 * 1024))}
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

# Strip asyncpg driver prefix; also strip any query parameters
PG_URL=${DB_URL/postgresql+asyncpg:\/\//postgresql://}
PG_URL=${PG_URL%%\?*}

# Parse connection components via Python (reliable URL decoding)
_parse_url() {
    python3 -c "
import sys
from urllib.parse import urlparse, unquote
u = urlparse(sys.argv[1])
print(unquote(u.username or ''))
print(unquote(u.password or ''))
print(u.hostname or '127.0.0.1')
print(str(u.port or 15432))
print((u.path or '/intriqo').lstrip('/'))
" "$1"
}

mapfile -t _PARTS < <(_parse_url "$PG_URL")
PG_USER="${_PARTS[0]}"
PG_PASSWORD="${_PARTS[1]}"
PG_HOST="${_PARTS[2]}"
PG_PORT="${_PARTS[3]}"
PG_DBNAME="${_PARTS[4]}"

[[ -n "$PG_PASSWORD" ]] || {
    echo "ERROR: could not extract password from DATABASE_URL" >&2
    exit 1
}

# --- Write a restrictive .pgpass file ---
# pg_dump reads ~/.pgpass for credentials — the password is never in the
# process environment (PGPASSWORD) or on the command line.
PGPASS_DIR=$(mktemp -d)
chmod 700 "$PGPASS_DIR"
PGPASS_FILE="$PGPASS_DIR/.pgpass"
# Format: hostname:port:database:username:password
printf '%s:%s:%s:%s:%s\n' "$PG_HOST" "$PG_PORT" "$PG_DBNAME" "$PG_USER" "$PG_PASSWORD" \
    > "$PGPASS_FILE"
chmod 600 "$PGPASS_FILE"

# Unset the parsed password variable immediately
unset PG_PASSWORD _PARTS

# Point pg_dump to the temp .pgpass file
export PGPASSFILE="$PGPASS_FILE"

# Remove .pgpass on exit (success or failure)
trap 'rm -rf "$PGPASS_DIR"; unset PGPASSFILE' EXIT

# --- Run backup ---
echo "=== INTRIQO database backup ==="
echo "Timestamp : $TIMESTAMP"
echo "Output    : $BACKUP_FILE"
echo "Host      : $PG_HOST:$PG_PORT/$PG_DBNAME (user: $PG_USER)"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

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

# .pgpass cleanup happens via trap EXIT — no PGPASSWORD was ever set.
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
  "note": "Restore: see scripts/deployment/restore-database.sh"
}
JSON
chmod 600 "$MANIFEST_FILE"

echo "Backup complete : $BACKUP_FILE"
echo "Size            : $BACKUP_SIZE bytes"
echo "SHA-256         : $BACKUP_SHA256"

# --- Time-based retention ---
if [[ "$RETENTION_DAYS" -gt 0 ]]; then
    echo ""
    echo "Time-based retention: ${RETENTION_DAYS} days"
    while IFS= read -r old_file; do
        echo "  Removing (age): $old_file"
        rm -f "$old_file"
    done < <(find "$BACKUP_DIR" \( -name "intriqo-backup-*.pgdump" -o -name "intriqo-backup-*.json" \) \
        -mtime "+$RETENTION_DAYS" 2>/dev/null | sort)
fi

# --- Hard storage limit ---
# Computed after retention to avoid removing a fresh backup.
# Removes oldest dumps (and their manifests) until the directory is within bounds.
_dir_bytes() {
    du -sb "$BACKUP_DIR" 2>/dev/null | awk '{print $1}' || echo "0"
}

CURRENT_BYTES=$(_dir_bytes)
if [[ "$CURRENT_BYTES" -gt "$BACKUP_MAX_BYTES" ]]; then
    echo ""
    echo "Hard storage limit: ${BACKUP_MAX_BYTES} bytes; current: ${CURRENT_BYTES} bytes"
    # Sort oldest first; remove until within limit
    while IFS= read -r old_dump; do
        CURRENT_BYTES=$(_dir_bytes)
        [[ "$CURRENT_BYTES" -le "$BACKUP_MAX_BYTES" ]] && break
        MANIFEST="${old_dump%.pgdump}.json"
        echo "  Removing (storage): $old_dump"
        rm -f "$old_dump" "$MANIFEST"
    done < <(find "$BACKUP_DIR" -name "intriqo-backup-*.pgdump" 2>/dev/null | sort)
    echo "  Storage after rotation: $(_dir_bytes) bytes"
fi
