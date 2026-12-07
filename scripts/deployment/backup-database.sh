#!/usr/bin/env bash
# Back up the INTRIQO PostgreSQL database.
# This script is called by the intriqo-backup.service systemd unit.
#
# It uses pg_dump with --no-owner --no-privileges so the dump can be
# restored into a fresh database under a different role.
#
# Credentials are read from /etc/intriqo/secrets/database.env.
# Backup files are written to /var/lib/intriqo/backups/.
# Old backups are retained until the operator explicitly removes them.
# NEVER automatically delete backups that may contain incident history.
#
# Backup file: intriqo-backup-YYYYMMDD-HHMMSS.pgdump (custom format)
# Restoration: pg_restore -d <new_db> <file>
#
set -euo pipefail

BACKUP_DIR=/var/lib/intriqo/backups
CREDENTIALS_FILE=/etc/intriqo/secrets/database.env
RETENTION_DAYS=${INTRIQO_BACKUP_RETENTION_DAYS:-0}  # 0 = never auto-delete
TIMESTAMP=$(date -u +%Y%m%d-%H%M%SZ)
BACKUP_FILE="$BACKUP_DIR/intriqo-backup-$TIMESTAMP.pgdump"

# Load DATABASE_URL from credentials file
if [[ ! -f "$CREDENTIALS_FILE" ]]; then
    echo "ERROR: Credentials file not found: $CREDENTIALS_FILE" >&2
    exit 1
fi

# Parse DATABASE_URL without eval (safe subset only)
DB_URL=""
while IFS='=' read -r key value; do
    [[ "$key" == "DATABASE_URL" ]] && DB_URL="$value"
done < "$CREDENTIALS_FILE"

if [[ -z "$DB_URL" ]]; then
    echo "ERROR: DATABASE_URL not found in $CREDENTIALS_FILE" >&2
    exit 1
fi

# Convert asyncpg URL to psycopg2/pg_dump format
PG_URL=${DB_URL/postgresql+asyncpg:\/\//postgresql://}

echo "=== INTRIQO database backup ==="
echo "Timestamp : $TIMESTAMP"
echo "Output    : $BACKUP_FILE"
echo ""

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# Run pg_dump using custom format (smaller, supports parallel restore)
pg_dump \
    --format=custom \
    --compress=9 \
    --no-owner \
    --no-privileges \
    --verbose \
    --file="$BACKUP_FILE" \
    "$PG_URL"

chmod 600 "$BACKUP_FILE"

# Record backup metadata
BACKUP_SIZE=$(stat -c %s "$BACKUP_FILE")
BACKUP_SHA256=$(sha256sum "$BACKUP_FILE" | awk '{print $1}')
MANIFEST="$BACKUP_DIR/intriqo-backup-$TIMESTAMP.json"
cat > "$MANIFEST" << JSON
{
  "timestamp": "$TIMESTAMP",
  "file": "$BACKUP_FILE",
  "size_bytes": $BACKUP_SIZE,
  "sha256": "$BACKUP_SHA256",
  "format": "pg_dump custom",
  "compression_level": 9,
  "note": "Restore with: pg_restore --no-owner -d <target_db> $BACKUP_FILE"
}
JSON
chmod 600 "$MANIFEST"

echo ""
echo "Backup complete: $BACKUP_FILE ($BACKUP_SIZE bytes)"
echo "SHA-256: $BACKUP_SHA256"
echo "Manifest: $MANIFEST"

# Retention: only rotate if explicitly configured and > 0
if [[ "$RETENTION_DAYS" -gt 0 ]]; then
    echo ""
    echo "Rotating backups older than $RETENTION_DAYS days..."
    find "$BACKUP_DIR" -name "intriqo-backup-*.pgdump" -mtime "+$RETENTION_DAYS" -print -delete
    find "$BACKUP_DIR" -name "intriqo-backup-*.json" -mtime "+$RETENTION_DAYS" -print -delete
    echo "  (Incident history protected by append-only DB triggers regardless of backup age.)"
fi
