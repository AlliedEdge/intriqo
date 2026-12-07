#!/usr/bin/env bash
# Provision a dedicated INTRIQO PostgreSQL database.
# Run as the PostgreSQL superuser (or with PGPASSWORD/PGHOST set appropriately).
#
# This script:
#   1. Creates the INTRIQO database (default: intriqo).
#   2. Creates the migration-owner role (default: intriqo_owner).
#   3. Creates the restricted runtime-login role (default: intriqo_api).
#   4. Does NOT apply migrations (use alembic upgrade head with owner credentials).
#   5. Does NOT apply runtime-role grants (run runtime-role.sql after migration).
#
# NEVER share the migration-owner credentials with the API or workers.
# NEVER use the existing application's PostgreSQL instance without an audit.
# NEVER run against a PostgreSQL instance that already has an intriqo database.
#
# Phase 8.6A: INTRIQO uses a dedicated PostgreSQL 17 Docker Compose project.
# The DB listens on 127.0.0.1:15432 (not the default 5432).
# Start the DB container before running this script:
#   docker compose -p intriqo-db -f infrastructure/docker/intriqo-postgres.yml up -d
#
# The Docker init script (postgres-init/01-create-roles.sh) already creates
# intriqo_owner and intriqo_api with the correct passwords on first start.
# This script is for MANUAL re-provisioning or for non-Docker PG targets.
#
# Usage (Docker Compose target, port 15432):
#   PGHOST=127.0.0.1 PGPORT=15432 PGUSER=postgres \
#     PGPASSWORD=<superuser-password> \
#     scripts/deployment/provision-database.sh \
#     --db intriqo \
#     --owner-user intriqo_owner \
#     --api-user intriqo_api
#
set -euo pipefail

INTRIQO_DB=intriqo
OWNER_USER=intriqo_owner
API_USER=intriqo_api

while (($#)); do
    case "$1" in
        --db) INTRIQO_DB=$2; shift 2 ;;
        --owner-user) OWNER_USER=$2; shift 2 ;;
        --api-user) API_USER=$2; shift 2 ;;
        *) echo "provision-database: unknown option: $1" >&2; exit 2 ;;
    esac
done

PSQL_ARGS=()
[[ -n "${PGHOST:-}" ]] && PSQL_ARGS+=(-h "$PGHOST")
[[ -n "${PGPORT:-}" ]] && PSQL_ARGS+=(-p "$PGPORT")
[[ -n "${PGUSER:-}" ]] && PSQL_ARGS+=(-U "$PGUSER")

psql_cmd() {
    psql "${PSQL_ARGS[@]}" "$@"
}

echo "=== INTRIQO PostgreSQL provisioning ==="
echo "Database  : $INTRIQO_DB"
echo "Owner     : $OWNER_USER  (migration credentials — keep secret)"
echo "API login : $API_USER    (runtime login — used by Control Plane)"
echo ""

# Check the target database does not already exist
if psql_cmd -tAc "SELECT 1 FROM pg_database WHERE datname='$INTRIQO_DB'" postgres | grep -q 1; then
    echo "ERROR: Database '$INTRIQO_DB' already exists." >&2
    echo "       Provision into an empty database only. If this is a fresh install," >&2
    echo "       drop the existing database manually after backing up all data." >&2
    exit 1
fi

echo "Step 1/4: Create migration owner role"
psql_cmd postgres -c "
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$OWNER_USER') THEN
        CREATE ROLE $OWNER_USER
            LOGIN
            NOSUPERUSER
            NOCREATEROLE
            CREATEDB
            CONNECTION LIMIT 5;
        RAISE NOTICE 'Created role: $OWNER_USER';
    ELSE
        RAISE NOTICE 'Role already exists: $OWNER_USER';
    END IF;
END;
\$\$;
"
echo "  Set password for $OWNER_USER (will prompt):"
psql_cmd postgres -c "\password $OWNER_USER"

echo ""
echo "Step 2/4: Create API runtime login"
psql_cmd postgres -c "
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$API_USER') THEN
        CREATE ROLE $API_USER
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            CONNECTION LIMIT 50;
        RAISE NOTICE 'Created role: $API_USER';
    ELSE
        RAISE NOTICE 'Role already exists: $API_USER';
    END IF;
END;
\$\$;
"
echo "  Set password for $API_USER (will prompt):"
psql_cmd postgres -c "\password $API_USER"

echo ""
echo "Step 3/4: Create database owned by $OWNER_USER"
psql_cmd postgres -c "CREATE DATABASE $INTRIQO_DB OWNER $OWNER_USER;"

echo ""
echo "Step 4/4: Grant CONNECT privilege to API user"
psql_cmd postgres -c "GRANT CONNECT ON DATABASE $INTRIQO_DB TO $API_USER;"

echo ""
echo "=== Provisioning complete ==="
echo ""
echo "Migration steps:"
echo "  1. As the migration owner ($OWNER_USER), apply migrations:"
echo "     DATABASE_URL=postgresql+psycopg2://$OWNER_USER:<password>@host/$INTRIQO_DB \\"
echo "       alembic -c control-plane/alembic.ini upgrade head"
echo ""
echo "  2. As a superuser, apply runtime grants:"
echo "     psql -U postgres $INTRIQO_DB \\"
echo "       < infrastructure/postgres/runtime-role.sql"
echo ""
echo "     (Edit runtime-role.sql to replace 'intriqo_runtime' with '$API_USER')"
echo ""
echo "  3. Verify runtime grants:"
echo "     scripts/deployment/verify-db-grants.sh --db $INTRIQO_DB --user $API_USER"
