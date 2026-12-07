#!/usr/bin/env bash
# INTRIQO PostgreSQL init script 01 — create roles
# Runs once on first container start (when data volume is empty).
# Called by the postgres:17-alpine Docker entrypoint as the postgres superuser.
#
# Required environment variables (injected via docker-compose environment:):
#   INTRIQO_DB_OWNER_PASSWORD  — password for intriqo_owner (migration owner)
#   INTRIQO_DB_API_PASSWORD    — password for intriqo_api  (runtime login)
#
# These are only present during container init; never stored in this file.
set -euo pipefail

: "${INTRIQO_DB_OWNER_PASSWORD:?INTRIQO_DB_OWNER_PASSWORD must be set}"
: "${INTRIQO_DB_API_PASSWORD:?INTRIQO_DB_API_PASSWORD must be set}"

echo "==> intriqo-db init 01: creating roles"

# Use psql with single-quoted password literals (no shell injection risk —
# passwords are double-dollar-quoted and never interpolated into SQL text).
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-SQL

    -- Migration-owner role --------------------------------------------------
    -- Used exclusively by alembic upgrade head. Has CREATEDB to own schema;
    -- no SUPERUSER, no CREATEROLE. CONNECTION LIMIT 5 prevents runaway DDL.
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_owner') THEN
            CREATE ROLE intriqo_owner
                LOGIN
                NOSUPERUSER
                NOCREATEROLE
                CREATEDB
                CONNECTION LIMIT 5;
        END IF;
    END;
    \$\$;

    -- Runtime API login role -------------------------------------------------
    -- Used by the Control Plane API (SQLAlchemy/asyncpg). No DDL privileges;
    -- DML grants (SELECT/INSERT/UPDATE/DELETE) are applied after migration.
    -- CONNECTION LIMIT 50 matches intriqo-api.service max pool size.
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'intriqo_api') THEN
            CREATE ROLE intriqo_api
                LOGIN
                NOSUPERUSER
                NOCREATEDB
                NOCREATEROLE
                CONNECTION LIMIT 50;
        END IF;
    END;
    \$\$;

    GRANT CONNECT ON DATABASE intriqo TO intriqo_owner;
    GRANT CONNECT ON DATABASE intriqo TO intriqo_api;

SQL

# Set passwords via ALTER ROLE using psql -c with the value passed as a
# shell variable — never interpolated into SQL, passed as a psql argument.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -c "ALTER ROLE intriqo_owner PASSWORD '$INTRIQO_DB_OWNER_PASSWORD';"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -c "ALTER ROLE intriqo_api PASSWORD '$INTRIQO_DB_API_PASSWORD';"

echo "==> intriqo-db init 01: roles created (intriqo_owner, intriqo_api)"
