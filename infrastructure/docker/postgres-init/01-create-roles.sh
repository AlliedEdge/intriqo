#!/usr/bin/env bash
# INTRIQO PostgreSQL init script 01 — create roles and assign ownership
# Runs once on first container start (when data volume is empty).
# Called by the postgres:17-alpine entrypoint as the postgres superuser.
#
# This script is IDEMPOTENT: safe to run again if the container is recreated
# with an already-populated volume (the IF NOT EXISTS guards prevent errors).
#
# Required environment variables (injected by docker-compose environment:):
#   INTRIQO_DB_OWNER_PASSWORD  — password for intriqo_owner (migration owner)
#   INTRIQO_DB_API_PASSWORD    — password for intriqo_api  (runtime login)
#
# Phase 8.6B correction:
#   - The Docker entrypoint creates the 'intriqo' database owned by the
#     postgres superuser.  Alembic runs as intriqo_owner and needs to own
#     the database (and subsequently the public schema) to CREATE TABLE.
#     This script reassigns ownership after role creation.
#   - Passwords are set via ALTER ROLE, not embedded in SQL text.
set -euo pipefail

: "${INTRIQO_DB_OWNER_PASSWORD:?INTRIQO_DB_OWNER_PASSWORD must be set}"
: "${INTRIQO_DB_API_PASSWORD:?INTRIQO_DB_API_PASSWORD must be set}"

echo "==> intriqo-db init 01: creating roles"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-'SQL'

    -- Migration-owner role --------------------------------------------------
    -- Used exclusively by alembic upgrade head.  Has CREATEDB to own schema;
    -- no SUPERUSER, no CREATEROLE.  CONNECTION LIMIT 5 prevents runaway DDL.
    DO $$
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
    $$;

    -- Runtime API login role -------------------------------------------------
    -- Used by the Control Plane API (SQLAlchemy / asyncpg).  No DDL privileges.
    -- DML grants (SELECT/INSERT/UPDATE/DELETE) are applied after migration via
    -- infrastructure/postgres/runtime-role.sql.
    -- CONNECTION LIMIT 50 matches the api service pool size.
    DO $$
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
    $$;

    -- Allow both roles to connect to the database.
    GRANT CONNECT ON DATABASE intriqo TO intriqo_owner;
    GRANT CONNECT ON DATABASE intriqo TO intriqo_api;

    -- Assign the database to intriqo_owner so that alembic (running as
    -- intriqo_owner) can create tables in the public schema.
    -- The Docker entrypoint creates the DB owned by the postgres superuser;
    -- we reassign here to avoid DDL permission errors during migration.
    ALTER DATABASE intriqo OWNER TO intriqo_owner;

    -- Also grant ownership of the public schema to intriqo_owner.
    -- Without this, CREATE TABLE in alembic fails with
    -- "ERROR: permission denied for schema public".
    ALTER SCHEMA public OWNER TO intriqo_owner;

SQL

# Set passwords using ALTER ROLE.  Passwords are passed via shell variables
# and never appear in the SQL query text sent to the server.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -c "ALTER ROLE intriqo_owner PASSWORD '$INTRIQO_DB_OWNER_PASSWORD';"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -c "ALTER ROLE intriqo_api PASSWORD '$INTRIQO_DB_API_PASSWORD';"

echo "==> intriqo-db init 01: roles created and DB ownership assigned to intriqo_owner"
