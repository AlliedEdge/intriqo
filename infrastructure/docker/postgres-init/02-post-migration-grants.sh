#!/usr/bin/env bash
# INTRIQO PostgreSQL init script 02 — runtime DML grants
#
# NOTE: This script is a TEMPLATE placeholder only.
# It runs during container init when the data volume is first created,
# before alembic has created any tables.  At that point there are no
# tables to grant privileges on, so this script intentionally does nothing.
#
# The actual DML grants (SELECT/INSERT/UPDATE/DELETE for intriqo_api) are
# applied AFTER alembic upgrade head by running:
#
#   PGHOST=127.0.0.1 PGPORT=15432 PGUSER=intriqo_owner \
#     psql intriqo < infrastructure/postgres/runtime-role.sql
#
# This is step 3 of the installation runbook (see docs/deployment/dell-installation-runbook.md).
# It must be re-run after every schema migration that adds new tables.
#
# See infrastructure/postgres/runtime-role.sql for the grant definitions.
set -euo pipefail

echo "==> intriqo-db init 02: DML grants deferred — apply runtime-role.sql after alembic upgrade head"
