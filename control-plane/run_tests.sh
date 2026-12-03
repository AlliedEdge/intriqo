#!/usr/bin/env bash
# Use an explicitly disposable database. Migration tests create/drop separate
# temporary databases and a temporary NOLOGIN role; the test owner needs those privileges.
set -euo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")"
: "${TEST_DATABASE_URL:?Set TEST_DATABASE_URL to a disposable PostgreSQL database}"
export DATABASE_URL="$TEST_DATABASE_URL"
export APP_ENV=test
.venv/bin/python -m pytest "$@"
