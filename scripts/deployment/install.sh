#!/usr/bin/env bash
# INTRIQO deployment installation script.
# Installs a versioned release and activates it without touching persistent data.
#
# This script is designed to run from an EXTRACTED RELEASE ARCHIVE.
# It does NOT require the development repository to be present.
# All source paths are relative to REPO_ROOT (the extracted archive directory).
#
# Deployment order (must be followed):
#   1. preflight.sh                (verify host requirements)
#   2. provision-users.sh          (create service accounts — once)
#   3. create-layout.sh            (create directory structure — once)
#   4. THIS SCRIPT: install.sh     (install release artifacts)
#   5. Start PostgreSQL container: docker compose -p intriqo-db up -d
#   6. Apply migrations:           alembic upgrade head
#   7. Apply DML grants:           psql intriqo < infrastructure/postgres/runtime-role.sql
#   8. provision-credentials.sh   (issue tokens — before each start)
#   9. systemctl start intriqo.target
#  10. verify-deployment.sh       (post-install health check)
#  11. systemctl enable intriqo.target  (boot persistence — ONLY after verify passes)
#
# This script does NOT start services; it only installs files.
# Run provision-credentials.sh immediately before starting services.
#
# Usage (from extracted archive directory):
#   INTRIQO_VERSION=0.1.0-rc3 sudo bash scripts/deployment/install.sh
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

# ── Dependency check (D12) ────────────────────────────────────────────────────
# Every tool this script calls must be present before we touch the filesystem.
check_dep() {
    command -v "$1" &>/dev/null || {
        echo "ERROR: required tool '$1' not found — install it before running install.sh" >&2
        exit 1
    }
}
check_dep rsync
check_dep sha256sum
check_dep install      # GNU coreutils install
check_dep python3.14
check_dep find
check_dep systemctl

# ── Paths ─────────────────────────────────────────────────────────────────────
# REPO_ROOT is the root of the extracted archive (the directory that contains
# control-plane/, agents/, infrastructure/, scripts/, etc.).
# It must NOT be the development repository — this script is archive-first.
REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")"/../.. && pwd)
VERSION=${INTRIQO_VERSION:-0.1.0}
RELEASE_DIR="/opt/intriqo/releases/$VERSION"
PYTHON=python3.14

echo "=== INTRIQO installation ==="
echo "Version    : $VERSION"
echo "Source     : $REPO_ROOT"
echo "Target     : $RELEASE_DIR"
echo ""

[[ -d "$RELEASE_DIR" ]] || {
    echo "ERROR: Release directory not found: $RELEASE_DIR" >&2
    echo "       Run create-layout.sh first." >&2
    exit 1
}

# ── Step 1: Python virtualenv for control-plane ───────────────────────────────
echo "Step 1: Installing control-plane virtualenv..."
VENV_CP="$RELEASE_DIR/venvs/control-plane"
if [[ ! -x "$VENV_CP/bin/python" ]]; then
    "$PYTHON" -m venv "$VENV_CP"
    echo "  Created: $VENV_CP"
fi

# Bootstrap build tools required for non-editable source installs.
# setuptools is needed because both packages declare build-backend = setuptools.build_meta.
# wheel enables binary wheel building.  Neither is a runtime dependency; they are
# only needed during installation and are not included in requirements-runtime.txt.
"$VENV_CP/bin/pip" install --quiet "setuptools>=61.0" wheel

# Install pinned runtime deps (no dev/test tools)
"$VENV_CP/bin/pip" install --quiet --no-deps \
    -r "$REPO_ROOT/control-plane/requirements-runtime.txt"

# Install the control-plane package as a NON-EDITABLE wheel build (D2).
# A non-editable install copies the source into the venv's site-packages,
# so the package is permanently independent of REPO_ROOT.  After installation
# REPO_ROOT can be renamed, moved, or deleted without breaking the venv.
"$VENV_CP/bin/pip" install --quiet --no-deps \
    --no-build-isolation \
    "$REPO_ROOT/control-plane"

echo "  Installed control-plane (non-editable)"
"$VENV_CP/bin/python" -c "from intriqo.api.app import create_app; print('  Import check: OK')"

# ── Step 2: Agents package ────────────────────────────────────────────────────
echo ""
echo "Step 2: Installing agents..."
# Install agents non-editably into the same venv (D2).
"$VENV_CP/bin/pip" install --quiet --no-deps \
    --no-build-isolation \
    "$REPO_ROOT/agents"
echo "  Agents installed (non-editable)"
"$VENV_CP/bin/python" -c \
    "from intriqo_agents.orchestrator.main import main; print('  Import check: OK')"

# Symlink agents venv → control-plane venv for clarity (they share packages)
VENV_AG="$RELEASE_DIR/venvs/agents"
[[ -L "$VENV_AG" ]] || ln -sf control-plane "$VENV_AG"
echo "  Agents venv symlinked to control-plane venv"

# ── Step 3: Copy source for Alembic ──────────────────────────────────────────
# Alembic reads migration scripts from the filesystem; copy them into the
# release directory so they're available independently of REPO_ROOT.
echo ""
echo "Step 3: Copying migration and infrastructure files..."

rsync -a --delete \
    --exclude "__pycache__" --exclude "*.pyc" \
    "$REPO_ROOT/control-plane/alembic/" "$RELEASE_DIR/control-plane/alembic/"
cp "$REPO_ROOT/control-plane/alembic.ini" "$RELEASE_DIR/control-plane/alembic.ini"
echo "  Alembic config and migrations copied"

# ── Step 4: Install C++ engine binary (D1) ────────────────────────────────────
# Source: bin/intriqo-engine inside the extracted archive.
# NOT from build/intriqo-runtime-release/ (dev repo path, absent in archive).
echo ""
echo "Step 4: Installing engine binary..."
ENGINE_SRC="$REPO_ROOT/bin/intriqo-engine"
ENGINE_DST="$RELEASE_DIR/bin/intriqo-engine"

[[ -f "$ENGINE_SRC" ]] || {
    echo "ERROR: Engine binary not found in archive: $ENGINE_SRC" >&2
    echo "       The release archive must contain bin/intriqo-engine." >&2
    echo "       Re-build the archive with scripts/deployment/build-release.sh." >&2
    exit 1
}
[[ -x "$ENGINE_SRC" ]] || {
    echo "ERROR: Engine binary is not executable: $ENGINE_SRC" >&2
    exit 1
}
install -o root -g intriqo-engine -m 0750 "$ENGINE_SRC" "$ENGINE_DST"
echo "  Installed: $ENGINE_DST"
sha256sum "$ENGINE_DST"

# Quick smoke test — synthetic mode, 1 packet, discard output
"$ENGINE_DST" --synthetic --synthetic-packets 1 --sink file --output /dev/null 2>/dev/null \
    && echo "  Engine smoke test: PASSED" \
    || { echo "ERROR: Engine binary smoke test failed" >&2; exit 1; }

# ── Step 5: Install frontend production assets (D6) ───────────────────────────
# The release archive contains pre-built frontend assets in frontend/dist/.
# NEVER run npm or Node.js on the target — the archive already has the dist.
echo ""
echo "Step 5: Installing frontend assets..."
FRONTEND_SRC="$REPO_ROOT/frontend/dist"
FRONTEND_DST="$RELEASE_DIR/frontend/dist"

[[ -d "$FRONTEND_SRC" ]] || {
    echo "ERROR: Pre-built frontend assets not found: $FRONTEND_SRC" >&2
    echo "       The release archive must contain frontend/dist/." >&2
    echo "       Re-build the archive with scripts/deployment/build-release.sh." >&2
    exit 1
}
[[ -f "$FRONTEND_SRC/index.html" ]] || {
    echo "ERROR: frontend/dist/index.html missing — archive may be incomplete" >&2
    exit 1
}

rsync -a --delete "$FRONTEND_SRC/" "$FRONTEND_DST/"
FRONTEND_FILE_COUNT=$(find "$FRONTEND_DST" -type f | wc -l)
echo "  Installed $FRONTEND_FILE_COUNT frontend files (no Node.js required)"

# ── Step 6: Install scripts ───────────────────────────────────────────────────
echo ""
echo "Step 6: Installing scripts..."
install -m 0755 "$REPO_ROOT/scripts/run-agent.py"      "$RELEASE_DIR/scripts/run-agent.py"
install -m 0755 "$REPO_ROOT/scripts/identity-admin.py" "$RELEASE_DIR/scripts/identity-admin.py"
install -m 0755 "$REPO_ROOT/scripts/intriqo-renew.py"  "$RELEASE_DIR/scripts/intriqo-renew.py"
install -m 0755 "$REPO_ROOT/scripts/intriqo-spool.py"  "$RELEASE_DIR/scripts/intriqo-spool.py"
install -m 0755 "$REPO_ROOT/scripts/check-credential-fresh.sh" \
                "$RELEASE_DIR/scripts/check-credential-fresh.sh"
install -m 0755 "$REPO_ROOT/scripts/check-renew-complete.sh" \
                "$RELEASE_DIR/scripts/check-renew-complete.sh"
install -m 0755 "$REPO_ROOT/scripts/deployment/backup-database.sh" \
                "$RELEASE_DIR/scripts/backup-database.sh"
install -m 0755 "$REPO_ROOT/scripts/deployment/restore-database.sh" \
                "$RELEASE_DIR/scripts/restore-database.sh"
install -m 0755 "$REPO_ROOT/scripts/deployment/upgrade-rc3-to-rc5.sh" \
                "$RELEASE_DIR/scripts/upgrade-rc3-to-rc5.sh"
install -m 0755 "$REPO_ROOT/scripts/deployment/rollback-rc5-to-rc3.sh" \
                "$RELEASE_DIR/scripts/rollback-rc5-to-rc3.sh"
echo "  Scripts installed"

# ── Step 7: Install infrastructure files (D5) ─────────────────────────────────
# infrastructure/docker/ and infrastructure/postgres/ must be reachable at
# /opt/intriqo/current/infrastructure/... as documented in the runbook.
echo ""
echo "Step 7: Installing infrastructure files..."

# nginx configuration template
mkdir -p "$RELEASE_DIR/infrastructure/nginx"
rsync -a "$REPO_ROOT/infrastructure/nginx/" "$RELEASE_DIR/infrastructure/nginx/"
echo "  nginx config installed"

# systemd units (copied here for reference; Step 8 installs them system-wide)
mkdir -p "$RELEASE_DIR/infrastructure/systemd"
rsync -a "$REPO_ROOT/infrastructure/systemd/" "$RELEASE_DIR/infrastructure/systemd/"
echo "  systemd units staged"

# PostgreSQL provisioning scripts and runtime-role SQL
mkdir -p "$RELEASE_DIR/infrastructure/postgres"
rsync -a "$REPO_ROOT/infrastructure/postgres/" "$RELEASE_DIR/infrastructure/postgres/"
echo "  PostgreSQL infrastructure installed"

# Docker Compose project for PostgreSQL 17
mkdir -p "$RELEASE_DIR/infrastructure/docker/postgres-init"
cp "$REPO_ROOT/infrastructure/docker/intriqo-postgres.yml" \
   "$RELEASE_DIR/infrastructure/docker/intriqo-postgres.yml"
install -m 0755 \
    "$REPO_ROOT/infrastructure/docker/postgres-init/01-create-roles.sh" \
    "$RELEASE_DIR/infrastructure/docker/postgres-init/01-create-roles.sh"
install -m 0755 \
    "$REPO_ROOT/infrastructure/docker/postgres-init/02-post-migration-grants.sh" \
    "$RELEASE_DIR/infrastructure/docker/postgres-init/02-post-migration-grants.sh"
echo "  Docker Compose DB project installed"

# ── Step 8: Set filesystem permissions (D7) ───────────────────────────────────
# Strategy: set a safe baseline, then explicitly restore +x for every executable.
# NEVER rely on a recursive chmod 644 followed by sparse +x corrections —
# that pattern silently strips +x from files added in future steps.
echo ""
echo "Step 8: Setting permissions..."

# Base ownership: root owns everything in the release directory
chown -R root:root "$RELEASE_DIR"

# Directories: traversable by all
find "$RELEASE_DIR" -type d -exec chmod 755 {} \;

# Regular files: readable by all, writable only by root (baseline)
find "$RELEASE_DIR" -type f -exec chmod 644 {} \;

# Explicitly restore +x for every executable — no wildcard omissions
# Engine binary
chmod 750 "$RELEASE_DIR/bin/intriqo-engine"
chown root:intriqo-engine "$RELEASE_DIR/bin/intriqo-engine"

# Python scripts
chmod 755 \
    "$RELEASE_DIR/scripts/run-agent.py" \
    "$RELEASE_DIR/scripts/identity-admin.py" \
    "$RELEASE_DIR/scripts/intriqo-renew.py" \
    "$RELEASE_DIR/scripts/intriqo-spool.py" \
    "$RELEASE_DIR/scripts/check-credential-fresh.sh" \
    "$RELEASE_DIR/scripts/check-renew-complete.sh" \
    "$RELEASE_DIR/scripts/backup-database.sh" \
    "$RELEASE_DIR/scripts/restore-database.sh" \
    "$RELEASE_DIR/scripts/upgrade-rc3-to-rc5.sh" \
    "$RELEASE_DIR/scripts/rollback-rc5-to-rc3.sh"

# Infrastructure init scripts
chmod 755 \
    "$RELEASE_DIR/infrastructure/docker/postgres-init/01-create-roles.sh" \
    "$RELEASE_DIR/infrastructure/docker/postgres-init/02-post-migration-grants.sh"

# Every executable inside the venv (interpreters, pip, activate scripts, etc.)
# Use a targeted find rather than chmod -R to avoid making data files executable.
find "$RELEASE_DIR/venvs/control-plane/bin" -type f -exec chmod 755 {} \;

# Scripts symlinks (agents venv → control-plane venv) retain correct perms
# through the symlink target; no extra chmod needed.

echo "  Permissions set"

# ── Step 9: Install systemd units (D3) ────────────────────────────────────────
# intriqo.slice MUST be installed — without it the MemoryMax/CPUQuota aggregate
# ceiling declared in every service unit has no effect.
echo ""
echo "Step 9: Installing systemd units..."
SYSTEMD_DIR=/etc/systemd/system

for unit_file in \
    "$REPO_ROOT/infrastructure/systemd/intriqo.slice" \
    "$REPO_ROOT/infrastructure/systemd/intriqo.target" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-api.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-engine.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-worker@.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-proxy.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-renew.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-spool.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-backup.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-backup.timer"; do    if [[ -f "$unit_file" ]]; then
        install -m 0644 "$unit_file" "$SYSTEMD_DIR/$(basename "$unit_file")"
        echo "  Installed: $(basename "$unit_file")"
    else
        echo "  WARNING: unit file not found: $unit_file" >&2
    fi
done
systemctl daemon-reload
echo "  systemd units installed and daemon reloaded"

# Fix 3: Install tmpfiles.d rule so /run/intriqo is pre-created as root:root
# 0755 at boot — before any service's RuntimeDirectory creates subdirs.
# Without this, whichever service starts first owns /run/intriqo, and
# services with different UIDs cannot create their subdirectories.
TMPFILES_SRC="$REPO_ROOT/infrastructure/systemd/intriqo-tmpfiles.conf"
if [[ -f "$TMPFILES_SRC" ]]; then
    install -m 0644 "$TMPFILES_SRC" /etc/tmpfiles.d/intriqo.conf
    # Apply immediately (creates /run/intriqo now if absent)
    systemd-tmpfiles --create /etc/tmpfiles.d/intriqo.conf
    echo "  tmpfiles.d rule installed: /run/intriqo pre-created as root:root 0755"
else
    echo "  WARNING: intriqo-tmpfiles.conf not found — /run/intriqo may have wrong ownership" >&2
fi

# Confirm intriqo.slice is installed (belt-and-suspenders check)
[[ -f "$SYSTEMD_DIR/intriqo.slice" ]] || {
    echo "ERROR: intriqo.slice was not installed — MemoryMax/CPUQuota will be unenforced" >&2
    exit 1
}

# ── Step 10: Activate release ─────────────────────────────────────────────────
echo ""
echo "Step 10: Activating release $VERSION..."
CURRENT_LINK="/opt/intriqo/current"
if [[ -L "$CURRENT_LINK" ]]; then
    PREV_VERSION=$(readlink "$CURRENT_LINK" | xargs basename)
    echo "  Previous release: $PREV_VERSION"
fi
ln -sfn "$RELEASE_DIR" "$CURRENT_LINK"
echo "  Activated: $CURRENT_LINK -> $RELEASE_DIR"

# ── Step 11: Post-install import verification ─────────────────────────────────
# Run from a subshell with REPO_ROOT deliberately absent from PYTHONPATH/sys.path
# to confirm the venv is fully self-contained.
echo ""
echo "Step 11: Post-install import verification (repo-independent)..."
(
    # Clear any PYTHONPATH that might pull from the extraction directory
    unset PYTHONPATH 2>/dev/null || true
    # Run from /tmp so relative imports cannot accidentally find REPO_ROOT
    cd /tmp
    "$VENV_CP/bin/python" -c "
from intriqo.api.app import create_app
print('  intriqo.api.app: OK')
from intriqo.api.readiness import operational_signals
print('  intriqo.api.readiness: OK')
from intriqo_agents.orchestrator.main import main
print('  intriqo_agents.orchestrator.main: OK')
"
)

echo ""
echo "=== Installation complete ==="
echo ""
echo "Release $VERSION installed at $RELEASE_DIR"
echo "Active release: $CURRENT_LINK -> $(readlink "$CURRENT_LINK")"
echo ""
echo "NEXT STEPS:"
echo "  1. Start the PostgreSQL 17 container:"
echo "     docker compose -p intriqo-db \\"
echo "       -f /opt/intriqo/current/infrastructure/docker/intriqo-postgres.yml up -d"
echo ""
echo "  2. Apply migrations (as intriqo_owner):"
echo "     DATABASE_URL='postgresql+asyncpg://intriqo_owner:<pw>@127.0.0.1:15432/intriqo' \\"
echo "       /opt/intriqo/current/venvs/control-plane/bin/python \\"
echo "       -m alembic -c /opt/intriqo/current/control-plane/alembic.ini upgrade head"
echo ""
echo "  3. Apply DML grants:"
echo "     psql -h 127.0.0.1 -p 15432 -U intriqo_owner intriqo \\"
echo "       < /opt/intriqo/current/infrastructure/postgres/runtime-role.sql"
echo ""
echo "  4. Issue service credentials:"
echo "     sudo bash scripts/deployment/provision-credentials.sh"
echo ""
echo "  5. See docs/deployment/dell-installation-runbook.md for Steps 9–11"
echo "     (start → verify → enable)."
