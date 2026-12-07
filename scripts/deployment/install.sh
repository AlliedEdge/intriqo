#!/usr/bin/env bash
# INTRIQO deployment installation script.
# Installs a versioned release and activates it without touching persistent data.
#
# Deployment order (must be followed):
#   1. preflight.sh                (verify host requirements)
#   2. provision-users.sh          (create service accounts — once)
#   3. create-layout.sh            (create directory structure — once)
#   4. THIS SCRIPT: install.sh     (install release artifacts)
#   5. infrastructure/postgres/provision-database.sh   (database — once)
#   6. provision-credentials.sh   (issue tokens — before each start)
#   7. systemctl enable --now intriqo.target
#   8. verify-deployment.sh       (post-install health check)
#
# This script does NOT start services; it only installs files.
# Run provision-credentials.sh immediately before starting services.
#
# Usage:
#   INTRIQO_VERSION=0.1.0 sudo scripts/deployment/install.sh
#
set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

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

# --- Step 1: Install Python virtualenv for control-plane ---
echo "Step 1: Installing control-plane virtualenv..."
VENV_CP="$RELEASE_DIR/venvs/control-plane"
if [[ ! -x "$VENV_CP/bin/python" ]]; then
    "$PYTHON" -m venv "$VENV_CP"
    echo "  Created: $VENV_CP"
fi

# Install from requirements-runtime.txt (pinned versions, no dev deps)
"$VENV_CP/bin/pip" install --quiet --no-deps \
    -r "$REPO_ROOT/control-plane/requirements-runtime.txt"
# Install the editable package itself (no deps, already installed above)
"$VENV_CP/bin/pip" install --quiet --no-deps -e "$REPO_ROOT/control-plane"

echo "  Installed control-plane and dependencies"
"$VENV_CP/bin/python" -c "from intriqo.api.app import create_app; print('  Import check: OK')"

# --- Step 2: Install agents virtualenv ---
echo ""
echo "Step 2: Installing agents virtualenv..."
VENV_AG="$RELEASE_DIR/venvs/agents"
# Share the control-plane venv for workers (they use the same Python packages)
# Control-plane venv contains httpx, pydantic etc. — all agents deps are a subset.
# Using the same venv avoids duplicating 50+ packages.
# The agents source is installed alongside control-plane.
"$VENV_CP/bin/pip" install --quiet --no-deps -e "$REPO_ROOT/agents"
echo "  Agents installed into control-plane venv"
"$VENV_CP/bin/python" -c "from intriqo_agents.orchestrator.main import main; print('  Import check: OK')"
# Symlink agents venv to control-plane venv for clarity
[[ -L "$VENV_AG" ]] || ln -sf control-plane "$VENV_AG"
echo "  Agents venv symlinked to control-plane venv"

# --- Step 3: Copy source directories ---
echo ""
echo "Step 3: Copying source..."
rsync -a --delete \
    --exclude "__pycache__" \
    --exclude "*.pyc" \
    --exclude ".venv" \
    --exclude "tests" \
    "$REPO_ROOT/control-plane/src/" "$RELEASE_DIR/control-plane/src/"
rsync -a --delete \
    --exclude "__pycache__" \
    --exclude "*.pyc" \
    --exclude ".venv" \
    --exclude "tests" \
    "$REPO_ROOT/agents/src/" "$RELEASE_DIR/agents/src/"
echo "  Source copied"

# --- Step 4: Install C++ engine binary ---
echo ""
echo "Step 4: Installing engine binary..."
ENGINE_SRC="$REPO_ROOT/build/intriqo-runtime-release/engine/intriqo-engine"
ENGINE_DST="$RELEASE_DIR/bin/intriqo-engine"
if [[ ! -f "$ENGINE_SRC" ]]; then
    echo "ERROR: Engine binary not found: $ENGINE_SRC" >&2
    echo "       Run scripts/deployment/build-engine-release.sh --require-pcap first." >&2
    exit 1
fi
install -o root -g intriqo-engine -m 0750 "$ENGINE_SRC" "$ENGINE_DST"
echo "  Installed: $ENGINE_DST"
sha256sum "$ENGINE_DST"

# --- Step 5: Install frontend production build ---
echo ""
echo "Step 5: Installing frontend..."
if [[ ! -d "$REPO_ROOT/frontend/dashboard/dist" ]]; then
    echo "  Building frontend..."
    (cd "$REPO_ROOT/frontend/dashboard" && npm ci && npm run build)
fi
rsync -a --delete "$REPO_ROOT/frontend/dashboard/dist/" "$RELEASE_DIR/frontend/dist/"
echo "  Installed $(find "$RELEASE_DIR/frontend/dist" -type f | wc -l) frontend files"

# --- Step 6: Install scripts ---
echo ""
echo "Step 6: Installing scripts..."
install -m 0755 "$REPO_ROOT/scripts/run-agent.py" "$RELEASE_DIR/scripts/run-agent.py"
install -m 0755 "$REPO_ROOT/scripts/identity-admin.py" "$RELEASE_DIR/scripts/identity-admin.py"
install -m 0755 "$REPO_ROOT/scripts/intriqo-renew.py" "$RELEASE_DIR/scripts/intriqo-renew.py"
install -m 0755 "$REPO_ROOT/scripts/intriqo-spool.py" "$RELEASE_DIR/scripts/intriqo-spool.py"
install -m 0755 "$REPO_ROOT/scripts/deployment/backup-database.sh" "$RELEASE_DIR/scripts/backup-database.sh"
install -m 0755 "$REPO_ROOT/scripts/deployment/restore-database.sh" "$RELEASE_DIR/scripts/restore-database.sh"
echo "  Scripts installed"

# --- Step 7: Install Alembic configuration ---
echo ""
echo "Step 7: Installing migration configuration..."
cp "$REPO_ROOT/control-plane/alembic.ini" "$RELEASE_DIR/control-plane/alembic.ini"
rsync -a --delete "$REPO_ROOT/control-plane/alembic/" "$RELEASE_DIR/control-plane/alembic/"
echo "  Alembic config installed"

# --- Step 8: Set filesystem permissions ---
echo ""
echo "Step 8: Setting permissions..."
# Release dir: read-only for service accounts
chown -R root:root "$RELEASE_DIR"
find "$RELEASE_DIR" -type d -exec chmod 755 {} \;
find "$RELEASE_DIR" -type f -exec chmod 644 {} \;
chmod 755 "$RELEASE_DIR/bin/intriqo-engine"
chmod 755 "$RELEASE_DIR/scripts/run-agent.py"
chmod 755 "$RELEASE_DIR/scripts/identity-admin.py"
# Venv executables need +x
find "$RELEASE_DIR/venvs/control-plane/bin" -type f -exec chmod 755 {} \;
echo "  Permissions set"

# --- Step 9: Install systemd units ---
echo ""
echo "Step 9: Installing systemd units..."
SYSTEMD_DIR=/etc/systemd/system
for unit_file in \
    "$REPO_ROOT/infrastructure/systemd/intriqo-api.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-engine.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-worker@.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-proxy.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-renew.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-spool.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo.target" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-backup.service" \
    "$REPO_ROOT/infrastructure/systemd/intriqo-backup.timer"; do
    if [[ -f "$unit_file" ]]; then
        install -m 0644 "$unit_file" "$SYSTEMD_DIR/$(basename "$unit_file")"
        echo "  Installed: $(basename "$unit_file")"
    fi
done
systemctl daemon-reload
echo "  systemd units installed and daemon reloaded"

# --- Step 10: Activate release ---
echo ""
echo "Step 10: Activating release $VERSION..."
CURRENT_LINK="/opt/intriqo/current"
if [[ -L "$CURRENT_LINK" ]]; then
    PREV_VERSION=$(readlink "$CURRENT_LINK" | xargs basename)
    echo "  Previous release: $PREV_VERSION"
fi
ln -sfn "$RELEASE_DIR" "$CURRENT_LINK"
echo "  Activated: $CURRENT_LINK -> $RELEASE_DIR"

echo ""
echo "=== Installation complete ==="
echo ""
echo "Release $VERSION installed at $RELEASE_DIR"
echo "Active release: $CURRENT_LINK -> $(readlink "$CURRENT_LINK")"
echo ""
echo "NEXT STEPS:"
echo "  1. If this is a fresh install, provision the database:"
echo "     infrastructure/postgres/provision-database.sh"
echo "     (Then: DATABASE_URL=... alembic upgrade head)"
echo ""
echo "  2. Issue service credentials:"
echo "     sudo INTRIQO_DB_API_URL='postgresql+asyncpg://intriqo_api:...' \\"
echo "          INTRIQO_API_HOST='soc.internal.example' \\"
echo "          scripts/deployment/provision-credentials.sh"
echo ""
echo "  3. Start services immediately after credentialing:"
echo "     systemctl enable --now intriqo.target"
echo ""
echo "  4. Verify:"
echo "     scripts/deployment/verify-deployment.sh"
