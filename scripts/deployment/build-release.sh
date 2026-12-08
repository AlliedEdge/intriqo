#!/usr/bin/env bash
# Build a versioned INTRIQO release archive.
#
# Produces:
#   dist/releases/intriqo-<VERSION>-linux-x86_64.tar.gz
#   dist/releases/intriqo-<VERSION>-linux-x86_64.tar.gz.sha256
#   dist/releases/intriqo-<VERSION>-manifest.json
#
# Usage:
#   INTRIQO_VERSION=0.1.0 scripts/deployment/build-release.sh [--require-pcap]
#
# The archive is extracted into a fresh directory (see --test-extract) and all
# paths inside use the prefix intriqo-<VERSION>/ so it unpacks cleanly.
#
# After extraction the operator follows:
#   intriqo-<VERSION>/scripts/deployment/preflight.sh
#   intriqo-<VERSION>/scripts/deployment/install.sh
#
# This script does NOT require deployment credentials or a live PostgreSQL.
#
# WHAT IS INCLUDED (explicit allowlist):
#   - C++ release engine binary (built here if needed)
#   - Control Plane Python source + requirements lock files
#   - Agents Python source + requirements lock files
#   - ML requirements spec (disabled by default; artifacts not included)
#   - Production frontend assets (dist/)
#   - Database migrations (Alembic chain 0001–0011)
#   - PostgreSQL runtime-role SQL + Docker Compose project (intriqo-db)
#   - Systemd service definitions + slice
#   - nginx configuration template
#   - All deployment scripts
#   - Release manifest and checksums
#
# WHAT IS EXCLUDED (by --exclude and explicit omission):
#   - .env files, .env.* (all variants)
#   - JWT signing secrets, access tokens, database passwords
#   - Private TLS keys
#   - Virtual environments (.venv/, node_modules/)
#   - Git history
#   - Test databases, evaluation artifacts
#   - Developer home paths
#   - Build intermediate objects (CMakeFiles, *.o, *.a)
#   - Source maps (optional — excluded to reduce archive size)
#   - ML model artifacts (too large; operator installs separately)
#
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
VERSION=${INTRIQO_VERSION:-0.1.0}
REQUIRE_PCAP=false
TEST_EXTRACT=false
DIST_DIR="$REPO_ROOT/dist/releases"

while (($#)); do
    case "$1" in
        --require-pcap) REQUIRE_PCAP=true; shift ;;
        --test-extract) TEST_EXTRACT=true; shift ;;
        --version)      VERSION=$2; shift 2 ;;
        *) echo "build-release: unknown option: $1" >&2; exit 2 ;;
    esac
done

ARCHIVE_NAME="intriqo-${VERSION}-linux-x86_64"
ARCHIVE_PATH="$DIST_DIR/${ARCHIVE_NAME}.tar.gz"
CHECKSUM_PATH="$DIST_DIR/${ARCHIVE_NAME}.tar.gz.sha256"
MANIFEST_PATH="$DIST_DIR/${ARCHIVE_NAME}-manifest.json"
STAGE_DIR="$DIST_DIR/stage/${ARCHIVE_NAME}"
BUILD_RECORD="$REPO_ROOT/build/intriqo-runtime-release/build-record.txt"

echo "=== INTRIQO release assembly ==="
echo "Version : $VERSION"
echo "Target  : $ARCHIVE_PATH"
echo ""

# --- Step 1: C++ engine -------------------------------------------------------
echo "Step 1/5: Verifying C++ release binary..."
ENGINE_BIN="$REPO_ROOT/build/intriqo-runtime-release/engine/intriqo-engine"
if [[ ! -x "$ENGINE_BIN" ]]; then
    echo "  Engine binary not found — building..."
    if [[ "$REQUIRE_PCAP" == true ]]; then
        "$SCRIPT_DIR/build-engine-release.sh" --require-pcap
    else
        "$SCRIPT_DIR/build-engine-release.sh"
    fi
fi
# Quick sanity test
"$ENGINE_BIN" --synthetic --synthetic-packets 1 --sink file --output /dev/null 2>/dev/null || {
    echo "ERROR: Engine binary smoke test failed" >&2; exit 1
}
ENGINE_SHA=$(sha256sum "$ENGINE_BIN" | awk '{print $1}')
ENGINE_SIZE=$(stat -c %s "$ENGINE_BIN")
echo "  Engine: $ENGINE_SHA (${ENGINE_SIZE} bytes)"

# --- Step 2: Frontend ---------------------------------------------------------
echo ""
echo "Step 2/5: Building production frontend..."
FRONTEND_DIST="$REPO_ROOT/frontend/dashboard/dist"
(cd "$REPO_ROOT/frontend/dashboard" && npm ci --silent && npm run build --silent)
echo "  Frontend: $(find "$FRONTEND_DIST" -type f | wc -l) files"

# --- Step 3: Stage the release contents --------------------------------------
echo ""
echo "Step 3/5: Staging release contents..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

# Control Plane source
mkdir -p "$STAGE_DIR/control-plane/src"
rsync -a --exclude "__pycache__" --exclude "*.pyc" --exclude ".venv" --exclude "tests" \
    "$REPO_ROOT/control-plane/src/" "$STAGE_DIR/control-plane/src/"
cp "$REPO_ROOT/control-plane/pyproject.toml" "$STAGE_DIR/control-plane/"
cp "$REPO_ROOT/control-plane/requirements-lock.txt" "$STAGE_DIR/control-plane/" 2>/dev/null || true
cp "$REPO_ROOT/control-plane/requirements-runtime.txt" "$STAGE_DIR/control-plane/" 2>/dev/null || true

# Alembic migrations
mkdir -p "$STAGE_DIR/control-plane/alembic"
cp "$REPO_ROOT/control-plane/alembic.ini" "$STAGE_DIR/control-plane/"
rsync -a "$REPO_ROOT/control-plane/alembic/" "$STAGE_DIR/control-plane/alembic/"

# Agents source
mkdir -p "$STAGE_DIR/agents/src"
rsync -a --exclude "__pycache__" --exclude "*.pyc" --exclude ".venv" --exclude "tests" \
    "$REPO_ROOT/agents/src/" "$STAGE_DIR/agents/src/"
cp "$REPO_ROOT/agents/pyproject.toml" "$STAGE_DIR/agents/"
cp "$REPO_ROOT/agents/requirements-runtime.txt" "$STAGE_DIR/agents/" 2>/dev/null || true

# ML spec (unqualified — disabled by default)
mkdir -p "$STAGE_DIR/ml"
cp "$REPO_ROOT/ml/pyproject.toml" "$STAGE_DIR/ml/" 2>/dev/null || true
cp "$REPO_ROOT/ml/requirements-runtime.txt" "$STAGE_DIR/ml/" 2>/dev/null || true

# Engine binary
mkdir -p "$STAGE_DIR/bin"
install -m 0755 "$ENGINE_BIN" "$STAGE_DIR/bin/intriqo-engine"

# Frontend
mkdir -p "$STAGE_DIR/frontend"
rsync -a --exclude "*.map" "$FRONTEND_DIST/" "$STAGE_DIR/frontend/dist/"

# Infrastructure
mkdir -p "$STAGE_DIR/infrastructure/systemd"
rsync -a "$REPO_ROOT/infrastructure/systemd/" "$STAGE_DIR/infrastructure/systemd/"
mkdir -p "$STAGE_DIR/infrastructure/nginx"
rsync -a "$REPO_ROOT/infrastructure/nginx/" "$STAGE_DIR/infrastructure/nginx/"
mkdir -p "$STAGE_DIR/infrastructure/postgres"
cp "$REPO_ROOT/infrastructure/postgres/runtime-role.sql" "$STAGE_DIR/infrastructure/postgres/"
cp "$REPO_ROOT/infrastructure/postgres/provision-database.sh" "$STAGE_DIR/infrastructure/postgres/" 2>/dev/null || true

# Docker Compose project for PostgreSQL 17 (Phase 8.6A)
mkdir -p "$STAGE_DIR/infrastructure/docker/postgres-init"
cp "$REPO_ROOT/infrastructure/docker/intriqo-postgres.yml" "$STAGE_DIR/infrastructure/docker/"
install -m 0755 "$REPO_ROOT/infrastructure/docker/postgres-init/01-create-roles.sh" \
    "$STAGE_DIR/infrastructure/docker/postgres-init/"
install -m 0755 "$REPO_ROOT/infrastructure/docker/postgres-init/02-post-migration-grants.sh" \
    "$STAGE_DIR/infrastructure/docker/postgres-init/"

# Scripts
mkdir -p "$STAGE_DIR/scripts/deployment" "$STAGE_DIR/scripts/validation"
install -m 0755 "$REPO_ROOT/scripts/intriqo-renew.py"  "$STAGE_DIR/scripts/"
install -m 0755 "$REPO_ROOT/scripts/intriqo-spool.py"  "$STAGE_DIR/scripts/"
install -m 0755 "$REPO_ROOT/scripts/run-agent.py"      "$STAGE_DIR/scripts/"
install -m 0755 "$REPO_ROOT/scripts/identity-admin.py" "$STAGE_DIR/scripts/"
install -m 0755 "$REPO_ROOT/scripts/check-credential-fresh.sh" "$STAGE_DIR/scripts/"
install -m 0755 "$REPO_ROOT/scripts/check-renew-complete.sh" "$STAGE_DIR/scripts/"
rsync -a --include="*.sh" --exclude="*" \
    "$REPO_ROOT/scripts/deployment/" "$STAGE_DIR/scripts/deployment/"
chmod 0755 "$STAGE_DIR/scripts/deployment/"*.sh 2>/dev/null || true
rsync -a "$REPO_ROOT/scripts/validation/" "$STAGE_DIR/scripts/validation/"

# Docs (installation guides — no sensitive evaluation artifacts)
mkdir -p "$STAGE_DIR/docs" "$STAGE_DIR/docs/deployment"
for doc in \
    "phase-8.3-deployment-packaging.md" \
    "phase-8.4-operational-reliability.md" \
    "phase-8.5-live-dashboard-and-release.md" \
    "phase-8.6A-target-deployment-qualification.md" \
    "phase-8.6B-installer-correction.md"; do
    [[ -f "$REPO_ROOT/docs/$doc" ]] && cp "$REPO_ROOT/docs/$doc" "$STAGE_DIR/docs/"
done
# Deployment runbook
[[ -f "$REPO_ROOT/docs/deployment/dell-installation-runbook.md" ]] && \
    cp "$REPO_ROOT/docs/deployment/dell-installation-runbook.md" "$STAGE_DIR/docs/deployment/"

# .env template
cp "$REPO_ROOT/.env.example" "$STAGE_DIR/.env.template" 2>/dev/null || true

echo "  Staged: $(find "$STAGE_DIR" -type f | wc -l) files"

# --- Step 4: Manifest ---------------------------------------------------------
echo ""
echo "Step 4/5: Generating manifest..."
GLIBC_VERSION=$(ldd --version 2>/dev/null | head -1 | awk '{print $NF}' || echo "unknown")
GCC_VERSION=$(gcc --version 2>/dev/null | head -1 || echo "unknown")
BUILD_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_REV=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo "unknown")
GIT_DIRTY=$(git -C "$REPO_ROOT" status --short 2>/dev/null | wc -l | tr -d ' ')
MIGRATION_HEAD=$(grep -r "^Revision ID:" "$REPO_ROOT/control-plane/alembic/versions/" 2>/dev/null \
    | sort -V | tail -1 | awk '{print $NF}' || echo "0011")

# SHA-256 of all staged files
FILE_CHECKSUMS={}
while IFS= read -r file; do
    rel="${file#$STAGE_DIR/}"
    sha=$(sha256sum "$file" | awk '{print $1}')
    FILE_CHECKSUMS="$FILE_CHECKSUMS, \"$rel\": \"$sha\""
done < <(find "$STAGE_DIR" -type f | sort)

cat > "$MANIFEST_PATH" << MANIFEST
{
  "schema_version": "intriqo_release_manifest.v1",
  "version": "$VERSION",
  "archive_name": "${ARCHIVE_NAME}.tar.gz",
  "build_timestamp": "$BUILD_TS",
  "git_revision": "$GIT_REV",
  "git_working_tree_dirty": $([[ "$GIT_DIRTY" -gt 0 ]] && echo "true" || echo "false"),
  "target_arch": "x86-64",
  "cpu_compatibility": "x86-64 baseline (Nehalem/Ivy Bridge compatible); i7-3770 supported",
  "build_host": {
    "os": "$(uname -sr 2>/dev/null | head -1)",
    "gcc": "$GCC_VERSION",
    "glibc": "$GLIBC_VERSION"
  },
  "compatibility_note": "Requires same glibc major version on target. Rebuild on target OS if glibc differs. Dell OS unverified.",
  "python_requirement": ">=3.14 (tested with 3.14.6)",
  "postgresql_compatibility": ">=16 (tested with 18.6)",
  "libpcap": "libpcap.so.0.8 required at runtime for live capture",
  "migration_head": "$MIGRATION_HEAD",
  "components": {
    "control_plane": "FastAPI, Python 3.14, uvicorn 0.55.0",
    "agents": "Four specialist workers (inv, ti, cor, res)",
    "engine": "C++ IDS, GCC 15.2.0, -march=x86-64",
    "frontend": "React 18, Vite 5, production build",
    "spool": "SQLite WAL durable delivery",
    "renew": "Supervised credential renewal"
  },
  "optional_components": {
    "ml_worker": "DISABLED — scikit-learn 1.9.1 required; live acceptance not complete",
    "llm_reasoning": "DISABLED — loopback Ollama optional; not configured by default"
  },
  "engine": {
    "binary": "bin/intriqo-engine",
    "sha256": "$ENGINE_SHA",
    "size_bytes": $ENGINE_SIZE
  },
  "model_artifacts": {
    "note": "ML model artifacts are NOT included in this archive. Install separately.",
    "locked_model_sha256": "69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5",
    "locked_threshold_sha256": "28ebd68f65e255e9c32aa433b609c4dc969402605d936b8d49c357c5979058b2"
  },
  "installation": "See scripts/deployment/install.sh and docs/deployment/dell-installation-runbook.md",
  "remaining_blockers": "Physical deployment to Dell target pending operator approval (Phase 8.6B). Pre-deployment: run preflight.sh on Dell, start intriqo-db Compose project, run alembic upgrade head, issue credentials with provision-credentials.sh."
}
MANIFEST

echo "  Manifest: $MANIFEST_PATH"

# --- Step 5: Create archive and checksum ------------------------------------
echo ""
echo "Step 5/5: Creating archive..."
mkdir -p "$DIST_DIR"

tar -czf "$ARCHIVE_PATH" \
    --exclude="*.pyc" \
    --exclude="__pycache__" \
    -C "$DIST_DIR/stage" \
    "$ARCHIVE_NAME/"

ARCHIVE_SHA=$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')
ARCHIVE_SIZE=$(stat -c %s "$ARCHIVE_PATH")

echo "$ARCHIVE_SHA  ${ARCHIVE_NAME}.tar.gz" > "$CHECKSUM_PATH"

echo ""
echo "=== Release assembly complete ==="
echo "Archive  : $ARCHIVE_PATH"
echo "Size     : $ARCHIVE_SIZE bytes ($(( ARCHIVE_SIZE / 1024 / 1024 )) MiB)"
echo "SHA-256  : $ARCHIVE_SHA"
echo "Manifest : $MANIFEST_PATH"
echo "Checksum : $CHECKSUM_PATH"
echo ""
echo "Verify with:"
echo "  cd $DIST_DIR && sha256sum -c ${ARCHIVE_NAME}.tar.gz.sha256"
echo ""
echo "Extract with:"
echo "  tar -xzf ${ARCHIVE_PATH} -C /tmp/intriqo-test"
echo "  /tmp/intriqo-test/${ARCHIVE_NAME}/scripts/deployment/preflight.sh --report-only"

if [[ "$TEST_EXTRACT" == true ]]; then
    echo ""
    echo "=== Test extraction ==="
    TEST_DIR="/tmp/intriqo-extract-test-$$"
    mkdir -p "$TEST_DIR"
    # Verify checksum
    (cd "$DIST_DIR" && sha256sum -c "${ARCHIVE_NAME}.tar.gz.sha256")
    echo "  Checksum: VERIFIED"
    # Extract
    tar -xzf "$ARCHIVE_PATH" -C "$TEST_DIR"
    # Verify required files are present
    REQUIRED=(
        "bin/intriqo-engine"
        "control-plane/src/intriqo/api/app.py"
        "control-plane/alembic.ini"
        "control-plane/alembic/versions"
        "agents/src/intriqo_agents/orchestrator/main.py"
        "frontend/dist/index.html"
        "infrastructure/systemd/intriqo.target"
        "infrastructure/nginx/intriqo.conf"
        "infrastructure/postgres/runtime-role.sql"
        "infrastructure/docker/intriqo-postgres.yml"
        "infrastructure/docker/postgres-init/01-create-roles.sh"
        "scripts/intriqo-renew.py"
        "scripts/intriqo-spool.py"
        "scripts/run-agent.py"
        "scripts/identity-admin.py"
        "scripts/deployment/install.sh"
        "scripts/deployment/preflight.sh"
        "scripts/check-credential-fresh.sh"
        "scripts/check-renew-complete.sh"
        "infrastructure/systemd/intriqo.slice"
        "infrastructure/systemd/intriqo-tmpfiles.conf"
        "docs/deployment/dell-installation-runbook.md"
    )
    missing=0
    for f in "${REQUIRED[@]}"; do
        path="$TEST_DIR/${ARCHIVE_NAME}/$f"
        if [[ -e "$path" ]]; then
            echo "  PRESENT  $f"
        else
            echo "  MISSING  $f" >&2
            missing=$((missing + 1))
        fi
    done
    # Engine binary smoke test
    "$TEST_DIR/${ARCHIVE_NAME}/bin/intriqo-engine" \
        --synthetic --synthetic-packets 1 --sink file --output /dev/null 2>/dev/null \
        && echo "  ENGINE   smoke test PASSED" \
        || { echo "  ENGINE   smoke test FAILED" >&2; missing=$((missing + 1)); }
    rm -rf "$TEST_DIR"
    if [[ "$missing" -gt 0 ]]; then
        echo "ERROR: $missing required files missing from archive" >&2; exit 1
    fi
    echo "  Extraction test: PASSED ($missing missing)"
fi

# Save the manifest's SHA-256 into the manifest itself
MANIFEST_SHA=$(sha256sum "$MANIFEST_PATH" | awk '{print $1}')
echo "{\"manifest_sha256\": \"$MANIFEST_SHA\"}" >> "$MANIFEST_PATH"
