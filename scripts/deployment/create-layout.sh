#!/usr/bin/env bash
# Create the INTRIQO deployment directory structure on the target server.
# Run as root after provision-users.sh.
#
# Directory layout:
#
#   /opt/intriqo/
#     releases/
#       <version>/          Versioned immutable release (read-only for services)
#         control-plane/    Python package source (editable install)
#         agents/           Python package source
#         venvs/
#           control-plane/  Virtualenv for control-plane
#           agents/         Virtualenv for agents (all workers share it)
#         bin/
#           intriqo-engine  Release binary (copied here)
#         frontend/
#           dist/           Built static assets (read-only)
#         scripts/
#           run-agent.py    Environment isolation wrapper (from repo)
#     current -> releases/<version>  (symlink, updated at deploy time)
#
#   /etc/intriqo/
#     api.env               Control Plane environment (non-secret settings)
#     worker-common.env     Shared worker settings (INTRIQO_CONTROL_PLANE_URL)
#     secrets/              Credential files (mode 0600, service-specific ownership)
#       api-signing-key     JWT_SECRET_KEY for intriqo-api
#       database.env        DATABASE_URL for intriqo-api
#       engine-token        INTRIQO_CONTROL_PLANE_TOKEN for intriqo-engine
#       inv-token           INTRIQO_AGENT_TOKEN for intriqo-inv
#       ti-token            INTRIQO_AGENT_TOKEN for intriqo-ti
#       cor-token           INTRIQO_AGENT_TOKEN for intriqo-cor
#       res-token           INTRIQO_AGENT_TOKEN for intriqo-res
#     tls/                  nginx TLS material (future, Phase 8.3)
#
#   /var/lib/intriqo/
#     state/                Persistent runtime state
#     ml/                   ML worker output (ledger, anomalies)
#     backups/              PostgreSQL dump location
#
#   /var/log/intriqo/       Service log files (writable by intriqo-svc group)
#
#   /run/intriqo/           PID files (tmpfs, cleared on reboot)
#
# Usage: sudo scripts/deployment/create-layout.sh [--dry-run] [--version VERSION]
#
set -euo pipefail

DRY_RUN=false
VERSION=${INTRIQO_VERSION:-0.1.0}

while (($#)); do
    case "$1" in
        --dry-run) DRY_RUN=true; shift ;;
        --version) VERSION=$2; shift 2 ;;
        *) echo "create-layout: unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: must run as root" >&2; exit 1; }

run() {
    if [[ "$DRY_RUN" == true ]]; then
        echo "DRY-RUN: $*"
    else
        "$@"
    fi
}

# Verify required accounts exist
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy intriqo-backup; do
    if ! id "$acct" &>/dev/null; then
        echo "ERROR: Account '$acct' does not exist. Run provision-users.sh first." >&2
        exit 1
    fi
done

RELEASE_DIR="/opt/intriqo/releases/$VERSION"

echo "=== INTRIQO deployment directory layout ==="
[[ "$DRY_RUN" == true ]] && echo "(DRY-RUN mode)"
echo "Version: $VERSION"
echo ""

# /opt/intriqo — application code, venvs, binaries
run mkdir -p "$RELEASE_DIR/control-plane"
run mkdir -p "$RELEASE_DIR/agents"
run mkdir -p "$RELEASE_DIR/venvs"
run mkdir -p "$RELEASE_DIR/bin"
run mkdir -p "$RELEASE_DIR/frontend/dist"
run mkdir -p "$RELEASE_DIR/scripts"
run chown -R root:root /opt/intriqo
run chmod 755 /opt/intriqo
run chmod -R 755 "$RELEASE_DIR"
# Venv dirs are owned by root:root, read-only for service accounts (they don't need to write)
run chmod 755 "$RELEASE_DIR/venvs"

# /etc/intriqo — configuration (not secrets)
run mkdir -p /etc/intriqo/secrets
run mkdir -p /etc/intriqo/tls
run chown root:root /etc/intriqo
run chmod 755 /etc/intriqo

# Secrets dir: root-owned, only accessible via individual file permissions
run chown root:root /etc/intriqo/secrets
run chmod 711 /etc/intriqo/secrets   # traverse but not list; file perms control access

# TLS dir: intriqo-proxy needs cert+key
# cert (server.crt): mode 0644 root:root — readable by all
# key  (server.key): mode 0640 root:intriqo-proxy — readable only by nginx worker
run chown root:intriqo-proxy /etc/intriqo/tls
run chmod 750 /etc/intriqo/tls

# /var/lib/intriqo — persistent state
run mkdir -p /var/lib/intriqo/state
run mkdir -p /var/lib/intriqo/ml/ledger
run mkdir -p /var/lib/intriqo/ml/anomalies
run mkdir -p /var/lib/intriqo/backups

run chown root:root /var/lib/intriqo
run chmod 755 /var/lib/intriqo

# State directory: readable/writable by intriqo-api for workflow/session state
run chown intriqo-api:intriqo-svc /var/lib/intriqo/state
run chmod 750 /var/lib/intriqo/state

# Engine event output directory (written by intriqo-engine, read by intriqo-spool)
run mkdir -p /var/lib/intriqo/engine
run chown intriqo-engine:intriqo-engine /var/lib/intriqo/engine
run chmod 750 /var/lib/intriqo/engine

# Spool database directory (Phase 8.4)
run mkdir -p /var/lib/intriqo/spool
run chown intriqo-engine:intriqo-engine /var/lib/intriqo/spool
run chmod 750 /var/lib/intriqo/spool

# ML output: writable by intriqo-api (the ML worker runs under it)
run chown intriqo-api:intriqo-api /var/lib/intriqo/ml
run chown intriqo-api:intriqo-api /var/lib/intriqo/ml/ledger
run chown intriqo-api:intriqo-api /var/lib/intriqo/ml/anomalies
run chmod 750 /var/lib/intriqo/ml
run chmod 750 /var/lib/intriqo/ml/ledger
run chmod 750 /var/lib/intriqo/ml/anomalies

# Backups: writable by intriqo-backup (dedicated backup account).
# The backup service runs as intriqo-backup, not root.
# /etc/intriqo/secrets/database.env must be readable by intriqo-backup
# (mode 0640 root:intriqo-backup — set in provision-credentials.sh).
run chown intriqo-backup:intriqo-backup /var/lib/intriqo/backups
run chmod 700 /var/lib/intriqo/backups

# /var/log/intriqo — log files (each service writes its own)
run mkdir -p /var/log/intriqo
run chown root:intriqo-svc /var/log/intriqo
run chmod 775 /var/log/intriqo   # group-writable; all service accounts are in intriqo-svc

# /run/intriqo — PID files (systemd manages this via RuntimeDirectory=)
# Created by systemd at service start; listed here for reference only.
echo ""
echo "=== Layout created ==="
echo ""
echo "Release directory : $RELEASE_DIR"
echo "Config dir        : /etc/intriqo/"
echo "Secrets dir       : /etc/intriqo/secrets/  (mode 711 — no listing)"
echo "State dir         : /var/lib/intriqo/state/"
echo "Log dir           : /var/log/intriqo/"
echo "PID dir           : /run/intriqo/ (created by systemd RuntimeDirectory)"
echo ""
echo "Next: copy release artifacts into $RELEASE_DIR, then"
echo "      run scripts/deployment/provision-credentials.sh"
