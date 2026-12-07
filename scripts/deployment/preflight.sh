#!/usr/bin/env bash
# INTRIQO deployment preflight — non-destructive system readiness check.
#
# This script checks whether the target host meets deployment requirements.
# It NEVER installs packages, creates accounts, modifies configuration,
# starts services, opens ports, or changes firewall rules.
#
# Exit codes:
#   0  All required checks passed (warnings may still be present)
#   1  One or more required checks FAILED
#   2  Usage error
#
# Usage:
#   scripts/deployment/preflight.sh [--report-only]
#
#   --report-only  Print results but always exit 0 (useful for auditing).
#
set -uo pipefail

REPORT_ONLY=false
PASS=0
FAIL=1
WARN=2
RESULTS=()
FAILED=0
WARNED=0

while (($#)); do
    case "$1" in
        --report-only) REPORT_ONLY=true; shift ;;
        *) echo "preflight: unknown option: $1" >&2; exit 2 ;;
    esac
done

check() {
    local level=$1 label=$2 detail=${3:-}
    local icon
    case "$level" in
        $PASS) icon="✓ PASS" ;;
        $FAIL) icon="✗ FAIL"; FAILED=$((FAILED+1)) ;;
        $WARN) icon="⚠ WARN"; WARNED=$((WARNED+1)) ;;
    esac
    printf "  %-8s  %s\n" "$icon" "$label"
    [[ -n "$detail" ]] && printf "            %s\n" "$detail"
    RESULTS+=("$level|$label")
}

section() {
    echo ""
    echo "── $1 ──"
}

echo "=== INTRIQO Deployment Preflight ==="
echo "Host    : $(uname -n)"
echo "Date    : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Kernel  : $(uname -r)"
echo ""

# --- OS and architecture ---
section "Operating system"

ARCH=$(uname -m)
if [[ "$ARCH" == "x86_64" ]]; then
    check $PASS "Architecture: x86_64"
else
    check $FAIL "Architecture: $ARCH (expected x86_64)"
fi

if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    check $PASS "OS: $PRETTY_NAME"
else
    check $WARN "Cannot determine OS (/etc/os-release missing)"
fi

# --- CPU compatibility ---
section "CPU compatibility"
if grep -q "sse4_2" /proc/cpuinfo 2>/dev/null; then
    check $PASS "SSE4.2 supported (required for engine)"
else
    check $FAIL "SSE4.2 not found in /proc/cpuinfo (engine may not start)"
fi

if grep -q "avx" /proc/cpuinfo 2>/dev/null; then
    check $PASS "AVX present (engine uses x86-64 baseline; AVX not required)"
else
    check $WARN "AVX not present — engine built with -march=x86-64, should still run"
fi

CPU_CORES=$(nproc 2>/dev/null || echo 0)
if [[ "$CPU_CORES" -ge 4 ]]; then
    check $PASS "CPU cores: $CPU_CORES"
else
    check $WARN "CPU cores: $CPU_CORES (4+ recommended for 4-worker deployment)"
fi

# --- Memory ---
section "Memory"
TOTAL_MEM_KB=$(grep MemTotal /proc/meminfo 2>/dev/null | awk '{print $2}')
TOTAL_MEM_MB=$((TOTAL_MEM_KB / 1024))
if [[ "$TOTAL_MEM_MB" -ge 8192 ]]; then
    check $PASS "Total memory: ${TOTAL_MEM_MB} MB"
elif [[ "$TOTAL_MEM_MB" -ge 6144 ]]; then
    check $WARN "Total memory: ${TOTAL_MEM_MB} MB (8 GB+ recommended; existing app reduces headroom)"
else
    check $FAIL "Total memory: ${TOTAL_MEM_MB} MB (insufficient for coexistence)"
fi

# --- Disk space ---
section "Disk space"
AVAIL_GB=$(df -BG /var/lib/intriqo 2>/dev/null | tail -1 | awk '{print $4}' | tr -d G || \
           df -BG / 2>/dev/null | tail -1 | awk '{print $4}' | tr -d G)
if [[ "${AVAIL_GB:-0}" -ge 20 ]]; then
    check $PASS "Available disk: ${AVAIL_GB} GB"
elif [[ "${AVAIL_GB:-0}" -ge 10 ]]; then
    check $WARN "Available disk: ${AVAIL_GB} GB (20 GB+ recommended)"
else
    check $FAIL "Available disk: ${AVAIL_GB:-unknown} GB (insufficient)"
fi

# --- Python ---
section "Python runtime"
if command -v python3.14 &>/dev/null; then
    PY_VERSION=$(python3.14 --version 2>&1)
    check $PASS "python3.14 found: $PY_VERSION"
elif command -v python3 &>/dev/null; then
    PY_VERSION=$(python3 --version 2>&1)
    check $WARN "python3.14 not found; python3: $PY_VERSION (must verify compatibility)"
else
    check $FAIL "No Python 3.14 found (required for Control Plane and workers)"
fi

# --- Runtime shared libraries ---
section "Runtime libraries"
REQUIRED_LIBS=(libpcap.so.0.8 libstdc++.so.6)
for lib in "${REQUIRED_LIBS[@]}"; do
    if ldconfig -p 2>/dev/null | grep -q "$lib"; then
        check $PASS "Library: $lib"
    elif find /usr/lib /lib 2>/dev/null | grep -q "$lib"; then
        check $PASS "Library: $lib (found via find)"
    else
        check $FAIL "Library missing: $lib"
    fi
done

# --- PostgreSQL ---
section "PostgreSQL"
if command -v psql &>/dev/null; then
    PG_VERSION=$(psql --version 2>&1 | head -1)
    check $PASS "psql found: $PG_VERSION"
    PG_MAJOR=$(echo "$PG_VERSION" | grep -oE "[0-9]+" | head -1)
    if [[ "${PG_MAJOR:-0}" -ge 16 ]]; then
        check $PASS "PostgreSQL version >= 16"
    else
        check $WARN "PostgreSQL $PG_MAJOR found — deployment baseline is 16; test before deploying"
    fi
else
    check $FAIL "psql not found (PostgreSQL client required)"
fi

if pg_isready -h 127.0.0.1 2>/dev/null; then
    check $PASS "PostgreSQL accepting connections on 127.0.0.1"
else
    check $WARN "PostgreSQL not responding on 127.0.0.1 (may need to be started/configured)"
fi

# --- Port availability ---
section "Port availability"
check_port() {
    local port=$1 service=$2
    if ss -tlnp 2>/dev/null | grep -q ":$port " || \
       netstat -tlnp 2>/dev/null | grep -q ":$port "; then
        check $FAIL "Port $port in use ($service needs it)"
    else
        check $PASS "Port $port available ($service)"
    fi
}
check_port 8000  "intriqo-api (uvicorn)"
check_port 443   "intriqo-proxy (nginx HTTPS)"
check_port 80    "intriqo-proxy (nginx HTTP redirect)"

# --- Service accounts ---
section "Service accounts"
for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy; do
    if id "$acct" &>/dev/null; then
        check $PASS "Account exists: $acct"
    else
        check $FAIL "Account missing: $acct (run provision-users.sh)"
    fi
done

# --- Existing application coexistence ---
section "Existing application coexistence"
check $WARN "Cannot verify existing application resource usage without server access"
check $WARN "Measure existing app CPU/RAM/disk BEFORE deployment to verify headroom"
check $WARN "Confirm no port conflicts with existing application services"

# --- Credential files ---
section "Credential files"
for cred_file in \
    /etc/intriqo/secrets/api-signing-key \
    /etc/intriqo/secrets/database.env \
    /etc/intriqo/secrets/engine-token \
    /etc/intriqo/secrets/inv-token \
    /etc/intriqo/secrets/ti-token \
    /etc/intriqo/secrets/cor-token \
    /etc/intriqo/secrets/res-token; do
    if [[ -f "$cred_file" ]]; then
        PERMS=$(stat -c %a "$cred_file" 2>/dev/null)
        if [[ "$PERMS" == "640" || "$PERMS" == "600" ]]; then
            check $PASS "Credential file: $(basename "$cred_file") (mode $PERMS)"
        else
            check $FAIL "Credential file: $(basename "$cred_file") has mode $PERMS (expected 640/600)"
        fi
    else
        check $WARN "Credential file missing: $cred_file (run provision-credentials.sh)"
    fi
done

# --- Configuration files ---
section "Configuration files"
for cfg_file in /etc/intriqo/api.env /etc/intriqo/engine.env /etc/intriqo/worker-common.env; do
    if [[ -f "$cfg_file" ]]; then
        check $PASS "Config exists: $cfg_file"
    else
        check $WARN "Config missing: $cfg_file (run provision-credentials.sh)"
    fi
done

if [[ -f /etc/intriqo/nginx.conf ]]; then
    if nginx -t -c /etc/intriqo/nginx.conf 2>/dev/null; then
        check $PASS "nginx config valid: /etc/intriqo/nginx.conf"
    else
        check $FAIL "nginx config invalid: /etc/intriqo/nginx.conf"
    fi
else
    check $WARN "nginx config missing: /etc/intriqo/nginx.conf (copy from infrastructure/nginx/intriqo.conf)"
fi

# --- Release binary ---
section "Release artifacts"
ENGINE_BIN=/opt/intriqo/current/bin/intriqo-engine
if [[ -x "$ENGINE_BIN" ]]; then
    ENGINE_SHA=$(sha256sum "$ENGINE_BIN" | awk '{print $1}')
    check $PASS "Engine binary: $ENGINE_BIN (SHA256: ${ENGINE_SHA:0:16}...)"
elif [[ -f /opt/intriqo/current/bin/intriqo-engine ]]; then
    check $FAIL "Engine binary not executable: $ENGINE_BIN"
else
    check $WARN "Engine binary not installed: $ENGINE_BIN"
fi

VENV_PYTHON=/opt/intriqo/current/venvs/control-plane/bin/python
if [[ -x "$VENV_PYTHON" ]]; then
    VENV_VERSION=$("$VENV_PYTHON" --version 2>&1)
    check $PASS "Control plane venv: $VENV_VERSION"
else
    check $WARN "Control plane venv not installed: $VENV_PYTHON"
fi

# --- Summary ---
echo ""
echo "── Summary ──"
echo "  Passed : $((${#RESULTS[@]} - FAILED - WARNED))"
echo "  Warned : $WARNED"
echo "  Failed : $FAILED"
echo ""

if [[ "$FAILED" -gt 0 ]]; then
    echo "RESULT: PREFLIGHT FAILED — resolve failures before deploying"
    [[ "$REPORT_ONLY" == true ]] && exit 0 || exit 1
elif [[ "$WARNED" -gt 0 ]]; then
    echo "RESULT: PREFLIGHT PASSED WITH WARNINGS — review warnings before proceeding"
    exit 0
else
    echo "RESULT: PREFLIGHT PASSED"
    exit 0
fi
