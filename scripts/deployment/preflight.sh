#!/usr/bin/env bash
# INTRIQO deployment preflight — non-destructive system readiness check.
#
# This script checks whether the target host meets deployment requirements.
# It NEVER installs packages, creates accounts, modifies configuration,
# starts services, opens ports, or changes firewall rules.
#
# Target platform: Ubuntu 24.04+ (tested against Ubuntu 26.04.1 LTS, kernel 7.x,
#   glibc 2.43, Python 3.14.4, Docker 27+, systemd 257+, cgroup v2)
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

# Compare two version strings (dot-separated integers).
# Returns 0 if $1 >= $2, 1 otherwise.
version_gte() {
    local IFS=.
    local -a a=($1) b=($2)
    local i
    for ((i=0; i < ${#b[@]}; i++)); do
        local av=${a[i]:-0} bv=${b[i]:-0}
        (( av > bv )) && return 0
        (( av < bv )) && return 1
    done
    return 0
}

echo "=== INTRIQO Deployment Preflight ==="
echo "Host    : $(uname -n)"
echo "Date    : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Kernel  : $(uname -r)"
echo ""

# ── Operating system ──────────────────────────────────────────────────────────
section "Operating system"

ARCH=$(uname -m)
if [[ "$ARCH" == "x86_64" ]]; then
    check $PASS "Architecture: x86_64"
else
    check $FAIL "Architecture: $ARCH (expected x86_64)"
fi

if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    check $PASS "OS detected: $PRETTY_NAME"

    # Require Ubuntu 24.04 or later (VERSION_ID is e.g. "24.04" or "26.04")
    if [[ "${ID:-}" == "ubuntu" ]]; then
        OS_VER="${VERSION_ID:-0}"
        if version_gte "$OS_VER" "24.04"; then
            check $PASS "Ubuntu version: $OS_VER (>= 24.04 required)"
        else
            check $FAIL "Ubuntu version: $OS_VER (24.04 LTS or later required; engine ABI was verified on 24.04+)"
        fi
    else
        check $WARN "Non-Ubuntu OS: $ID — engine ABI and Python availability not verified on this distribution"
    fi
else
    check $WARN "Cannot determine OS (/etc/os-release missing)"
fi

# ── Kernel / cgroup ───────────────────────────────────────────────────────────
section "Kernel and cgroup"

KERNEL_VER=$(uname -r | grep -oE '^[0-9]+\.[0-9]+' || echo "0.0")
if version_gte "$KERNEL_VER" "5.8"; then
    check $PASS "Kernel: $(uname -r) (>= 5.8 required for cgroup v2 + BPF)"
else
    check $FAIL "Kernel: $(uname -r) — 5.8+ required for unified cgroup hierarchy"
fi

# cgroup v2 (unified hierarchy) is required for MemoryMax/CPUQuota enforcement
# in intriqo.slice.  Check /sys/fs/cgroup/cgroup.controllers (v2 only).
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    check $PASS "cgroup v2 (unified hierarchy) active"
elif mountpoint -q /sys/fs/cgroup/unified 2>/dev/null; then
    check $WARN "cgroup v2 mounted at /unified but not default — verify systemd uses unified hierarchy"
else
    check $FAIL "cgroup v2 not detected — MemoryMax/CPUQuota slice limits will not be enforced"
fi

# ── systemd ───────────────────────────────────────────────────────────────────
section "systemd"

if command -v systemctl &>/dev/null; then
    SD_VERSION=$(systemctl --version 2>/dev/null | head -1 | grep -oE '[0-9]+' | head -1 || echo "0")
    if [[ "${SD_VERSION:-0}" -ge 245 ]]; then
        check $PASS "systemd version: $SD_VERSION (>= 245 required for slice + hardening directives)"
    elif [[ "${SD_VERSION:-0}" -ge 232 ]]; then
        check $WARN "systemd version: $SD_VERSION — ProtectClock/ProtectKernelLogs require >= 245; some hardening will be silently ignored"
    else
        check $FAIL "systemd version: $SD_VERSION — 245+ required"
    fi
else
    check $FAIL "systemctl not found — systemd required for INTRIQO service management"
fi

# ── CPU compatibility ──────────────────────────────────────────────────────────
section "CPU compatibility"

if grep -q "sse4_2" /proc/cpuinfo 2>/dev/null; then
    check $PASS "SSE4.2 supported (required for engine)"
else
    check $FAIL "SSE4.2 not found in /proc/cpuinfo (engine may not start)"
fi

if grep -q "avx" /proc/cpuinfo 2>/dev/null; then
    check $PASS "AVX present (engine uses x86-64 baseline; AVX not required but available)"
else
    check $WARN "AVX not present — engine built with -march=x86-64 baseline; should still run"
fi

CPU_CORES=$(nproc 2>/dev/null || echo 0)
if [[ "$CPU_CORES" -ge 4 ]]; then
    check $PASS "CPU logical cores: $CPU_CORES"
else
    check $WARN "CPU logical cores: $CPU_CORES (4+ recommended for 4-worker deployment)"
fi

# ── C library (glibc) ─────────────────────────────────────────────────────────
section "C library (glibc)"

# Engine binary requires glibc >= 2.34 (verified in Phase 8.6A Task 2).
# Minimum safe target is glibc 2.34; Dell target ships 2.43.
GLIBC_VERSION=""
if command -v ldd &>/dev/null; then
    GLIBC_VERSION=$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+$' || echo "")
fi
if [[ -z "$GLIBC_VERSION" ]]; then
    # Fallback: check the libc.so itself
    GLIBC_VERSION=$(strings /lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | grep -oE 'GNU C Library.*[0-9]+\.[0-9]+' | grep -oE '[0-9]+\.[0-9]+$' | head -1 || echo "")
fi

if [[ -n "$GLIBC_VERSION" ]]; then
    if version_gte "$GLIBC_VERSION" "2.34"; then
        check $PASS "glibc version: $GLIBC_VERSION (>= 2.34 required by engine binary)"
    else
        check $FAIL "glibc version: $GLIBC_VERSION — engine requires >= 2.34 (uses GLIBC_2.34 symbols)"
    fi
else
    check $WARN "Cannot determine glibc version — verify manually: ldd --version"
fi

# ── C++ library (libstdc++ / GLIBCXX) ─────────────────────────────────────────
section "C++ standard library (libstdc++)"

# Engine binary requires GLIBCXX_3.4.32 (verified in Phase 8.6A Task 2).
# libstdc++.so.6 ships with GCC; GLIBCXX_3.4.32 first appeared in GCC 13.
LIBSTDCXX_PATH=$(ldconfig -p 2>/dev/null | grep 'libstdc++.so.6' | awk '{print $NF}' | head -1 || echo "")

if [[ -z "$LIBSTDCXX_PATH" ]]; then
    LIBSTDCXX_PATH=$(find /usr/lib /lib 2>/dev/null -name "libstdc++.so.6" | head -1 || echo "")
fi

if [[ -n "$LIBSTDCXX_PATH" ]]; then
    # Extract the highest GLIBCXX_x.y.z version symbol present in the library
    GLIBCXX_MAX=$(strings "$LIBSTDCXX_PATH" 2>/dev/null \
        | grep -oE 'GLIBCXX_[0-9]+\.[0-9]+(\.[0-9]+)?' \
        | sed 's/GLIBCXX_//' \
        | sort -V \
        | tail -1 || echo "")
    if [[ -n "$GLIBCXX_MAX" ]]; then
        if version_gte "$GLIBCXX_MAX" "3.4.32"; then
            check $PASS "GLIBCXX max version: $GLIBCXX_MAX (>= 3.4.32 required)"
        else
            check $FAIL "GLIBCXX max version: $GLIBCXX_MAX — engine requires GLIBCXX_3.4.32 (GCC 13+; install libstdc++6 from Ubuntu 24.04+ or noble-backports)"
        fi
    else
        check $WARN "Cannot parse GLIBCXX symbols from $LIBSTDCXX_PATH — verify manually"
    fi
    check $PASS "libstdc++.so.6 found: $LIBSTDCXX_PATH"
else
    check $FAIL "libstdc++.so.6 not found (required by engine; install libstdc++6)"
fi

# ── Memory ────────────────────────────────────────────────────────────────────
section "Memory"

TOTAL_MEM_KB=$(grep MemTotal /proc/meminfo 2>/dev/null | awk '{print $2}')
TOTAL_MEM_MB=$((TOTAL_MEM_KB / 1024))
AVAIL_MEM_KB=$(grep MemAvailable /proc/meminfo 2>/dev/null | awk '{print $2}')
AVAIL_MEM_MB=$((AVAIL_MEM_KB / 1024))

if [[ "$TOTAL_MEM_MB" -ge 10240 ]]; then
    check $PASS "Total memory: ${TOTAL_MEM_MB} MiB"
elif [[ "$TOTAL_MEM_MB" -ge 8192 ]]; then
    check $WARN "Total memory: ${TOTAL_MEM_MB} MiB (10+ GiB recommended for Dell coexistence)"
else
    check $FAIL "Total memory: ${TOTAL_MEM_MB} MiB (insufficient for INTRIQO + existing application)"
fi

# After existing app (~1 GiB Kibolens) + system overhead (~2 GiB),
# INTRIQO needs ~4 GiB (slice budget) + ~512 MiB DB container = ~4.5 GiB.
if [[ "$AVAIL_MEM_MB" -ge 4608 ]]; then
    check $PASS "Available memory: ${AVAIL_MEM_MB} MiB (>= 4608 MiB needed)"
elif [[ "$AVAIL_MEM_MB" -ge 3072 ]]; then
    check $WARN "Available memory: ${AVAIL_MEM_MB} MiB — reduce worker count or existing-app footprint before starting INTRIQO"
else
    check $FAIL "Available memory: ${AVAIL_MEM_MB} MiB — insufficient; INTRIQO services will be OOM-killed under load"
fi

# ── Disk space ────────────────────────────────────────────────────────────────
section "Disk space"

# Probe /var/lib/intriqo first (created by create-layout.sh), fall back to /var, then /.
for probe_path in /var/lib/intriqo /var /; do
    if df -BG "$probe_path" &>/dev/null; then
        AVAIL_GB=$(df -BG "$probe_path" | tail -1 | awk '{print $4}' | tr -d G)
        PROBE_USED="$probe_path"
        break
    fi
done

if [[ "${AVAIL_GB:-0}" -ge 20 ]]; then
    check $PASS "Available disk on $PROBE_USED: ${AVAIL_GB} GiB"
elif [[ "${AVAIL_GB:-0}" -ge 10 ]]; then
    check $WARN "Available disk on $PROBE_USED: ${AVAIL_GB} GiB (20+ GiB recommended for logs, DB, and backups)"
else
    check $FAIL "Available disk on ${PROBE_USED:-/}: ${AVAIL_GB:-unknown} GiB — insufficient"
fi

# ── Python runtime ────────────────────────────────────────────────────────────
section "Python runtime"

PYTHON_BIN=""
for py_candidate in /usr/bin/python3.14 python3.14; do
    if command -v "$py_candidate" &>/dev/null; then
        PYTHON_BIN=$(command -v "$py_candidate")
        break
    fi
done

if [[ -n "$PYTHON_BIN" ]]; then
    PY_VERSION=$("$PYTHON_BIN" --version 2>&1)
    check $PASS "python3.14 found: $PY_VERSION ($PYTHON_BIN)"

    # Verify exact minor version: requires 3.14.x
    PY_MINOR=$("$PYTHON_BIN" -c "import sys; print(sys.version_info.minor)" 2>/dev/null || echo "0")
    if [[ "${PY_MINOR:-0}" -ge 14 ]]; then
        check $PASS "Python minor version: 3.$PY_MINOR (>= 3.14 required)"
    else
        check $FAIL "Python minor version: 3.$PY_MINOR — 3.14+ required; install python3.14 from deadsnakes PPA or system package"
    fi

    # Verify venv module is available (required by install.sh)
    if "$PYTHON_BIN" -m venv --help &>/dev/null; then
        check $PASS "Python venv module available (python3.14 -m venv)"
    else
        check $FAIL "Python venv module missing — install python3.14-venv package"
    fi

    # Verify pip is bootstrappable (ensurepip)
    if "$PYTHON_BIN" -m ensurepip --version &>/dev/null 2>&1; then
        check $PASS "Python ensurepip available (venv pip bootstrapping OK)"
    else
        check $WARN "ensurepip not available — pip may need manual installation inside venv (install python3.14-venv or python3-pip)"
    fi
else
    # Try generic python3 as a fallback for the warning message
    if command -v python3 &>/dev/null; then
        PY_FALLBACK=$(python3 --version 2>&1)
        check $FAIL "python3.14 not found — found $PY_FALLBACK; install python3.14 (Ubuntu: add deadsnakes PPA or use system package on 26.04)"
    else
        check $FAIL "No Python found — install python3.14"
    fi
fi

# ── Runtime shared libraries ──────────────────────────────────────────────────
section "Runtime libraries"

# libpcap.so.0.8 — required by the engine for packet capture
# libstdc++.so.6 — already checked in the GLIBCXX section above
LIBPCAP_PATH=""
if ldconfig -p 2>/dev/null | grep -q "libpcap.so.0.8"; then
    LIBPCAP_PATH=$(ldconfig -p 2>/dev/null | grep "libpcap.so.0.8" | awk '{print $NF}' | head -1)
    check $PASS "libpcap.so.0.8 found: $LIBPCAP_PATH"
elif find /usr/lib /lib 2>/dev/null | grep -q "libpcap.so.0.8"; then
    LIBPCAP_PATH=$(find /usr/lib /lib 2>/dev/null -name "libpcap.so.0.8" | head -1)
    check $PASS "libpcap.so.0.8 found (via find): $LIBPCAP_PATH"
else
    check $FAIL "libpcap.so.0.8 not found — install libpcap0.8 (Ubuntu: apt install libpcap0.8)"
fi

# Log the libpcap runtime version if discoverable
if [[ -n "$LIBPCAP_PATH" ]]; then
    PCAP_VERSION=$(strings "$LIBPCAP_PATH" 2>/dev/null | grep -oE 'libpcap version [0-9.]+' | head -1 || echo "")
    [[ -n "$PCAP_VERSION" ]] && check $PASS "libpcap runtime: $PCAP_VERSION"
fi

# libm, libgcc_s — present on any functional Linux; warn only
for lib in libm.so.6 libgcc_s.so.1 libc.so.6; do
    if ldconfig -p 2>/dev/null | grep -q "$lib"; then
        : # present — skip verbose output to keep report concise
    else
        check $WARN "Standard library $lib not in ldconfig cache — verify system integrity"
    fi
done

# ── Docker ────────────────────────────────────────────────────────────────────
section "Docker"

# INTRIQO PostgreSQL 17 runs as a Docker Compose project (intriqo-db).
# Docker Engine must be installed and the daemon must be running.
if command -v docker &>/dev/null; then
    DOCKER_VER=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo "")
    if [[ -n "$DOCKER_VER" ]]; then
        check $PASS "Docker daemon reachable, version: $DOCKER_VER"
        # Recommend Docker 24+ for Compose v2 and healthcheck reliability
        if version_gte "$DOCKER_VER" "24.0"; then
            check $PASS "Docker version >= 24.0"
        else
            check $WARN "Docker version $DOCKER_VER — 24.0+ recommended for compose v2 reliability"
        fi
    else
        check $FAIL "Docker installed but daemon not reachable (is docker.service running? Is current user in docker group?)"
    fi
else
    check $FAIL "docker not found — install Docker Engine (required for PostgreSQL 17 container)"
fi

# Docker Compose v2 (docker compose, not docker-compose)
if docker compose version &>/dev/null 2>&1; then
    DC_VER=$(docker compose version --short 2>/dev/null || echo "unknown")
    check $PASS "Docker Compose v2 available: $DC_VER"
elif command -v docker-compose &>/dev/null; then
    DC_VER=$(docker-compose version --short 2>/dev/null || echo "unknown")
    check $WARN "Only docker-compose v1 found ($DC_VER) — INTRIQO uses 'docker compose' v2 syntax; install docker-compose-plugin"
else
    check $FAIL "docker compose not found — install docker-compose-plugin"
fi

# ── PostgreSQL client (for migrations and admin) ───────────────────────────────
section "PostgreSQL client"

# The database runs in Docker; the host only needs psql for migrations (alembic
# can use the Python asyncpg driver without psql) and manual admin.
if command -v psql &>/dev/null; then
    PG_CLIENT_VER=$(psql --version 2>&1 | head -1)
    check $PASS "psql client found: $PG_CLIENT_VER (useful for manual DB administration)"
    PG_MAJOR=$(echo "$PG_CLIENT_VER" | grep -oE "[0-9]+" | head -1)
    if [[ "${PG_MAJOR:-0}" -ge 16 ]]; then
        check $PASS "psql client version >= 16"
    else
        check $WARN "psql client version $PG_MAJOR — 16+ preferred (server is PG 17 in Docker)"
    fi
else
    check $WARN "psql not installed — not required for startup (Alembic uses asyncpg); useful for manual DB inspection (apt install postgresql-client)"
fi

# ── Port availability ──────────────────────────────────────────────────────────
section "Port availability"

check_port() {
    local port=$1 service=$2
    if ss -tlnp 2>/dev/null | grep -q ":${port}[[:space:]]" || \
       ss -tlnp 2>/dev/null | grep -q ":${port}$"; then
        check $FAIL "Port $port in use ($service needs it)"
    else
        check $PASS "Port $port available ($service)"
    fi
}
check_port 18000  "intriqo-api (uvicorn)"
check_port 18443  "intriqo-proxy (nginx HTTPS management)"
check_port 15432  "intriqo-postgres (Docker DB, loopback)"
check_port 11435  "intriqo-ollama-tunnel (optional LLM endpoint)"

# ── Service accounts ───────────────────────────────────────────────────────────
section "Service accounts"

for acct in intriqo-api intriqo-engine intriqo-inv intriqo-ti intriqo-cor intriqo-res intriqo-proxy intriqo-backup; do
    if id "$acct" &>/dev/null; then
        check $PASS "Account exists: $acct"
    else
        check $FAIL "Account missing: $acct (run provision-users.sh)"
    fi
done

# ── Existing application coexistence ──────────────────────────────────────────
section "Existing application coexistence"

check $WARN "Cannot verify existing application resource usage without server access"
check $WARN "Measure existing app CPU/RAM/disk BEFORE deployment to verify headroom"
check $WARN "Confirm no port conflicts with existing application services (run 'ss -tlnp' on Dell)"
# Verify Docker projects don't share network namespaces by checking project names
if command -v docker &>/dev/null && docker ps &>/dev/null 2>&1; then
    DOCKER_PROJECTS=$(docker ps --format '{{.Labels}}' 2>/dev/null \
        | grep -oE 'com.docker.compose.project=[^,}]+' \
        | sort -u | sed 's/com.docker.compose.project=//' || echo "")
    if [[ -n "$DOCKER_PROJECTS" ]]; then
        if echo "$DOCKER_PROJECTS" | grep -qi "intriqo-db"; then
            check $PASS "Docker project 'intriqo-db' already running"
        else
            check $WARN "Docker projects running: $(echo "$DOCKER_PROJECTS" | tr '\n' ' ') — 'intriqo-db' not yet started (expected before first INTRIQO start)"
        fi
    fi
fi

# ── Credential files ──────────────────────────────────────────────────────────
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
            check $FAIL "Credential file: $(basename "$cred_file") has mode $PERMS (expected 640 or 600)"
        fi
    else
        check $WARN "Credential file missing: $cred_file (run provision-credentials.sh)"
    fi
done

# ── Configuration files ───────────────────────────────────────────────────────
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

# ── Release artifacts ─────────────────────────────────────────────────────────
section "Release artifacts"

ENGINE_BIN=/opt/intriqo/current/bin/intriqo-engine
if [[ -x "$ENGINE_BIN" ]]; then
    ENGINE_SHA=$(sha256sum "$ENGINE_BIN" | awk '{print $1}')
    check $PASS "Engine binary: $ENGINE_BIN (SHA256: ${ENGINE_SHA:0:16}...)"
    # Verify the binary can at least load (ldd exit 0 means no missing libs)
    if ldd "$ENGINE_BIN" &>/dev/null 2>&1; then
        MISSING=$(ldd "$ENGINE_BIN" 2>/dev/null | grep "not found" || true)
        if [[ -z "$MISSING" ]]; then
            check $PASS "Engine binary: all shared libraries resolved"
        else
            check $FAIL "Engine binary: missing shared libraries: $MISSING"
        fi
    fi
elif [[ -f /opt/intriqo/current/bin/intriqo-engine ]]; then
    check $FAIL "Engine binary not executable: $ENGINE_BIN"
else
    check $WARN "Engine binary not installed: $ENGINE_BIN (run install.sh)"
fi

VENV_PYTHON=/opt/intriqo/current/venvs/control-plane/bin/python
if [[ -x "$VENV_PYTHON" ]]; then
    VENV_VERSION=$("$VENV_PYTHON" --version 2>&1)
    check $PASS "Control plane venv: $VENV_VERSION"
    # Quick import smoke test
    if "$VENV_PYTHON" -c "from intriqo.api.app import create_app" &>/dev/null 2>&1; then
        check $PASS "Control plane import: intriqo.api.app OK"
    else
        check $FAIL "Control plane import failed — venv may be incomplete (re-run install.sh)"
    fi
else
    check $WARN "Control plane venv not installed: $VENV_PYTHON (run install.sh)"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "── Summary ──"
TOTAL=${#RESULTS[@]}
PASSED=$((TOTAL - FAILED - WARNED))
echo "  Total  : $TOTAL checks"
echo "  Passed : $PASSED"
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
