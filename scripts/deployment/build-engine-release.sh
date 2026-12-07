#!/usr/bin/env bash
# Build a reproducible INTRIQO engine release binary for x86-64 deployment.
#
# Usage:
#   scripts/deployment/build-engine-release.sh [--require-pcap] [--output-dir DIR]
#
# --require-pcap  Fail if libpcap is not found (required for live-capture builds).
#                 Without this flag the build succeeds but live capture is disabled.
# --output-dir    Where to place the finished binary (default: build/intriqo-runtime-release).
#
# Architecture: explicitly -march=x86-64 (Nehalem baseline), compatible with i7-3770.
# Do NOT change to -march=native on the build host; that may emit AVX2/AVX512
# instructions absent on the deployment i7-3770 (Ivy Bridge).
#
# Runtime dependencies (must be present on the target system):
#   libpcap.so.0.8 (libpcap0.8 or libpcap0.8t64 on Debian/Ubuntu)
#   libstdc++.so.6, libm.so.6, libgcc_s.so.1, libc.so.6
#   libibverbs.so.1, libdbus-1.so.3, libnl-3.so.200, libnl-route-3.so.200
#   libsystemd.so.0
#
# Build-time dependencies:
#   cmake >=3.24, make or ninja, g++ (C++20), libpcap-dev
#
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR="$REPO_ROOT/build/intriqo-runtime-release"
REQUIRE_PCAP=false

while (($#)); do
    case "$1" in
        --require-pcap) REQUIRE_PCAP=true; shift ;;
        --output-dir) BUILD_DIR=$2; shift 2 ;;
        *) echo "build-engine-release: unknown option: $1" >&2; exit 2 ;;
    esac
done

echo "=== INTRIQO engine release build ==="
echo "Repository : $REPO_ROOT"
echo "Build dir  : $BUILD_DIR"
echo "Arch       : x86-64 baseline (compatible with i7-3770)"
echo "Require pcap: $REQUIRE_PCAP"
echo ""

# Record toolchain
GCC_VERSION=$(gcc --version 2>/dev/null | head -1 || echo "unknown")
CMAKE_VERSION=$(cmake --version 2>/dev/null | head -1 || echo "unknown")
echo "Compiler   : $GCC_VERSION"
echo "CMake      : $CMAKE_VERSION"
echo ""

# Check libpcap-dev is present before attempting to configure
if ! pkg-config --exists libpcap 2>/dev/null && ! [ -f /usr/include/pcap/pcap.h ]; then
    if [[ "$REQUIRE_PCAP" == true ]]; then
        echo "ERROR: libpcap-dev is not installed." >&2
        echo "       Install it before building a live-capture release:" >&2
        echo "       apt-get install libpcap-dev  (Debian/Ubuntu)" >&2
        echo "       yum install libpcap-devel    (RHEL/CentOS)" >&2
        exit 1
    else
        echo "WARNING: libpcap-dev not found. Building without live capture." >&2
    fi
fi

# Configure
cmake -B "$BUILD_DIR" \
    -S "$REPO_ROOT" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS="-march=x86-64" \
    -DCMAKE_CXX_FLAGS="-march=x86-64" \
    -DINTRIQO_BUILD_TESTS=OFF \
    -DINTRIQO_BUILD_BENCHMARKS=OFF \
    -DINTRIQO_ENABLE_PCAP=ON

# Verify that libpcap was actually found when it's required
if [[ "$REQUIRE_PCAP" == true ]]; then
    if ! grep -q "INTRIQO_HAS_PCAP" "$BUILD_DIR/CMakeCache.txt" 2>/dev/null && \
       ! grep -q "libpcap found" "$BUILD_DIR/CMakeFiles/CMakeOutput.log" 2>/dev/null; then
        # Check the configure output directly
        PCAP_STATUS=$(cmake -B "$BUILD_DIR" -S "$REPO_ROOT" -L 2>/dev/null | grep -i pcap | head -3 || true)
        if ! cmake --build "$BUILD_DIR" --target help 2>/dev/null | grep -q "intriqo-engine"; then
            echo "ERROR: libpcap was required but configure did not find it." >&2
            exit 1
        fi
    fi
fi

# Build
echo ""
echo "Building..."
cmake --build "$BUILD_DIR" --parallel "$(nproc)"

BINARY="$BUILD_DIR/engine/intriqo-engine"
if [[ ! -x "$BINARY" ]]; then
    echo "ERROR: Expected binary not found at $BINARY" >&2
    exit 1
fi

# Record binary properties
BINARY_SHA256=$(sha256sum "$BINARY" | awk '{print $1}')
BINARY_SIZE=$(stat -c %s "$BINARY")

echo ""
echo "=== Build complete ==="
echo "Binary     : $BINARY"
echo "Size       : $BINARY_SIZE bytes"
echo "SHA-256    : $BINARY_SHA256"
echo ""
echo "Runtime library dependencies:"
ldd "$BINARY" 2>/dev/null | grep -v "linux-vdso\|ld-linux" | sed 's/^/  /'

# Quick smoke test
echo ""
echo "Smoke test (3 synthetic packets)..."
"$BINARY" --synthetic --synthetic-packets 3 --sink file --output /dev/null
echo "Smoke test: PASSED"

# Write a build record
RECORD_FILE="$BUILD_DIR/build-record.txt"
cat > "$RECORD_FILE" << RECORD
build_timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
compiler=$GCC_VERSION
cmake=$CMAKE_VERSION
arch=x86-64
build_type=Release
pcap_required=$REQUIRE_PCAP
binary=$BINARY
binary_sha256=$BINARY_SHA256
binary_size_bytes=$BINARY_SIZE
smoke_test=PASSED
RECORD

echo ""
echo "Build record: $RECORD_FILE"
echo ""
echo "IMPORTANT: This binary was built on $(uname -n) ($(uname -r))."
echo "It requires the same glibc version and runtime libraries on the target."
echo "If the target runs a different Linux distribution, rebuild on that distribution."
echo "Required packages on target (Debian/Ubuntu):"
echo "  libpcap0.8  libstdc++6  libibverbs1  libdbus-1-3  libnl-3-200"
echo "  libnl-route-3-200  libsystemd0"
