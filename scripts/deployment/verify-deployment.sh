#!/usr/bin/env bash
# Verify INTRIQO deployment health after installation.
# Non-destructive — only reads state, never modifies it.
#
# Usage: scripts/deployment/verify-deployment.sh [--api-url URL]
#
set -euo pipefail

API_URL=${INTRIQO_API_URL:-http://127.0.0.1:18000}
PASS=0; FAIL=1; WARN=2
FAILED=0

check() {
    local level=$1 label=$2
    case "$level" in
        $PASS) printf "  ✓  %s\n" "$label" ;;
        $FAIL) printf "  ✗  %s\n" "$label"; FAILED=$((FAILED+1)) ;;
        $WARN) printf "  ⚠  %s\n" "$label" ;;
    esac
}

echo "=== INTRIQO deployment verification ==="
echo "API URL: $API_URL"
echo ""

echo "── Service status ──"
for unit in intriqo-api intriqo-engine "intriqo-worker@inv" "intriqo-worker@ti" \
            "intriqo-worker@cor" "intriqo-worker@res"; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
        check $PASS "$unit: active"
    else
        STATE=$(systemctl is-active "$unit" 2>/dev/null || echo "unknown")
        check $FAIL "$unit: $STATE"
    fi
done

echo ""
echo "── API health ──"
# Liveness
if curl --fail --silent --max-time 5 "$API_URL/live" >/dev/null 2>&1; then
    check $PASS "Liveness: /live returns 200"
else
    check $FAIL "Liveness: /live unreachable"
fi

# Readiness
READY_RESP=$(curl --fail --silent --max-time 10 "$API_URL/ready" 2>/dev/null || echo '{}')
READY_STATUS=$(echo "$READY_RESP" | python3 -c "import json,sys; print(json.load(sys.stdin).get('status','error'))" 2>/dev/null || echo "parse-error")
if [[ "$READY_STATUS" == "ready" ]]; then
    check $PASS "Readiness: /ready → ready"
else
    check $FAIL "Readiness: /ready → $READY_STATUS"
    echo "  Response: $READY_RESP"
fi

echo ""
echo "── Active release ──"
CURRENT=$(readlink /opt/intriqo/current 2>/dev/null || echo "not set")
check $PASS "Active release: $CURRENT"

echo ""
echo "── Credential file freshness ──"
for cred in engine-token inv-token ti-token cor-token res-token; do
    CRED_FILE="/etc/intriqo/secrets/$cred"
    if [[ -f "$CRED_FILE" ]]; then
        AGE_SECS=$(( $(date +%s) - $(stat -c %Y "$CRED_FILE") ))
        AGE_MINS=$(( AGE_SECS / 60 ))
        if [[ "$AGE_MINS" -lt 10 ]]; then
            check $PASS "$cred: issued ${AGE_MINS}m ago"
        elif [[ "$AGE_MINS" -lt 15 ]]; then
            check $WARN "$cred: issued ${AGE_MINS}m ago (may be near expiry)"
        else
            check $FAIL "$cred: issued ${AGE_MINS}m ago (likely expired — re-run provision-credentials.sh)"
        fi
    else
        check $FAIL "$cred: file not found"
    fi
done

echo ""
if [[ "$FAILED" -gt 0 ]]; then
    echo "RESULT: $FAILED check(s) FAILED"
    exit 1
else
    echo "RESULT: All checks passed"
fi
