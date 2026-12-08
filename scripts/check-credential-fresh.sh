#!/bin/sh
# Check that a service credential file contains a non-expired JWT.
# Used as ExecStartPre= in worker service units.
#
# Usage: check-credential-fresh.sh <credential-file> <env-key>
# Example: check-credential-fresh.sh /etc/intriqo/secrets/inv-token INTRIQO_AGENT_TOKEN
#
# Exit 0 — credential exists and has not expired.
# Exit 1 — credential missing, unreadable, malformed, or already expired.
#
# This prevents a worker from starting with an expired token after the server
# has been offline for longer than the token lifetime.  The renewal supervisor
# (intriqo-renew.service) must run before workers so it can refresh the
# credentials — this check provides a final safety gate.
#
# The expiry check decodes the JWT payload using base64 only (no verification).
# Token signature verification is performed by the API on every request.
set -e

CRED_FILE="${1:-}"
ENV_KEY="${2:-}"

if [ -z "$CRED_FILE" ] || [ -z "$ENV_KEY" ]; then
    echo "check-credential-fresh: usage: $0 <credential-file> <env-key>" >&2
    exit 1
fi

if [ ! -f "$CRED_FILE" ]; then
    echo "check-credential-fresh: credential file not found: $CRED_FILE" >&2
    exit 1
fi

# Extract the token value from KEY=VALUE format
TOKEN=$(grep "^${ENV_KEY}=" "$CRED_FILE" 2>/dev/null | cut -d= -f2-)
if [ -z "$TOKEN" ]; then
    echo "check-credential-fresh: key '$ENV_KEY' not found in $CRED_FILE" >&2
    exit 1
fi

# JWT has three dot-separated parts; extract the payload (second part)
PAYLOAD_B64=$(printf '%s' "$TOKEN" | cut -d. -f2)
if [ -z "$PAYLOAD_B64" ]; then
    echo "check-credential-fresh: malformed JWT in $CRED_FILE" >&2
    exit 1
fi

# Add padding and base64-decode the payload.
# Use python3 for reliable base64url decoding and JSON parsing.
EXP=$(python3 -c "
import base64, json, sys
b64 = sys.argv[1]
# Add padding
b64 += '=' * (4 - len(b64) % 4)
try:
    payload = json.loads(base64.urlsafe_b64decode(b64))
    print(payload.get('exp', ''))
except Exception as e:
    print('')
" "$PAYLOAD_B64" 2>/dev/null)

if [ -z "$EXP" ]; then
    echo "check-credential-fresh: cannot read exp claim from $CRED_FILE" >&2
    exit 1
fi

NOW=$(date +%s)
if [ "$EXP" -le "$NOW" ]; then
    EXPIRED_AGO=$(( NOW - EXP ))
    echo "check-credential-fresh: credential in $CRED_FILE expired ${EXPIRED_AGO}s ago — run intriqo-renew or provision-credentials.sh" >&2
    exit 1
fi

REMAINING=$(( EXP - NOW ))
echo "check-credential-fresh: credential OK, expires in ${REMAINING}s"
exit 0
