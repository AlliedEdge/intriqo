#!/bin/sh
# Gate: verify that the renewal supervisor has completed at least one full
# cycle in which all five enrolled service identities were evaluated and
# their credentials are not expired.
#
# Used as ExecStartPre= in worker and spool service units.  Workers must not
# start until the renewal supervisor has checked all credentials at least
# once; this prevents starting with a credential that was written by
# provision-credentials.sh but was never re-evaluated after a long downtime.
#
# WHAT THIS CHECKS:
#   1. The renewal status file exists at INTRIQO_RENEW_STATUS_FILE.
#   2. The file was written within the last MAX_AGE_SECONDS (default 300 s).
#   3. The "subjects" array contains all five expected service identities.
#   4. No subjects appear in "failed_subjects".
#   5. The minimum credential expiry across all subjects is > 0 (not expired).
#
# WHAT THIS DOES NOT CHECK:
#   - Token signature validity (the API verifies that on each request).
#   - Database connectivity (checked by the API's /ready gate).
#
# TIMEOUTS:
#   The file is written after every renewal cycle (default every 30 s).
#   This script polls for up to MAX_WAIT_SECONDS (default 90 s) to allow
#   the supervisor's first cycle to complete before aborting.
#
# Exit codes:
#   0 — renewal status is confirmed complete and all credentials are fresh
#   1 — timeout or status check failed
#
# Usage: check-renew-complete.sh
# Environment variables:
#   INTRIQO_RENEW_STATUS_FILE   path to renew-status.json (optional override)
#   MAX_WAIT_SECONDS            polling timeout, default 90
#   MAX_AGE_SECONDS             maximum status file age, default 300

set -e

STATUS_FILE="${INTRIQO_RENEW_STATUS_FILE:-/run/intriqo/renew/renew-status.json}"
MAX_WAIT="${MAX_WAIT_SECONDS:-90}"
MAX_AGE="${MAX_AGE_SECONDS:-300}"

EXPECTED_SUBJECTS="engine-ingester inv-worker ti-worker cor-worker response-worker"
EXPECTED_COUNT=5

i=0
while [ "$i" -lt "$MAX_WAIT" ]; do
    # File must exist
    if [ ! -f "$STATUS_FILE" ]; then
        sleep 1
        i=$((i + 1))
        continue
    fi

    # Parse with python3 (available on the Dell target)
    RESULT=$(python3 -c "
import json, sys, time, os

try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
except Exception as e:
    print('parse_error:' + str(e))
    sys.exit(0)

# Check file age
last_cycle = d.get('last_cycle_at', 0)
age = time.time() - last_cycle
max_age = int(sys.argv[2])
if age > max_age:
    print('stale:age=' + str(round(age, 0)))
    sys.exit(0)

# Check subjects
subjects = set(d.get('subjects', []))
expected = set(sys.argv[3].split())
missing = expected - subjects
if missing:
    print('missing_subjects:' + ','.join(sorted(missing)))
    sys.exit(0)

# Check no failed subjects
failed = d.get('failed_subjects', [])
if failed:
    print('failed_subjects:' + ','.join(failed))
    sys.exit(0)

# Check credential expiry
min_exp = d.get('min_expiry_seconds')
if min_exp is None:
    print('no_expiry_data')
    sys.exit(0)
if min_exp <= 0:
    print('credentials_expired:min_expiry=' + str(round(min_exp, 1)))
    sys.exit(0)

print('ok:min_expiry=' + str(round(min_exp, 1)))
" "$STATUS_FILE" "$MAX_AGE" "$EXPECTED_SUBJECTS" 2>/dev/null)

    case "$RESULT" in
        ok:*)
            echo "check-renew-complete: $RESULT"
            exit 0
            ;;
        stale:*|missing_subjects:*|no_expiry_data)
            # Not ready yet — keep waiting
            ;;
        failed_subjects:*)
            # Renewal failed — do not start workers with known-bad credentials
            echo "check-renew-complete: ERROR $RESULT — do not start workers" >&2
            exit 1
            ;;
        credentials_expired:*)
            echo "check-renew-complete: ERROR $RESULT — credentials expired" >&2
            exit 1
            ;;
        parse_error:*|*)
            # Status file unreadable or malformed — keep waiting
            ;;
    esac

    sleep 1
    i=$((i + 1))
done

echo "check-renew-complete: ERROR timeout after ${MAX_WAIT}s — renewal supervisor did not complete a full cycle" >&2
exit 1
