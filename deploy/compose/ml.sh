#!/bin/sh
set -eu
umask 077
rm -f "$INTRIQO_ML_HEARTBEAT"
touch /tmp/started
while [ ! -f /features/flows.jsonl ]; do sleep 1; done
run=$(mktemp -d /ml-state/run.XXXXXXXX)
exec python -m intriqo_ml.ml_worker /features/flows.jsonl --follow \
    --ledger /ml-state/decisions.sqlite --output "$run/anomalies.jsonl" \
    --stats "$run/stats.json" --status-file /ml-state/status.json
