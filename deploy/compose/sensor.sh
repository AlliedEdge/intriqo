#!/bin/sh
set -eu
umask 007
# The native launcher passes a binary path and retains its direct exec path.
if [ "${1:-}" = probe ]; then
    test -s /tmp/capture.pid || exit 1
    pid=$(cat /tmp/capture.pid)
    read -r _ _ state _ < "/proc/$pid/stat"
    case "$state" in T|t|Z|X) exit 1 ;; esac
    kill -0 "$pid"
    interface=${INTRIQO_INTERFACE:-lo}
    index=0
    if [ "$interface" != any ]; then
        index=$(cat "/sys/class/net/$interface/ifindex")
    fi
    # Match the capture process's socket to its AF_PACKET binding, even when idle.
    links=$(readlink "/proc/$pid/fd/"*)
    printf '%s\n' "$links" | awk -v idx="$index" '
        FNR == NR && $5 == idx && $6 == 1 { sockets["socket:[" $9 "]"] = 1 }
        FNR != NR && $0 in sockets { found = 1 }
        END { exit !found }
    ' /proc/net/packet -
    umask 022
    date +%s > /sensor-health/probe.tmp
    mv /sensor-health/probe.tmp /sensor-health/heartbeat
    exit
fi
set -- --interface "${INTRIQO_INTERFACE:-lo}" --no-promiscuous \
    --sink file --output "${INTRIQO_CAPTURE_DIR:-/capture}/events.jsonl" --event-queue-capacity 1024
if [ -n "${INTRIQO_CAPTURE_FILTER:-}" ]; then
    set -- "$@" --filter "$INTRIQO_CAPTURE_FILTER"
fi
if [ "${INTRIQO_FEATURES:-false}" = true ]; then
    # Create the handoff with group read access before the engine opens it.
    : >> /features/flows.jsonl
    chmod g+r /features/flows.jsonl
    set -- "$@" --feature-output /features/flows.jsonl --feature-schema flow_features.v2
fi
binary=${INTRIQO_ENGINE_BINARY:-/usr/local/bin/intriqo-engine}
if [ ! -d /sensor-health ]; then
    exec "$binary" "$@"
fi

# A quiet interface still emits the engine's activation acknowledgement.
rm -f /sensor-health/heartbeat /tmp/capture.pid /tmp/startup
# Let the spool create the initial input as the rotation owner.
for attempt in 1 2 3 4 5; do
    [ -e "${INTRIQO_CAPTURE_DIR:-/capture}/events.jsonl" ] && break
    sleep 1
done
mkfifo /tmp/startup
"$binary" "$@" > /tmp/startup &
engine=$!
trap 'kill -TERM "$engine" 2>/dev/null || true' TERM INT
{
    while IFS= read -r line; do
        printf '%s\n' "$line"
        case "$line" in
            *"capture_ready=true"*)
                echo "$engine" > /tmp/capture.pid
                exec cat
                ;;
        esac
    done
} < /tmp/startup &
reader=$!
result=0
while :; do
    wait "$engine" || result=$?
    kill -0 "$engine" 2>/dev/null || break
    result=0
done
rm -f /tmp/capture.pid /sensor-health/heartbeat
wait "$reader" || true
exit "$result"
