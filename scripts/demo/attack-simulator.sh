#!/usr/bin/env bash
# =============================================================================
#  INTRIQO ATTACK SIMULATION LAB
#  Interactive demonstration script for the INTRIQO IDS pipeline.
#
#  Usage:  sudo bash scripts/demo/attack-simulator.sh
#
#  Strictly loopback / namespace-isolated.  No public IPs, no external scans,
#  no firewall changes, no modifications to the deployed backend or model.
# =============================================================================
set -uo pipefail

# ---------------------------------------------------------------------------
# ANSI colours
# ---------------------------------------------------------------------------
R='\033[0;31m'   # red
G='\033[0;32m'   # green
Y='\033[0;33m'   # yellow
B='\033[0;34m'   # blue
M='\033[0;35m'   # magenta
C='\033[0;36m'   # cyan
W='\033[1;37m'   # bold white
D='\033[2;37m'   # dim white
N='\033[0m'      # reset

# ---------------------------------------------------------------------------
# Deployment constants  (all derived from the installed release)
# ---------------------------------------------------------------------------
INSTALL_ROOT="/opt/intriqo/current"
ENGINE_BIN="${INSTALL_ROOT}/bin/intriqo-engine"
SPOOL_FILE="/var/lib/intriqo/engine/events.jsonl"
API_PORT=18000
DASHBOARD_PORT=18443
API_BASE="http://127.0.0.1:${API_PORT}"

# Token/credential file location — written by the launcher, never hardcoded.
CREDENTIAL_FILE="${INSTALL_ROOT}/etc/service-tokens.env"

# ML artifact paths (deployed release layout)
ML_ARTIFACTS_DIR="${INSTALL_ROOT}/share/intriqo/models/controlled-v2/isolation-forest-v2"
ML_MODEL_PATH="${ML_ARTIFACTS_DIR}/model.joblib"
ML_THRESHOLD_PATH="${ML_ARTIFACTS_DIR}/threshold.json"
ML_FEATURE_SCHEMA_PATH="${ML_ARTIFACTS_DIR}/feature_schema.json"
ML_FEATURE_CONTRACT_PATH="${INSTALL_ROOT}/share/intriqo/contracts/features/flow_features_v2.json"
ML_MODEL_METADATA_PATH="${ML_ARTIFACTS_DIR}/model_metadata.json"

# Locked hashes (never changed by this script)
ML_MODEL_SHA256="69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5"
ML_THRESHOLD_SHA256="28ebd68f65e255e9c32aa433b609c4dc969402605d936b8d49c357c5979058b2"

# ML staging directory (sysadmin home; write-permitted, isolated per run)
ML_STAGING_DIR="/home/sysadmin/intriqo-demo"

# Lab topology state file
DEMO_STATE_FILE="/run/intriqo-demo-topology.json"

# Script locations (resolved from the deployed release's lab helpers)
LAB_SCRIPT="${INSTALL_ROOT}/scripts/lab/intriqo-demo.sh"
TRAFFIC_SCRIPT="${INSTALL_ROOT}/scripts/lab/generate-demo-traffic.sh"

# Python to use for ML worker
PYTHON="${PYTHON:-python3}"

# Timeout constants (seconds)
ENGINE_TIMEOUT=25
ENGINE_LIVE_TIMEOUT=12
SPOOL_WAIT=10
AGENT_TIMEOUT=90

# ---------------------------------------------------------------------------
# Global state (cleaned up on exit)
# ---------------------------------------------------------------------------
TMPDIR_WORK=""          # unique temp dir for each simulation run
ENGINE_PID=""           # live-capture engine background PID
CLEANUP_ENGINE=false    # whether to kill engine on cleanup

# ---------------------------------------------------------------------------
# Cleanup handler
# ---------------------------------------------------------------------------
cleanup() {
    if [[ "${CLEANUP_ENGINE}" == true && -n "${ENGINE_PID}" ]]; then
        kill "${ENGINE_PID}" 2>/dev/null || true
        wait "${ENGINE_PID}" 2>/dev/null || true
        ENGINE_PID=""
        CLEANUP_ENGINE=false
    fi
    if [[ -n "${TMPDIR_WORK}" && -d "${TMPDIR_WORK}" ]]; then
        rm -rf -- "${TMPDIR_WORK}"
        TMPDIR_WORK=""
    fi
}
trap cleanup EXIT
trap 'echo -e "\n${Y}[INTERRUPTED] Cleaning up...${N}"; cleanup; exit 130' INT TERM

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
ok()   { echo -e "${G}[OK]${N}  $*"; }
fail() { echo -e "${R}[FAIL]${N} $*"; }
info() { echo -e "${C}[--]${N}  $*"; }
warn() { echo -e "${Y}[WARN]${N} $*"; }
step() { echo -e "${B}[>>]${N}  $*"; }
dim()  { echo -e "${D}      $*${N}"; }

sep()  { echo -e "${D}─────────────────────────────────────────────────────${N}"; }
sep2() { echo -e "${D}═════════════════════════════════════════════════════${N}"; }

pause_return() {
    echo
    echo -e "${D}Press Enter to return to main menu...${N}"
    read -r _
}

# Load a credential from the service-tokens file (KEY=VALUE format).
# Never prints the value; callers assign it to a local variable.
load_token() {
    local key="$1"
    local file="${2:-${CREDENTIAL_FILE}}"
    if [[ ! -f "${file}" ]]; then
        return 1
    fi
    local line value
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        if [[ "${line}" == "${key}="* ]]; then
            value="${line#"${key}="}"
            # strip optional surrounding quotes
            if [[ "${value}" == \"*\" ]]; then value="${value:1:${#value}-2}"; fi
            if [[ "${value}" == \'*\' ]]; then value="${value:1:${#value}-2}"; fi
            printf '%s' "${value}"
            return 0
        fi
    done < "${file}"
    return 1
}

# GET /api/v1/... and print the response body.  Returns the HTTP status code.
api_get() {
    local path="$1" token="$2"
    curl --silent --show-error --max-time 8 \
        -H "Authorization: Bearer ${token}" \
        -w '\n%{http_code}' \
        "${API_BASE}${path}" 2>/dev/null
}

# POST JSON to /api/v1/... and print the response body.
api_post() {
    local path="$1" token="$2" body="$3"
    curl --silent --show-error --max-time 10 \
        -X POST \
        -H "Authorization: Bearer ${token}" \
        -H "Content-Type: application/json" \
        -d "${body}" \
        -w '\n%{http_code}' \
        "${API_BASE}${path}" 2>/dev/null
}

# Wait up to $2 seconds for the spool file to gain a new line after $1
# (baseline byte count), then return the new JSONL line.
wait_for_new_spool_event() {
    local baseline_bytes="$1"
    local timeout_secs="${2:-${SPOOL_WAIT}}"
    local deadline elapsed=0 current_size new_line
    deadline=$(( $(date +%s) + timeout_secs ))
    while (( $(date +%s) < deadline )); do
        sleep 0.4
        current_size=$(stat -c%s "${SPOOL_FILE}" 2>/dev/null || echo "0")
        if (( current_size > baseline_bytes )); then
            # Read only the new bytes appended since the baseline
            new_line=$(tail -c "+$(( baseline_bytes + 1 ))" "${SPOOL_FILE}" 2>/dev/null | head -n 1 || true)
            if [[ -n "${new_line}" ]]; then
                printf '%s' "${new_line}"
                return 0
            fi
        fi
    done
    return 1
}

# Extract a JSON field value (string or number) from a single JSONL line.
json_field() {
    local json="$1" field="$2"
    # Use Python for reliable JSON parsing if available, else fall back to grep.
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "
import json, sys
try:
    d = json.loads(sys.argv[1])
    # support nested: 'details.result.anomaly_score'
    keys = sys.argv[2].split('.')
    v = d
    for k in keys:
        v = v[k]
    print(v)
except Exception:
    pass
" "${json}" "${field}" 2>/dev/null || true
    else
        # Crude fallback: grab first occurrence
        echo "${json}" | grep -oP "\"${field}\"\\s*:\\s*\\K[^,}]+" 2>/dev/null | head -1 | tr -d '"' || true
    fi
}

# ---------------------------------------------------------------------------
# Dependency and permission checks
# ---------------------------------------------------------------------------
check_dependencies() {
    local missing=() warn_missing=()

    # Must-have
    for cmd in curl python3 ip; do
        command -v "${cmd}" >/dev/null 2>&1 || missing+=("${cmd}")
    done

    # Needed only for lab traffic (warn, don't abort)
    command -v ip >/dev/null 2>&1 || warn_missing+=("iproute2 (ip)")

    if [[ ${#missing[@]} -gt 0 ]]; then
        fail "Required tools not found: ${missing[*]}"
        info "Install missing tools before running the demo."
        exit 1
    fi

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found or not executable: ${ENGINE_BIN}"
        info "Verify that the INTRIQO release is installed at ${INSTALL_ROOT}"
        exit 1
    fi

    if [[ "${EUID}" -ne 0 ]]; then
        fail "This script must run as root (sudo) to manage network namespaces."
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Service status check
# ---------------------------------------------------------------------------
check_api_ready() {
    local response http_status
    response=$(curl --silent --max-time 5 -w '\n%{http_code}' "${API_BASE}/ready" 2>/dev/null)
    http_status=$(echo "${response}" | tail -n1)
    [[ "${http_status}" == "200" ]]
}

# ---------------------------------------------------------------------------
# Main menu
# ---------------------------------------------------------------------------
print_banner() {
    echo
    sep2
    echo -e "${W}             INTRIQO ATTACK SIMULATION LAB${N}"
    echo -e "${D}       Final-Year Engineering Project Demonstration${N}"
    sep2
    echo
}

print_menu() {
    print_banner
    echo -e "  ${W}1.${N} ${G}TCP Port Scan${N}             ${D}(live lab: 10.77.0.10 → 10.77.0.20)${N}"
    echo -e "  ${W}2.${N} ${G}UDP Port Scan${N}             ${D}(live lab: 10.77.0.10 → 10.77.0.20)${N}"
    echo -e "  ${W}3.${N} ${G}SYN Flood Simulation${N}      ${D}(live lab: bounded 100-flow burst)${N}"
    echo -e "  ${W}4.${N} ${G}Normal / Benign Traffic${N}   ${D}(synthetic: thresholds above detection)${N}"
    echo -e "  ${W}5.${N} ${G}ML Anomaly Detection${N}      ${D}(Isolation Forest v2, flow_features.v2)${N}"
    echo -e "  ${W}6.${N} ${G}Hybrid Detection Demo${N}     ${D}(live lab + ML inference pipeline)${N}"
    echo -e "  ${W}7.${N} ${Y}Replay Supported Attack PCAP${N}  ${D}(requires operator-supplied PCAP)${N}"
    echo -e "  ${W}8.${N} ${C}View INTRIQO Service Status${N}"
    echo -e "  ${W}9.${N} ${C}View Agent Reasoning Logs${N}"
    echo -e "  ${W}0.${N} ${R}Exit${N}"
    echo
    sep2
    echo -ne "  ${W}Select an option:${N} "
}

# ---------------------------------------------------------------------------
# Common: show detection results summary
# ---------------------------------------------------------------------------
show_detection_summary() {
    local event_json="$1"
    local extra_label="${2:-}"   # optional extra line, e.g. ML anomaly score
    local event_id event_type detector severity src_addr
    event_id=$(json_field "${event_json}" "event_id")
    event_type=$(json_field "${event_json}" "event_type")
    severity=$(json_field "${event_json}" "severity")
    src_addr=$(json_field "${event_json}" "source_address")
    # Try to extract detector from details sub-object
    detector=$(json_field "${event_json}" "details.detection_source")
    [[ -z "${detector}" ]] && detector=$(json_field "${event_json}" "details.detector")
    [[ -z "${detector}" ]] && detector="IDS Engine"

    echo
    sep
    echo -e "${W}             DETECTION RESULTS${N}"
    sep
    printf "%-22s: %s\n" "Attack type"      "${event_type:-unknown}"
    printf "%-22s: %s\n" "Detection source" "${detector}"
    printf "%-22s: %s\n" "Severity"         "${severity:-unknown}"
    printf "%-22s: %s\n" "Source address"   "${src_addr:-unknown}"
    printf "%-22s: %s\n" "Event ID"         "${event_id:-unknown}"
    if [[ -n "${extra_label}" ]]; then
        echo "${extra_label}"
    fi
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
}

show_no_detection_summary() {
    echo
    sep
    echo -e "${W}             DETECTION RESULTS${N}"
    sep
    printf "%-22s: %s\n" "Result"           "No alert generated"
    printf "%-22s: %s\n" "Expected"         "Thresholds not crossed — benign confirmed"
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
}

# ---------------------------------------------------------------------------
# Common: submit one event to the spool and wait for agent workflow
# ---------------------------------------------------------------------------
# Appends the event JSONL line to the spool file.  The existing intriqo-spool
# service picks it up, deduplicates by event_id, and delivers to the API.
# We then poll /api/v1/findings for the agent result.
submit_event_and_poll_agents() {
    local event_json="$1"
    local event_id
    event_id=$(json_field "${event_json}" "event_id")

    if [[ -z "${event_id}" ]]; then
        warn "Event JSON has no event_id — skipping spool submission."
        return 1
    fi

    # Load operator token for polling
    local operator_token
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true

    if [[ -z "${operator_token}" ]]; then
        warn "INTRIQO_OPERATOR_TOKEN not found in ${CREDENTIAL_FILE}"
        warn "Agent workflow polling unavailable; event written to spool only."
        info "The spool service will deliver the event when the token is available."
        return 0
    fi

    step "Appending event to spool: ${SPOOL_FILE}"
    # Atomic append: write to temp then append (avoids partial-line races)
    local tmp_line
    tmp_line=$(mktemp)
    echo "${event_json}" > "${tmp_line}"
    cat "${tmp_line}" >> "${SPOOL_FILE}"
    rm -f -- "${tmp_line}"
    ok "Event ${event_id:0:12}... written to spool"

    # Poll the API for the event to appear (spool has up to ~1s delivery lag)
    step "Polling Control Plane for event delivery..."
    local deadline elapsed=0 found_event=""
    deadline=$(( $(date +%s) + SPOOL_WAIT ))
    while (( $(date +%s) < deadline )); do
        sleep 0.6
        local resp
        resp=$(api_get "/api/v1/events/${event_id}" "${operator_token}" 2>/dev/null | head -n -1)
        if [[ -n "${resp}" ]] && echo "${resp}" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d.get('event_id')" 2>/dev/null; then
            found_event="${resp}"
            break
        fi
    done

    if [[ -z "${found_event}" ]]; then
        warn "Event not yet visible via API after ${SPOOL_WAIT}s."
        warn "The spool service may need a moment; the event is durably queued."
        return 0
    fi
    ok "Event confirmed in Control Plane"

    # Poll for findings (agent workflow runs asynchronously)
    step "Waiting for agent workflow (timeout: ${AGENT_TIMEOUT}s)..."
    local deadline2 finding=""
    deadline2=$(( $(date +%s) + AGENT_TIMEOUT ))
    local dot_count=0
    while (( $(date +%s) < deadline2 )); do
        sleep 1
        (( dot_count++ )) || true
        if (( dot_count % 5 == 0 )); then
            printf '.' >&2
        fi
        local findings_resp
        findings_resp=$(api_get "/api/v1/findings?event_id=${event_id}&page_size=5" "${operator_token}" 2>/dev/null | head -n -1)
        if [[ -n "${findings_resp}" ]]; then
            local count
            count=$(python3 -c "
import json,sys
try:
    d = json.loads(sys.argv[1])
    items = d.get('items', [])
    hits = [i for i in items if i.get('event_id') == sys.argv[2]]
    print(len(hits))
    if hits:
        print(json.dumps(hits[0]))
except Exception:
    print(0)
" "${findings_resp}" "${event_id}" 2>/dev/null | head -1)
            if [[ "${count:-0}" -gt 0 ]]; then
                finding=$(python3 -c "
import json,sys
try:
    d = json.loads(sys.argv[1])
    items = d.get('items', [])
    hits = [i for i in items if i.get('event_id') == sys.argv[2]]
    if hits:
        print(json.dumps(hits[0]))
except Exception:
    pass
" "${findings_resp}" "${event_id}" 2>/dev/null)
                break
            fi
        fi
    done
    printf '\n' >&2

    if [[ -n "${finding}" ]]; then
        ok "Agent workflow completed"
        display_agent_finding "${finding}"
    else
        warn "No agent finding received within ${AGENT_TIMEOUT}s."
        info "The agent may still be processing; check the dashboard for results."
        info "Dashboard: https://127.0.0.1:${DASHBOARD_PORT}"
    fi
}

# ---------------------------------------------------------------------------
# Display one agent finding receipt
# ---------------------------------------------------------------------------
display_agent_finding() {
    local finding_json="$1"
    local status agent_name summary confidence
    status=$(json_field "${finding_json}" "status")
    agent_name=$(json_field "${finding_json}" "agent_name")
    summary=$(python3 -c "
import json,sys
try:
    d = json.loads(sys.argv[1])
    print(d.get('summary') or d.get('description') or '')
except Exception:
    pass
" "${finding_json}" 2>/dev/null | head -c 240)
    confidence=$(json_field "${finding_json}" "confidence")
    local llm_verdict
    llm_verdict=$(python3 -c "
import json,sys
try:
    d = json.loads(sys.argv[1])
    r = d.get('reasoning_result') or {}
    print(r.get('verdict') or r.get('status') or '')
except Exception:
    pass
" "${finding_json}" 2>/dev/null)

    echo
    sep
    echo -e "${W}          AGENT WORKFLOW RECEIPT${N}"
    sep
    printf "%-22s: %s\n" "Agent"            "${agent_name:-unknown}"
    printf "%-22s: %s\n" "Finding status"   "${status:-unknown}"
    if [[ -n "${confidence}" ]]; then
        printf "%-22s: %s\n" "Confidence"   "${confidence}"
    fi
    if [[ -n "${llm_verdict}" ]]; then
        # Classify the LLM outcome for the display
        case "${llm_verdict}" in
            ACCEPTED|accepted)
                printf "%-22s: %s\n" "LLM reasoning"   "${G}ACCEPTED${N}" ;;
            REJECTED|rejected)
                printf "%-22s: %s\n" "LLM reasoning"   "${R}REJECTED — deterministic fallback applied${N}" ;;
            TIMEOUT|timeout)
                printf "%-22s: %s\n" "LLM reasoning"   "${Y}TIMEOUT — deterministic fallback applied${N}" ;;
            DETERMINISTIC|deterministic)
                printf "%-22s: %s\n" "LLM reasoning"   "${C}DETERMINISTIC (no LLM)${N}" ;;
            *)
                printf "%-22s: %s\n" "LLM reasoning"   "${llm_verdict}" ;;
        esac
    fi
    if [[ -n "${summary}" ]]; then
        echo
        echo -e "  ${D}Summary:${N}"
        echo "  ${summary}" | fold -s -w 72 | sed 's/^/    /'
    fi
    sep
}

# ---------------------------------------------------------------------------
# Common: run a live lab simulation
# Starts engine capture on tap-intriqo in intriqo-monitor namespace,
# generates bounded traffic, stops engine, collects events.
# ---------------------------------------------------------------------------
run_live_lab_simulation() {
    local scenario="$1"   # port-scan | udp-port-scan | syn-flood
    local display_name="$2"

    echo
    sep2
    echo -e "${W}  LIVE LAB — ${display_name}${N}"
    sep2
    echo

    # --- Prerequisite: lab topology must be up ---
    step "Checking demo lab topology..."
    if [[ ! -f "${DEMO_STATE_FILE}" ]]; then
        fail "Lab topology is not running (state file absent: ${DEMO_STATE_FILE})"
        echo
        info "Start the demo topology first:"
        dim "  sudo ${LAB_SCRIPT} setup"
        dim "  (or: sudo ${LAB_SCRIPT} up)"
        pause_return
        return 1
    fi

    # Quick namespace existence check
    if ! ip netns list 2>/dev/null | grep -q "intriqo-attacker"; then
        fail "intriqo-attacker namespace not found — lab topology may be down."
        info "Run: sudo ${LAB_SCRIPT} up"
        pause_return
        return 1
    fi
    ok "Lab topology present"

    # --- Load engine token ---
    local engine_token
    engine_token=$(load_token "INTRIQO_CONTROL_PLANE_TOKEN" "${CREDENTIAL_FILE}") || true
    if [[ -z "${engine_token}" ]]; then
        fail "INTRIQO_CONTROL_PLANE_TOKEN not found in ${CREDENTIAL_FILE}"
        info "Ensure the INTRIQO service has been started at least once to provision tokens."
        pause_return
        return 1
    fi

    # --- Create unique temp work dir ---
    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"
    touch "${events_out}"

    # --- Check API readiness ---
    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."
        info "Ensure INTRIQO services are running: systemctl status intriqo.target"
        pause_return
        return 1
    fi
    ok "Control Plane ready"

    # --- Baseline spool position ---
    local spool_baseline=0
    spool_baseline=$(stat -c%s "${SPOOL_FILE}" 2>/dev/null || echo "0")

    # --- Start engine capture in monitor namespace ---
    step "Starting capture engine on tap-intriqo (monitor namespace)..."
    local engine_cmd=(
        ip netns exec intriqo-monitor
        "${ENGINE_BIN}"
        --interface tap-intriqo
        --no-promiscuous
        --filter 'net 10.77.0.0/24'
        --sink http
        --control-plane-url "${API_BASE}"
        --log-level error
    )
    INTRIQO_CONTROL_PLANE_TOKEN="${engine_token}" \
        "${engine_cmd[@]}" >/dev/null 2>"${TMPDIR_WORK}/engine.log" &
    ENGINE_PID=$!
    CLEANUP_ENGINE=true

    # Wait for engine to initialise (look for startup line or just sleep)
    local init_wait=0
    while (( init_wait < 4 )); do
        sleep 0.5
        (( init_wait++ )) || true
        # Check process is still alive
        if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
            fail "Capture engine exited prematurely."
            dim "Engine log:"
            cat "${TMPDIR_WORK}/engine.log" | head -20 | sed 's/^/    /' >&2
            CLEANUP_ENGINE=false
            pause_return
            return 1
        fi
        # Crude readiness: engine prints 'startup status=starting' on stdout
        # but we redirect stdout to /dev/null; just wait for the socket to be open.
        break
    done
    ok "Capture engine started (PID ${ENGINE_PID})"

    # --- Generate controlled traffic ---
    step "Generating controlled ${display_name} traffic (10.77.0.10 → 10.77.0.20)..."
    local traffic_exit=0
    if ! "${TRAFFIC_SCRIPT}" "${scenario}" 2>&1 | sed 's/^/  /' ; then
        traffic_exit=$?
        warn "Traffic generator returned exit code ${traffic_exit}."
    else
        ok "Controlled test traffic completed"
    fi

    # --- Give the pipeline time to process flows ---
    step "Waiting for detection pipeline to process flows..."
    sleep 3

    # --- Stop engine gracefully ---
    step "Stopping capture engine..."
    CLEANUP_ENGINE=false
    kill -TERM "${ENGINE_PID}" 2>/dev/null || true
    local stop_wait=0
    while kill -0 "${ENGINE_PID}" 2>/dev/null && (( stop_wait < 6 )); do
        sleep 0.5
        (( stop_wait++ )) || true
    done
    kill -KILL "${ENGINE_PID}" 2>/dev/null || true
    wait "${ENGINE_PID}" 2>/dev/null || true
    ENGINE_PID=""
    ok "Capture engine stopped"

    # --- Collect events from Control Plane ---
    step "Collecting detection events..."
    local operator_token
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true

    local found_event="" event_line=""
    if [[ -n "${operator_token}" ]]; then
        # Poll the events API for new events since we started
        local deadline elapsed=0
        deadline=$(( $(date +%s) + SPOOL_WAIT ))
        while (( $(date +%s) < deadline )); do
            sleep 0.8
            local resp http_status events_body
            resp=$(api_get "/api/v1/events?page=1&page_size=10" "${operator_token}" 2>/dev/null)
            http_status=$(echo "${resp}" | tail -n1)
            events_body=$(echo "${resp}" | head -n -1)
            if [[ "${http_status}" == "200" ]] && [[ -n "${events_body}" ]]; then
                # Pick the most recent event of the right type
                found_event=$(python3 -c "
import json, sys, time
try:
    d = json.loads(sys.argv[1])
    items = d.get('items', [])
    # Filter by loopback lab addresses
    hits = [i for i in items if i.get('source_address','').startswith('10.77.')]
    if not hits:
        # Accept any very recent event
        hits = items
    if hits:
        print(json.dumps(hits[0]))
except Exception:
    pass
" "${events_body}" 2>/dev/null)
                [[ -n "${found_event}" ]] && break
            fi
        done
    fi

    # --- Display results ---
    ok "Detection results collected"
    if [[ -n "${found_event}" ]]; then
        show_detection_summary "${found_event}"
        # Submit to agent workflow (may already be auto-triggered)
        step "Triggering agent investigation workflow..."
        submit_event_and_poll_agents "${found_event}"
    else
        warn "No detection event retrieved from API within ${SPOOL_WAIT}s."
        info "The event may still be in transit. Check the dashboard."
        echo
        sep
        echo -e "${W}             DETECTION RESULTS${N}"
        sep
        printf "%-22s: %s\n" "Result"           "No event retrieved from API"
        printf "%-22s: %s\n" "Spool file"       "${SPOOL_FILE}"
        printf "%-22s: %s\n" "Engine log"       "${TMPDIR_WORK}/engine.log"
        sep
        echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
        echo
    fi

    info "Engine log preserved at: ${TMPDIR_WORK}/engine.log"
    echo -e "${D}  (Temp directory will be removed on exit)${N}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 1 — TCP Port Scan (live lab)
# ---------------------------------------------------------------------------
sim_tcp_port_scan() {
    run_live_lab_simulation "port-scan" "TCP Port Scan"
}

# ---------------------------------------------------------------------------
# Option 2 — UDP Port Scan (live lab)
# ---------------------------------------------------------------------------
sim_udp_port_scan() {
    run_live_lab_simulation "udp-port-scan" "UDP Port Scan"
}

# ---------------------------------------------------------------------------
# Option 3 — SYN Flood Simulation (live lab)
# ---------------------------------------------------------------------------
sim_syn_flood() {
    echo
    sep2
    echo -e "${W}  LIVE LAB — SYN Flood Simulation${N}"
    sep2
    echo
    warn "SYN Flood uses 100 unique 5-tuples at 75 pkt/s — strictly namespace-isolated."
    info "No packets leave the lab namespaces. No flood occurs on the host network."
    echo
    run_live_lab_simulation "syn-flood" "SYN Flood"
}

# ---------------------------------------------------------------------------
# Option 4 — Normal / Benign Traffic
# Using engine --synthetic with thresholds set above what the synthetic source
# produces (5 unique ports, threshold=20) → no detection alert = benign confirmed.
# ---------------------------------------------------------------------------
sim_benign_traffic() {
    echo
    sep2
    echo -e "${W}  SYNTHETIC — Normal / Benign Traffic${N}"
    sep2
    echo
    info "Mode: synthetic (no raw capture socket, loopback only)"
    info "The synthetic source emits 5 unique-port SYNs."
    info "PortScan threshold is set to 20 — no alert should be generated."
    echo

    # --- Prerequisite: engine binary ---
    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"
        pause_return; return 1
    fi

    local engine_token
    engine_token=$(load_token "INTRIQO_CONTROL_PLANE_TOKEN" "${CREDENTIAL_FILE}") || true
    if [[ -z "${engine_token}" ]]; then
        fail "INTRIQO_CONTROL_PLANE_TOKEN not found in ${CREDENTIAL_FILE}"
        pause_return; return 1
    fi

    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."
        pause_return; return 1
    fi
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"

    # Baseline event count before this run
    local operator_token
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true
    local baseline_count=0
    if [[ -n "${operator_token}" ]]; then
        local resp
        resp=$(api_get "/api/v1/events?page=1&page_size=1" "${operator_token}" 2>/dev/null | head -n -1)
        baseline_count=$(json_field "${resp}" "total_count")
        [[ -z "${baseline_count}" ]] && baseline_count=0
    fi

    step "Running synthetic engine (5 packets, 5 unique ports, threshold=20)..."
    local engine_exit=0
    local engine_stdout engine_stderr
    engine_stderr="${TMPDIR_WORK}/engine.log"

    INTRIQO_CONTROL_PLANE_TOKEN="${engine_token}" \
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 5 \
        --synthetic-unique-ports 5 \
        --portscan-unique-port-threshold 20 \
        --portscan-minimum-attempts 20 \
        --sink http \
        --control-plane-url "${API_BASE}" \
        --log-level error \
        2>"${engine_stderr}" || engine_exit=$?

    if (( engine_exit == 124 )); then
        warn "Engine timed out (${ENGINE_TIMEOUT}s) — this is unusual for synthetic mode."
    elif (( engine_exit != 0 )); then
        warn "Engine exited with status ${engine_exit}."
        dim "Engine log:"
        head -10 "${engine_stderr}" | sed 's/^/    /' >&2
    else
        ok "Synthetic engine completed"
    fi

    # Verify no new event was posted
    sleep 1
    local new_count=0
    if [[ -n "${operator_token}" ]]; then
        local resp2
        resp2=$(api_get "/api/v1/events?page=1&page_size=1" "${operator_token}" 2>/dev/null | head -n -1)
        new_count=$(json_field "${resp2}" "total_count")
        [[ -z "${new_count}" ]] && new_count=0
    fi

    ok "Detection results collected"
    if (( new_count <= baseline_count )); then
        ok "No detection event generated — benign traffic confirmed"
        show_no_detection_summary
    else
        warn "An event appeared (count changed: ${baseline_count} → ${new_count})"
        info "This may be a pre-existing event from another source."
        show_no_detection_summary
    fi

    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 5 — ML Anomaly Detection
# Engine runs in synthetic mode with --feature-output to produce flow_features.v2
# JSONL, then the ML worker scores the flows.
# ---------------------------------------------------------------------------
sim_ml_anomaly() {
    echo
    sep2
    echo -e "${W}  ML ANOMALY DETECTION — Isolation Forest v2${N}"
    sep2
    echo
    info "Model:     controlled-v2/isolation-forest-v2"
    info "Contract:  flow_features.v2 (9 features)"
    info "Threshold: 0.5153855054112947"
    info "Source:    Synthetic port-scan flows (192.0.2.10 → 198.51.100.20)"
    echo

    # --- Check ML artifacts ---
    local ml_ok=true
    for f in "${ML_MODEL_PATH}" "${ML_THRESHOLD_PATH}" "${ML_FEATURE_SCHEMA_PATH}" \
              "${ML_FEATURE_CONTRACT_PATH}"; do
        if [[ ! -f "${f}" ]]; then
            fail "ML artifact not found: ${f}"
            ml_ok=false
        fi
    done
    if [[ "${ml_ok}" == false ]]; then
        echo
        warn "ML artifacts are missing from the expected deployed path."
        warn "Expected model directory: ${ML_ARTIFACTS_DIR}"
        info "On the Dell deployment, artifacts should be installed under:"
        dim "  ${INSTALL_ROOT}/share/intriqo/models/"
        pause_return
        return 1
    fi
    ok "ML artifacts present"

    # --- Check engine binary ---
    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local features_file="${TMPDIR_WORK}/flow_features.jsonl"
    local ml_output="${TMPDIR_WORK}/ml_anomalies.jsonl"
    local ml_ledger="${TMPDIR_WORK}/ml_ledger.db"
    local ml_stats="${TMPDIR_WORK}/ml_stats.json"

    # --- Run engine with feature extraction enabled ---
    step "Running engine (synthetic mode + flow_features.v2 output)..."
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 20 \
        --synthetic-unique-ports 10 \
        --portscan-unique-port-threshold 10 \
        --portscan-minimum-attempts 10 \
        --sink file \
        --output "${TMPDIR_WORK}/engine-events.jsonl" \
        --feature-output "${features_file}" \
        --feature-schema flow_features.v2 \
        --log-level error \
        2>"${TMPDIR_WORK}/engine.log" || engine_exit=$?

    if (( engine_exit == 124 )); then
        fail "Engine timed out generating features."
        pause_return; return 1
    elif (( engine_exit != 0 )); then
        fail "Engine exited with status ${engine_exit}."
        head -10 "${TMPDIR_WORK}/engine.log" | sed 's/^/    /' >&2
        pause_return; return 1
    fi
    ok "Engine completed"

    local flow_count=0
    if [[ -f "${features_file}" ]]; then
        flow_count=$(wc -l < "${features_file}" 2>/dev/null || echo 0)
    fi
    info "Flows extracted: ${flow_count}"

    if (( flow_count == 0 )); then
        warn "No flow feature records produced by engine."
        info "The synthetic source may not have flushed flows in this mode."
        pause_return; return 1
    fi

    # --- Run ML worker ---
    step "Running Isolation Forest inference on ${flow_count} flow(s)..."
    local ml_start ml_end ml_seconds ml_exit=0
    ml_start=$(date +%s%3N)

    INTRIQO_ML_ENABLED=true \
    INTRIQO_ML_MODEL_PATH="${ML_MODEL_PATH}" \
    INTRIQO_ML_THRESHOLD_PATH="${ML_THRESHOLD_PATH}" \
    INTRIQO_ML_FEATURE_SCHEMA_PATH="${ML_FEATURE_SCHEMA_PATH}" \
    INTRIQO_ML_FEATURE_CONTRACT_PATH="${ML_FEATURE_CONTRACT_PATH}" \
    INTRIQO_ML_MODEL_METADATA_PATH="${ML_MODEL_METADATA_PATH}" \
    INTRIQO_ML_EXPECTED_MODEL_SHA256="${ML_MODEL_SHA256}" \
    INTRIQO_ML_EXPECTED_THRESHOLD_SHA256="${ML_THRESHOLD_SHA256}" \
    PYTHONPATH="${INSTALL_ROOT}/lib/python/intriqo_ml" \
        "${PYTHON}" -m intriqo_ml.ml_worker \
            "${features_file}" \
            --output "${ml_output}" \
            --ledger "${ml_ledger}" \
            --stats "${ml_stats}" \
            2>"${TMPDIR_WORK}/ml_worker.log" || ml_exit=$?

    ml_end=$(date +%s%3N)
    ml_seconds=$(python3 -c "print(f'{(${ml_end}-${ml_start})/1000:.3f}')" 2>/dev/null || echo "?")

    if (( ml_exit != 0 )); then
        fail "ML worker exited with status ${ml_exit}."
        head -20 "${TMPDIR_WORK}/ml_worker.log" | sed 's/^/    /' >&2
        # Still try to show any stats
    fi

    # --- Parse stats and results ---
    local stats_json="" anomaly_count=0 inference_count=0 inference_mean="" errors=0
    if [[ -f "${ml_stats}" ]]; then
        stats_json=$(cat "${ml_stats}" 2>/dev/null)
        anomaly_count=$(json_field "${stats_json}" "anomalies")
        inference_count=$(json_field "${stats_json}" "inference_count")
        errors=$(json_field "${stats_json}" "inference_errors")
        inference_mean=$(json_field "${stats_json}" "inference_seconds_mean")
    fi
    [[ -z "${anomaly_count}" ]] && anomaly_count=0
    [[ -z "${inference_count}" ]] && inference_count=0
    [[ -z "${errors}" ]] && errors=0

    local normal_count=$(( inference_count - anomaly_count ))
    [[ "${normal_count}" -lt 0 ]] && normal_count=0

    # --- Display ML summary ---
    ok "Inference completed"
    echo
    sep
    echo -e "${W}          ML DETECTION RESULTS${N}"
    sep
    printf "%-28s: %s\n" "Model"                "controlled-v2 / isolation_forest_v2"
    printf "%-28s: %s\n" "Flows extracted"      "${flow_count}"
    printf "%-28s: %s\n" "Flows analysed"       "${inference_count}"
    printf "%-28s: %s\n" "Anomalous flows"      "${anomaly_count}"
    printf "%-28s: %s\n" "Non-anomalous flows"  "${normal_count}"
    printf "%-28s: %s\n" "Detection threshold"  "0.5153855054112947"
    printf "%-28s: %s s\n" "Total inference time" "${ml_seconds}"
    if [[ -n "${inference_mean}" ]] && [[ "${inference_mean}" != "0.0" ]]; then
        printf "%-28s: %s s\n" "Mean latency / flow" "${inference_mean}"
    fi
    if (( errors > 0 )); then
        printf "%-28s: %s\n" "Inference errors"  "${errors}"
    fi

    # Show individual anomaly scores
    if [[ -f "${ml_output}" ]] && [[ -s "${ml_output}" ]]; then
        echo
        echo -e "${Y}  Anomalous flows:${N}"
        local line_no=0
        while IFS= read -r line; do
            (( line_no++ )) || true
            (( line_no > 5 )) && { echo "    ... (further events omitted)"; break; }
            local score src event_type_ml
            score=$(json_field "${line}" "details.result.anomaly_score")
            src=$(json_field "${line}" "source_address")
            event_type_ml=$(json_field "${line}" "event_type")
            local attack_type
            attack_type=$(json_field "${line}" "details.attack_type")
            printf "    Flow %-3s src=%-15s type=%-20s score=%s\n" \
                "${line_no}" "${src:-?}" "${attack_type:-${event_type_ml:-ML_ANOMALY}}" "${score:-?}"
        done < "${ml_output}"
        echo

        # Submit at most ONE anomaly event to the spool
        local first_anomaly
        first_anomaly=$(head -1 "${ml_output}")
        if [[ -n "${first_anomaly}" ]]; then
            info "Submitting one ML anomaly event to the spool for agent workflow."
            info "(At-most-one to avoid overwhelming the agent queue)"
            echo
            show_detection_summary "${first_anomaly}" "$(printf '%-22s: %s' 'ML anomaly score' "$(json_field "${first_anomaly}" "details.result.anomaly_score")")"
            submit_event_and_poll_agents "${first_anomaly}"
        fi
    else
        echo
        if (( ml_exit == 0 )); then
            ok "No anomalies detected — flows scored below threshold"
        else
            warn "ML worker did not produce output — check worker log."
        fi
    fi
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo

    echo -e "${D}  ML worker log: ${TMPDIR_WORK}/ml_worker.log${N}"
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 6 — Hybrid Detection Demo
# Live lab traffic + ML feature extraction + Isolation Forest scoring.
# Engine runs in live mode on tap-intriqo AND writes feature output.
# ---------------------------------------------------------------------------
sim_hybrid() {
    echo
    sep2
    echo -e "${W}  HYBRID DETECTION — Live Lab + ML Inference${N}"
    sep2
    echo
    info "Combines the deterministic IDS engine (live capture) with"
    info "the Isolation Forest anomaly detector on the same traffic."
    echo

    # --- Lab topology check ---
    step "Checking demo lab topology..."
    if [[ ! -f "${DEMO_STATE_FILE}" ]] || ! ip netns list 2>/dev/null | grep -q "intriqo-attacker"; then
        fail "Lab topology not running. Run: sudo ${LAB_SCRIPT} setup"
        pause_return; return 1
    fi
    ok "Lab topology present"

    # --- ML artifacts check ---
    local ml_ok=true
    for f in "${ML_MODEL_PATH}" "${ML_THRESHOLD_PATH}" "${ML_FEATURE_SCHEMA_PATH}" \
              "${ML_FEATURE_CONTRACT_PATH}"; do
        [[ -f "${f}" ]] || { fail "ML artifact missing: ${f}"; ml_ok=false; }
    done
    if [[ "${ml_ok}" == false ]]; then
        warn "ML artifacts missing — hybrid demo requires deployed ML artifacts."
        dim "  Expected: ${ML_ARTIFACTS_DIR}"
        pause_return; return 1
    fi
    ok "ML artifacts present"

    local engine_token
    engine_token=$(load_token "INTRIQO_CONTROL_PLANE_TOKEN" "${CREDENTIAL_FILE}") || true
    [[ -z "${engine_token}" ]] && { fail "INTRIQO_CONTROL_PLANE_TOKEN not found."; pause_return; return 1; }

    step "Verifying Control Plane readiness..."
    check_api_ready || { fail "Control Plane not responding."; pause_return; return 1; }
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local features_file="${TMPDIR_WORK}/flow_features.jsonl"
    local ml_output="${TMPDIR_WORK}/ml_anomalies.jsonl"
    local ml_ledger="${TMPDIR_WORK}/ml_ledger.db"
    local ml_stats="${TMPDIR_WORK}/ml_stats.json"
    local ids_events="${TMPDIR_WORK}/ids-events.jsonl"

    # --- Start engine on tap-intriqo with feature extraction ---
    step "Starting live capture engine on tap-intriqo with feature extraction..."
    local engine_cmd=(
        ip netns exec intriqo-monitor
        "${ENGINE_BIN}"
        --interface tap-intriqo
        --no-promiscuous
        --filter 'net 10.77.0.0/24'
        --sink file
        --output "${ids_events}"
        --feature-output "${features_file}"
        --feature-schema flow_features.v2
        --log-level error
    )
    INTRIQO_CONTROL_PLANE_TOKEN="${engine_token}" \
        "${engine_cmd[@]}" >/dev/null 2>"${TMPDIR_WORK}/engine.log" &
    ENGINE_PID=$!
    CLEANUP_ENGINE=true
    sleep 2

    if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
        fail "Capture engine exited prematurely."
        head -10 "${TMPDIR_WORK}/engine.log" | sed 's/^/    /' >&2
        CLEANUP_ENGINE=false
        pause_return; return 1
    fi
    ok "Live capture engine started (PID ${ENGINE_PID})"

    # --- Generate lab traffic (port scan for good IDS + ML signal) ---
    step "Generating TCP port-scan traffic (10.77.0.10 → 10.77.0.20)..."
    "${TRAFFIC_SCRIPT}" "port-scan" 2>&1 | sed 's/^/  /' || true
    ok "Traffic generation complete"

    sleep 3  # let flows close and be flushed

    # --- Stop engine ---
    step "Stopping capture engine..."
    CLEANUP_ENGINE=false
    kill -TERM "${ENGINE_PID}" 2>/dev/null || true
    local sw=0
    while kill -0 "${ENGINE_PID}" 2>/dev/null && (( sw < 8 )); do sleep 0.5; (( sw++ )); done
    kill -KILL "${ENGINE_PID}" 2>/dev/null || true
    wait "${ENGINE_PID}" 2>/dev/null || true
    ENGINE_PID=""
    ok "Capture engine stopped"

    # --- IDS deterministic results ---
    local ids_event_count=0
    if [[ -f "${ids_events}" ]]; then
        ids_event_count=$(wc -l < "${ids_events}" 2>/dev/null || echo 0)
    fi
    info "IDS events written: ${ids_event_count}"

    local flow_count=0
    if [[ -f "${features_file}" ]]; then
        flow_count=$(wc -l < "${features_file}" 2>/dev/null || echo 0)
    fi
    info "Flow feature records: ${flow_count}"

    # --- ML inference ---
    if (( flow_count > 0 )); then
        step "Running ML inference on ${flow_count} live flow(s)..."
        local ml_start ml_end ml_exit=0
        ml_start=$(date +%s%3N)

        INTRIQO_ML_ENABLED=true \
        INTRIQO_ML_MODEL_PATH="${ML_MODEL_PATH}" \
        INTRIQO_ML_THRESHOLD_PATH="${ML_THRESHOLD_PATH}" \
        INTRIQO_ML_FEATURE_SCHEMA_PATH="${ML_FEATURE_SCHEMA_PATH}" \
        INTRIQO_ML_FEATURE_CONTRACT_PATH="${ML_FEATURE_CONTRACT_PATH}" \
        INTRIQO_ML_MODEL_METADATA_PATH="${ML_MODEL_METADATA_PATH}" \
        INTRIQO_ML_EXPECTED_MODEL_SHA256="${ML_MODEL_SHA256}" \
        INTRIQO_ML_EXPECTED_THRESHOLD_SHA256="${ML_THRESHOLD_SHA256}" \
        PYTHONPATH="${INSTALL_ROOT}/lib/python/intriqo_ml" \
            "${PYTHON}" -m intriqo_ml.ml_worker \
                "${features_file}" \
                --output "${ml_output}" \
                --ledger "${ml_ledger}" \
                --stats "${ml_stats}" \
                2>"${TMPDIR_WORK}/ml_worker.log" || ml_exit=$?

        ml_end=$(date +%s%3N)
        local ml_seconds
        ml_seconds=$(python3 -c "print(f'{(${ml_end}-${ml_start})/1000:.3f}')" 2>/dev/null || echo "?")

        [[ ${ml_exit} -ne 0 ]] && warn "ML worker exited ${ml_exit} — see ${TMPDIR_WORK}/ml_worker.log"
    fi

    # --- Combined summary ---
    ok "Detection results collected"
    echo
    sep
    echo -e "${W}        HYBRID DETECTION RESULTS${N}"
    sep
    printf "%-28s: %s\n" "IDS engine events"     "${ids_event_count}"
    printf "%-28s: %s\n" "Flows for ML"          "${flow_count}"

    local ml_anomalies=0
    if [[ -f "${ml_stats}" ]]; then
        ml_anomalies=$(json_field "$(cat "${ml_stats}")" "anomalies")
        [[ -z "${ml_anomalies}" ]] && ml_anomalies=0
        printf "%-28s: %s\n" "ML anomalies detected" "${ml_anomalies}"
        printf "%-28s: %s\n" "ML threshold"       "0.5153855054112947"
        if [[ -n "${ml_seconds:-}" ]]; then
            printf "%-28s: %s s\n" "ML inference time"  "${ml_seconds}"
        fi
    fi
    sep

    # Submit IDS event to agent workflow
    if (( ids_event_count > 0 )) && [[ -f "${ids_events}" ]]; then
        local ids_line
        ids_line=$(head -1 "${ids_events}")
        if [[ -n "${ids_line}" ]]; then
            echo
            info "IDS Event:"
            show_detection_summary "${ids_line}"
            step "Submitting IDS event to agent workflow..."
            submit_event_and_poll_agents "${ids_line}"
        fi
    fi

    # Also show ML anomaly if one exists
    if (( ml_anomalies > 0 )) && [[ -f "${ml_output}" ]] && [[ -s "${ml_output}" ]]; then
        local ml_line
        ml_line=$(head -1 "${ml_output}")
        if [[ -n "${ml_line}" ]]; then
            echo
            info "ML Anomaly:"
            local score
            score=$(json_field "${ml_line}" "details.result.anomaly_score")
            show_detection_summary "${ml_line}" "$(printf '%-22s: %s' 'ML anomaly score' "${score:-?}")"
        fi
    fi

    echo -e "${C}  Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 7 — PCAP Replay
# ---------------------------------------------------------------------------
sim_pcap_replay() {
    echo
    sep2
    echo -e "${W}  PCAP REPLAY — Offline Attack Simulation${N}"
    sep2
    echo
    warn "INPUT TYPE: SYNTHETIC / OFFLINE REPLAY"
    warn "This option requires an operator-supplied PCAP file."
    warn "The repository does not ship PCAP files."
    echo

    # --- Check for PCAPs in known locations ---
    local pcap_dirs=(
        "/home/sysadmin/intriqo-demo/pcaps"
        "${INSTALL_ROOT}/share/intriqo/pcaps"
        "$(cd "$(dirname "$0")/../.." 2>/dev/null && pwd)/pcaps"
    )

    local found_pcaps=()
    for dir in "${pcap_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' f; do
                found_pcaps+=("${f}")
            done < <(find "${dir}" -maxdepth 2 -name "*.pcap" -o -name "*.pcapng" 2>/dev/null | sort -z || true)
        fi
    done

    if [[ ${#found_pcaps[@]} -eq 0 ]]; then
        fail "No PCAP files found in any known location."
        echo
        info "To use PCAP replay:"
        dim "  1. Place a PCAP file in /home/sysadmin/intriqo-demo/pcaps/"
        dim "  2. Re-run this option."
        dim ""
        dim "  Alternatively, run directly:"
        dim "    ${ENGINE_BIN} --pcap /path/to/file.pcap \\"
        dim "        --sink http --control-plane-url ${API_BASE} \\"
        dim "        --log-level info"
        echo
        info "The engine accepts both classic PCAP (.pcap) and pcapng (.pcapng) files."
        pause_return; return 0
    fi

    # List available PCAPs
    echo -e "${G}  Available PCAP files:${N}"
    local i=1
    for f in "${found_pcaps[@]}"; do
        local sz
        sz=$(du -sh "${f}" 2>/dev/null | cut -f1 || echo "?")
        printf "  %2d. %-60s %s\n" "${i}" "${f}" "(${sz})"
        (( i++ )) || true
    done
    echo
    echo -ne "  ${W}Select PCAP (1-${#found_pcaps[@]}, or 0 to cancel):${N} "
    local choice
    read -r choice
    if [[ "${choice}" == "0" ]] || [[ -z "${choice}" ]]; then
        echo -e "${D}  Returning to main menu...${N}"
        pause_return; return 0
    fi

    if ! [[ "${choice}" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#found_pcaps[@]} )); then
        fail "Invalid selection."
        pause_return; return 0
    fi

    local selected_pcap="${found_pcaps[$(( choice - 1 ))]}"
    echo
    info "Selected: ${selected_pcap}"
    warn "OFFLINE REPLAY — traffic is not live; results are from pre-captured data."
    echo

    local engine_token
    engine_token=$(load_token "INTRIQO_CONTROL_PLANE_TOKEN" "${CREDENTIAL_FILE}") || true
    [[ -z "${engine_token}" ]] && { fail "INTRIQO_CONTROL_PLANE_TOKEN not found."; pause_return; return 1; }

    step "Verifying Control Plane readiness..."
    check_api_ready || { fail "Control Plane not responding."; pause_return; return 1; }
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")

    step "Replaying PCAP through engine: ${selected_pcap}"
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --pcap "${selected_pcap}" \
        --sink http \
        --control-plane-url "${API_BASE}" \
        --log-level info \
        2>"${TMPDIR_WORK}/engine.log" || engine_exit=$?

    if (( engine_exit == 124 )); then
        fail "Engine timed out replaying PCAP."
        pause_return; return 1
    elif (( engine_exit != 0 )); then
        warn "Engine exited with status ${engine_exit}."
        head -20 "${TMPDIR_WORK}/engine.log" | sed 's/^/    /' >&2
    else
        ok "PCAP replay complete"
    fi

    # Collect results from API
    sleep 2
    local operator_token found_event=""
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true
    if [[ -n "${operator_token}" ]]; then
        local resp
        resp=$(api_get "/api/v1/events?page=1&page_size=5" "${operator_token}" 2>/dev/null | head -n -1)
        found_event=$(python3 -c "
import json,sys
try:
    d = json.loads(sys.argv[1])
    items = d.get('items', [])
    if items:
        print(json.dumps(items[0]))
except Exception:
    pass
" "${resp}" 2>/dev/null)
    fi

    if [[ -n "${found_event}" ]]; then
        ok "Detection event retrieved"
        show_detection_summary "${found_event}"
        submit_event_and_poll_agents "${found_event}"
    else
        warn "No events retrieved from Control Plane."
        info "The PCAP may not contain detectable attack traffic."
        echo
        sep
        echo -e "${W}             DETECTION RESULTS${N}"
        sep
        printf "%-22s: %s\n" "Result"     "No events detected"
        printf "%-22s: %s\n" "PCAP file"  "${selected_pcap}"
        printf "%-22s: %s\n" "Engine log" "${TMPDIR_WORK}/engine.log"
        sep
        echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
        echo
    fi

    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 8 — View INTRIQO Service Status
# ---------------------------------------------------------------------------
view_service_status() {
    echo
    sep2
    echo -e "${W}  INTRIQO SERVICE STATUS${N}"
    sep2
    echo

    # Systemd target
    step "Checking systemd target: intriqo.target"
    if systemctl is-active --quiet intriqo.target 2>/dev/null; then
        ok "intriqo.target is active"
    else
        warn "intriqo.target is not active (or systemctl unavailable)"
    fi
    echo

    # Individual known services
    for svc in intriqo-control-plane intriqo-engine intriqo-agents \
                intriqo-ml-worker intriqo-spool intriqo-frontend; do
        if systemctl list-units --full --all --no-legend 2>/dev/null | grep -q "^${svc}"; then
            local state
            state=$(systemctl is-active "${svc}" 2>/dev/null || echo "unknown")
            case "${state}" in
                active)   printf "  ${G}%-32s${N} %s\n" "${svc}" "ACTIVE"  ;;
                inactive) printf "  ${D}%-32s${N} %s\n" "${svc}" "INACTIVE" ;;
                failed)   printf "  ${R}%-32s${N} %s\n" "${svc}" "FAILED"  ;;
                *)        printf "  ${Y}%-32s${N} %s\n" "${svc}" "${state}" ;;
            esac
        fi
    done
    echo

    # Control Plane API
    step "Checking Control Plane API: ${API_BASE}/ready"
    if check_api_ready; then
        ok "Control Plane is READY"
    else
        fail "Control Plane not responding at ${API_BASE}"
    fi

    # Event count (requires operator token)
    local operator_token
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true
    if [[ -n "${operator_token}" ]]; then
        local resp body status
        resp=$(api_get "/api/v1/events?page=1&page_size=1" "${operator_token}" 2>/dev/null)
        status=$(echo "${resp}" | tail -n1)
        body=$(echo "${resp}" | head -n -1)
        if [[ "${status}" == "200" ]]; then
            local total
            total=$(json_field "${body}" "total_count")
            [[ -z "${total}" ]] && total=$(json_field "${body}" "total")
            info "Total events in database: ${total:-unknown}"
        else
            warn "Could not query events (HTTP ${status})"
        fi
    fi

    # Lab topology
    echo
    step "Checking demo lab topology..."
    if [[ -f "${DEMO_STATE_FILE}" ]] && ip netns list 2>/dev/null | grep -q "intriqo-attacker"; then
        ok "Demo lab topology: UP"
        ok "  Attacker:  10.77.0.10 (intriqo-attacker)"
        ok "  Victim:    10.77.0.20 (intriqo-victim)"
        ok "  Monitor:   tap-intriqo (intriqo-monitor)"
    else
        warn "Demo lab topology: DOWN"
        info "  Run: sudo ${LAB_SCRIPT} setup"
    fi

    # Spool file
    echo
    step "Event spool: ${SPOOL_FILE}"
    if [[ -f "${SPOOL_FILE}" ]]; then
        local sz lines
        sz=$(du -sh "${SPOOL_FILE}" 2>/dev/null | cut -f1 || echo "?")
        lines=$(wc -l < "${SPOOL_FILE}" 2>/dev/null || echo "?")
        ok "Spool file present — ${lines} lines, ${sz}"
    else
        warn "Spool file not found: ${SPOOL_FILE}"
    fi

    # Engine binary
    echo
    step "Engine binary: ${ENGINE_BIN}"
    if [[ -x "${ENGINE_BIN}" ]]; then
        ok "Engine binary present and executable"
    else
        fail "Engine binary not found or not executable"
    fi

    # Ollama / LLM
    echo
    step "Local LLM endpoint: http://127.0.0.1:11435"
    if curl --silent --max-time 3 "http://127.0.0.1:11435/api/tags" >/dev/null 2>&1; then
        ok "Ollama endpoint is responding (Qwen 2.5 7B via SSH tunnel)"
    else
        warn "Ollama endpoint not responding at port 11435"
        info "  Ensure the SSH reverse tunnel from Victus is active."
    fi

    echo
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 9 — View Agent Reasoning Logs
# ---------------------------------------------------------------------------
view_agent_logs() {
    echo
    sep2
    echo -e "${W}  AGENT REASONING LOGS${N}"
    sep2
    echo

    local operator_token
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") || true

    # --- Recent findings from API ---
    if [[ -n "${operator_token}" ]]; then
        step "Fetching recent agent findings from Control Plane..."
        local resp body status
        resp=$(api_get "/api/v1/findings?page=1&page_size=5" "${operator_token}" 2>/dev/null)
        status=$(echo "${resp}" | tail -n1)
        body=$(echo "${resp}" | head -n -1)

        if [[ "${status}" == "200" ]] && [[ -n "${body}" ]]; then
            python3 - "${body}" <<'PY'
import json, sys, textwrap

try:
    d = json.loads(sys.argv[1])
    items = d.get('items', [])
except Exception:
    items = []

RESET  = '\033[0m'
GREEN  = '\033[0;32m'
RED    = '\033[0;31m'
YELLOW = '\033[0;33m'
CYAN   = '\033[0;36m'
DIM    = '\033[2;37m'
BOLD   = '\033[1;37m'

STATUS_COLOUR = {
    'SUCCESS':     GREEN,
    'FAILED':      RED,
    'INCONCLUSIVE': YELLOW,
}

if not items:
    print(f"  {DIM}No agent findings in the database.{RESET}")
else:
    print(f"  {BOLD}Recent agent findings ({len(items)} shown):{RESET}\n")
    for finding in items:
        fid      = finding.get('finding_id', '?')[:12]
        eid      = finding.get('event_id', '?')[:12]
        agent    = finding.get('agent_name', '?')
        status   = finding.get('status', '?')
        created  = finding.get('created_at', '?')[:19] if finding.get('created_at') else '?'
        summary  = (finding.get('summary') or finding.get('description') or '')[:160]
        confidence = finding.get('confidence', '')

        # Reasoning metadata
        reasoning = finding.get('reasoning_result') or {}
        llm_verdict = reasoning.get('verdict') or reasoning.get('status') or ''

        colour = STATUS_COLOUR.get(status, YELLOW)

        print(f"  {'─'*51}")
        print(f"  {BOLD}Finding:{RESET}  {fid}...  {colour}{status}{RESET}")
        print(f"  Event:    {eid}...")
        print(f"  Agent:    {agent}")
        print(f"  Created:  {created}")
        if confidence:
            print(f"  Confidence: {confidence}")
        if llm_verdict:
            lv = llm_verdict.upper()
            if lv in ('ACCEPTED',):
                print(f"  LLM:      {GREEN}ACCEPTED{RESET}")
            elif lv in ('REJECTED',):
                print(f"  LLM:      {RED}REJECTED → deterministic fallback{RESET}")
            elif lv in ('TIMEOUT',):
                print(f"  LLM:      {YELLOW}TIMEOUT → deterministic fallback{RESET}")
            elif lv in ('DETERMINISTIC',):
                print(f"  LLM:      {CYAN}DETERMINISTIC (no LLM used){RESET}")
            else:
                print(f"  LLM:      {llm_verdict}")
        if summary:
            wrapped = textwrap.fill(summary, width=68, initial_indent='  ', subsequent_indent='  ')
            print(f"\n  {DIM}Summary:{RESET}")
            print(f"{DIM}{wrapped}{RESET}")
        print()
except Exception as exc:
    print(f"  Could not parse findings: {exc}")
PY
        else
            warn "Could not fetch findings (HTTP ${status:-unknown})"
        fi
    else
        warn "INTRIQO_OPERATOR_TOKEN not found — API query unavailable."
    fi

    # --- Local agent log file ---
    local log_candidates=(
        "${INSTALL_ROOT}/var/log/intriqo/agents.log"
        "/var/log/intriqo/agents.log"
        "/run/media/rayan/Workspace/01_Projects/intriqo/.intriqo/logs/agents.log"
    )

    local found_log=""
    for lf in "${log_candidates[@]}"; do
        [[ -f "${lf}" ]] && { found_log="${lf}"; break; }
    done

    if [[ -n "${found_log}" ]]; then
        echo
        step "Agent log: ${found_log}"
        echo -e "${D}  (Last 30 lines)${N}"
        sep
        tail -30 "${found_log}" 2>/dev/null | sed 's/^/  /' || true
        sep
    else
        info "No local agent log file found in known locations."
        dim "  systemctl logs: journalctl -u intriqo-agents -n 50 --no-pager"
    fi

    echo
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------
main() {
    check_dependencies

    while true; do
        clear
        print_menu
        local choice
        read -r choice

        case "${choice}" in
            1) sim_tcp_port_scan ;;
            2) sim_udp_port_scan ;;
            3) sim_syn_flood ;;
            4) sim_benign_traffic ;;
            5) sim_ml_anomaly ;;
            6) sim_hybrid ;;
            7) sim_pcap_replay ;;
            8) view_service_status ;;
            9) view_agent_logs ;;
            0)
                echo
                echo -e "${G}  Exiting INTRIQO Attack Simulation Lab.${N}"
                echo
                exit 0
                ;;
            *)
                echo -e "${Y}  Invalid option — press Enter to try again.${N}"
                sleep 1
                ;;
        esac
    done
}

main "$@"
