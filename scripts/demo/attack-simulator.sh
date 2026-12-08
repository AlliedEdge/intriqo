#!/usr/bin/env bash
# =============================================================================
#  INTRIQO ATTACK SIMULATION LAB
#  Interactive demonstration script — RC3 deployment.
#
#  Usage:  sudo bash scripts/demo/attack-simulator.sh
#
#  Simulations are loopback-only or synthetic.  No public IPs, no external
#  scanning, no firewall changes, no modifications to the deployed backend,
#  ML model, or systemd services.
#
#  Environment overrides (export before running):
#    CREDENTIAL_FILE   Path to the credential file
#                      Default: /etc/intriqo/secrets/engine-token
#                      Supported formats:
#                        KEY=VALUE (e.g. INTRIQO_CONTROL_PLANE_TOKEN=eyJ...)
#                        bare token (a single line containing the JWT)
#    ML_PYTHON         Python interpreter with venv dependencies installed
#                      Default: /home/sysadmin/intriqo-demo/ml-venv/bin/python
#    ML_ARTIFACTS_DIR  Directory containing model.joblib and companion files
#                      Default: /opt/intriqo/current/share/intriqo/models/
#                               controlled-v2/isolation-forest-v2
# =============================================================================
set -uo pipefail

# ---------------------------------------------------------------------------
# Terminal — fall back to xterm if TERM is unset or unknown so that tput/clear
# work correctly on serial consoles and minimal SSH sessions.
# ---------------------------------------------------------------------------
: "${TERM:=xterm}"
export TERM

# ---------------------------------------------------------------------------
# ANSI colours
# ---------------------------------------------------------------------------
R='\033[0;31m'   # red
G='\033[0;32m'   # green
Y='\033[0;33m'   # yellow
B='\033[0;34m'   # blue
C='\033[0;36m'   # cyan
W='\033[1;37m'   # bold white
D='\033[2;37m'   # dim white
N='\033[0m'      # reset

# ---------------------------------------------------------------------------
# Deployment constants
# All path defaults reflect the RC3 installed layout at /opt/intriqo/current.
# Every constant respects an environment override so the script is portable.
# ---------------------------------------------------------------------------
INSTALL_ROOT="/opt/intriqo/current"
ENGINE_BIN="${ENGINE_BIN:-${INSTALL_ROOT}/bin/intriqo-engine}"
SPOOL_FILE="${SPOOL_FILE:-/var/lib/intriqo/engine/events.jsonl}"
API_PORT="${API_PORT:-18000}"
DASHBOARD_PORT="${DASHBOARD_PORT:-18443}"
API_BASE="http://127.0.0.1:${API_PORT}"

# FIX 1a: honour any CREDENTIAL_FILE already exported; default to RC3 path.
# This was previously an unconditional assignment that silently discarded the
# environment value.
CREDENTIAL_FILE="${CREDENTIAL_FILE:-/etc/intriqo/secrets/engine-token}"

# ML — RC3 uses a venv in the staging directory.
ML_STAGING_DIR="${ML_STAGING_DIR:-/home/sysadmin/intriqo-demo}"
# ML_PYTHON: venv interpreter; venv provides dependencies (joblib, sklearn, etc.)
ML_PYTHON="${ML_PYTHON:-${ML_STAGING_DIR}/ml-venv/bin/python}"
# ML_SRC: intriqo_ml Python source tree staged separately from the venv.
ML_SRC="${ML_SRC:-${ML_STAGING_DIR}/ml/src}"

# ML artifact paths updated to RC3 release layout.
ML_ARTIFACTS_DIR="${ML_ARTIFACTS_DIR:-${INSTALL_ROOT}/share/intriqo/models/controlled-v2/isolation-forest-v2}"
ML_MODEL_PATH="${ML_ARTIFACTS_DIR}/model.joblib"
ML_THRESHOLD_PATH="${ML_ARTIFACTS_DIR}/threshold.json"
ML_FEATURE_SCHEMA_PATH="${ML_ARTIFACTS_DIR}/feature_schema.json"
# Correction 4: feature contract is staged alongside the ML source on RC3.
ML_FEATURE_CONTRACT_PATH="${ML_FEATURE_CONTRACT_PATH:-${ML_STAGING_DIR}/flow_features_v2.json}"
ML_MODEL_METADATA_PATH="${ML_ARTIFACTS_DIR}/model_metadata.json"

# Locked hashes — never modified by this script.
ML_MODEL_SHA256="69d7df6a027eebcaa64c227c3ab34d8a9fd44d4a0158264e86c3fb93db960cb5"
ML_THRESHOLD_SHA256="28ebd68f65e255e9c32aa433b609c4dc969402605d936b8d49c357c5979058b2"

# Timeout constants (seconds).
ENGINE_TIMEOUT=25
SPOOL_WAIT=12
AGENT_TIMEOUT=90

# ---------------------------------------------------------------------------
# Global state — cleaned up on exit.
# ---------------------------------------------------------------------------
TMPDIR_WORK=""       # unique working directory per simulation run
ENGINE_PID=""        # background engine PID (unused in synthetic mode)
CLEANUP_ENGINE=false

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
# Output helpers
# ---------------------------------------------------------------------------
ok()   { echo -e "${G}[OK]${N}  $*"; }
fail() { echo -e "${R}[FAIL]${N} $*"; }
info() { echo -e "${C}[--]${N}  $*"; }
warn() { echo -e "${Y}[WARN]${N} $*"; }
step() { echo -e "${B}[>>]${N}  $*"; }
dim()  { echo -e "${D}      $*${N}"; }

sep()  { echo -e "${D}─────────────────────────────────────────────────────${N}"; }
sep2() { echo -e "${D}═════════════════════════════════════════════════════${N}"; }

# FIX 4: guard clear — fall back to ANSI escape if the terminal does not
# support it (avoids "unknown terminal type" errors on bare consoles).
safe_clear() { clear 2>/dev/null || printf '\033[2J\033[H'; }

pause_return() {
    echo
    echo -e "${D}Press Enter to return to main menu...${N}"
    read -r _
}

# ---------------------------------------------------------------------------
# Credential helpers
#
# read_engine_token() reads CREDENTIAL_FILE and returns the engine bearer
# token on stdout.  It supports two file formats without preference:
#
#   KEY=VALUE  — searches for INTRIQO_CONTROL_PLANE_TOKEN=<value>
#   bare token — a single non-empty line that is not in KEY=VALUE form
#
# The token value is never echoed, logged, or interpolated into messages.
# Callers store it in a local variable; it flows only into HTTP headers.
#
# load_token KEY [FILE] — KEY=VALUE parser used for operator token files.
# ---------------------------------------------------------------------------

read_engine_token() {
    local file="${CREDENTIAL_FILE}"
    [[ -f "${file}" ]] || return 1

    # First pass: look for explicit KEY=VALUE assignment.
    local line value
    while IFS= read -r line || [[ -n "${line}" ]]; do
        # strip leading whitespace
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        if [[ "${line}" == "INTRIQO_CONTROL_PLANE_TOKEN="* ]]; then
            value="${line#"INTRIQO_CONTROL_PLANE_TOKEN="}"
            if [[ "${value}" == \"*\" ]]; then value="${value:1:${#value}-2}"; fi
            if [[ "${value}" == \'*\' ]]; then value="${value:1:${#value}-2}"; fi
            # strip trailing whitespace
            value="${value%"${value##*[![:space:]]}"}"
            if [[ -n "${value}" ]]; then
                printf '%s' "${value}"
                return 0
            fi
        fi
    done < "${file}"

    # Second pass: treat the first non-blank, non-comment line as a bare token.
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        # Reject lines that look like KEY=VALUE for a different key — they are
        # not a bare token and would silently pass the wrong credential.
        if [[ "${line}" == *"="* && "${line}" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
            continue
        fi
        printf '%s' "${line}"
        return 0
    done < "${file}"

    return 1
}

# load_token KEY [FILE] — KEY=VALUE format (operator / dev environments).
load_token() {
    local key="$1"
    local file="${2:-${CREDENTIAL_FILE}}"
    [[ -f "${file}" ]] || return 1
    local line value
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        if [[ "${line}" == "${key}="* ]]; then
            value="${line#"${key}="}"
            if [[ "${value}" == \"*\" ]]; then value="${value:1:${#value}-2}"; fi
            if [[ "${value}" == \'*\' ]]; then value="${value:1:${#value}-2}"; fi
            printf '%s' "${value}"
            return 0
        fi
    done < "${file}"
    return 1
}

# ---------------------------------------------------------------------------
# API helpers (operator token is optional; callers check for empty string)
# ---------------------------------------------------------------------------
api_get() {
    local path="$1" token="$2"
    curl --silent --show-error --max-time 8 \
        -H "Authorization: Bearer ${token}" \
        -w '\n%{http_code}' \
        "${API_BASE}${path}" 2>/dev/null
}

# ---------------------------------------------------------------------------
# JSON field extractor — supports dotted paths like "details.result.anomaly_score"
# ---------------------------------------------------------------------------
json_field() {
    local json="$1" field="$2"
    "${ML_PYTHON:-python3}" -c "
import json, sys
try:
    d = json.loads(sys.argv[1])
    for k in sys.argv[2].split('.'):
        d = d[k]
    print(d)
except Exception:
    pass
" "${json}" "${field}" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# mk_ml_run_dir — create a unique ML run directory that satisfies the worker's
# path-isolation requirement: outputs must be outside the input (staging) dir
# and outside the artifact directory.
# Uses /home/sysadmin/intriqo-ml-results-XXXXXX as the RC3-verified pattern.
# Falls back to /tmp on permission failure.
# ---------------------------------------------------------------------------
mk_ml_run_dir() {
    local d
    # Primary: alongside (not inside) ML_STAGING_DIR in sysadmin's home.
    d=$(mktemp -d "/home/sysadmin/intriqo-ml-results-XXXXXX" 2>/dev/null) && {
        printf '%s' "${d}"; return 0
    }
    # Fallback: /tmp (always writable by root).
    d=$(mktemp -d "/tmp/intriqo-ml-results-XXXXXX")
    printf '%s' "${d}"
}

# ---------------------------------------------------------------------------
# stamp_event_timestamp EVENT_JSON
#
# Synthetic and PCAP-replay engine runs use fixed or file-relative packet
# timestamps (e.g. Nov 2023 for --synthetic).  Before appending such an
# event to the spool, replace "timestamp" with the current wall-clock UTC
# time so the dashboard shows the actual demonstration time, not the
# synthetic source epoch.
#
# Live-capture events (--interface lo) carry real kernel timestamps and must
# NOT be rewritten — only call this for synthetic/PCAP events.
#
# Prints the corrected JSON on stdout.  Falls back to printing the original
# JSON unchanged if the replacement fails.
# ---------------------------------------------------------------------------
stamp_event_timestamp() {
    local event_json="$1"
    "${ML_PYTHON:-python3}" -c "
import json, sys
from datetime import datetime, timezone
try:
    d = json.loads(sys.argv[1])
    d['timestamp'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    print(json.dumps(d, separators=(',', ':')))
except Exception:
    print(sys.argv[1])
" "${event_json}" 2>/dev/null || printf '%s' "${event_json}"
}

# ---------------------------------------------------------------------------
# FIX 2 + FIX 6: append a JSONL event line to the spool file so the
# existing intriqo-spool service picks it up.  The spool file is owned by
# the intriqo-engine service user; we check writability before attempting the
# append and report clearly if it fails rather than silently dropping events.
# ---------------------------------------------------------------------------
append_to_spool() {
    local event_json="$1"
    local tmp
    tmp=$(mktemp)
    printf '%s\n' "${event_json}" > "${tmp}"

    if [[ ! -e "${SPOOL_FILE}" ]]; then
        warn "Spool file does not exist: ${SPOOL_FILE}"
        warn "The intriqo-spool service may not be running."
        rm -f -- "${tmp}"
        return 1
    fi

    if [[ ! -w "${SPOOL_FILE}" ]]; then
        warn "Spool file is not writable by this process: ${SPOOL_FILE}"
        warn "Ask your system administrator to grant write access to root."
        rm -f -- "${tmp}"
        return 1
    fi

    cat "${tmp}" >> "${SPOOL_FILE}"
    rm -f -- "${tmp}"
    return 0
}

# ---------------------------------------------------------------------------
# API readiness check
# ---------------------------------------------------------------------------
check_api_ready() {
    local http_status
    http_status=$(curl --silent --max-time 5 -o /dev/null -w '%{http_code}' \
        "${API_BASE}/ready" 2>/dev/null)
    [[ "${http_status}" == "200" ]]
}

# ---------------------------------------------------------------------------
# Dependency and permission checks
# FIX 3c: 'ip' is no longer mandatory — namespace operations are removed.
# ---------------------------------------------------------------------------
check_dependencies() {
    local missing=()
    for cmd in curl python3; do
        command -v "${cmd}" >/dev/null 2>&1 || missing+=("${cmd}")
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        fail "Required tools not found: ${missing[*]}"
        info "Install missing tools before running the demo."
        exit 1
    fi

    if ! command -v nmap >/dev/null 2>&1; then
        warn "nmap not found — options 1 and 6 will use synthetic mode instead of live capture."
        warn "Install nmap for live loopback demonstrations: apt install nmap"
    fi

    if ! command -v hping3 >/dev/null 2>&1; then
        warn "hping3 not found — option 3 (SYN Flood) will show UNAVAILABLE."
        warn "Install hping3 to enable the SYN flood simulation: apt install hping3"
    fi

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found or not executable: ${ENGINE_BIN}"
        info "Verify the INTRIQO RC3 release is installed at ${INSTALL_ROOT}"
        exit 1
    fi

    if [[ "${EUID}" -ne 0 ]]; then
        fail "This script must run as root (sudo bash $0)"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------------
print_banner() {
    echo
    sep2
    echo -e "${W}             INTRIQO ATTACK SIMULATION LAB${N}"
    echo -e "${D}       Final-Year Engineering Project Demonstration${N}"
    echo -e "${D}                     RC3 Deployment${N}"
    sep2
    echo
}

print_menu() {
    print_banner
    echo -e "  ${W}1.${N} ${G}TCP Port Scan${N}             ${D}(live lo capture or synthetic fallback)${N}"
    echo -e "  ${W}2.${N} ${G}UDP Port Scan${N}             ${D}(synthetic TCP-SYN probe, file-sink)${N}"
    echo -e "  ${W}3.${N} ${G}SYN Flood Simulation${N}      ${D}(live lo capture, hping3 required)${N}"
    echo -e "  ${W}4.${N} ${G}Normal / Benign Traffic${N}   ${D}(synthetic: thresholds above detection)${N}"
    echo -e "  ${W}5.${N} ${G}ML Anomaly Detection${N}      ${D}(Isolation Forest v2, flow_features.v2)${N}"
    echo -e "  ${W}6.${N} ${G}Hybrid Detection Demo${N}     ${D}(live lo capture or synthetic + ML)${N}"
    echo -e "  ${W}7.${N} ${Y}Replay Supported Attack PCAP${N}  ${D}(operator-supplied PCAP, file-sink)${N}"
    echo -e "  ${W}8.${N} ${C}View INTRIQO Service Status${N}"
    echo -e "  ${W}9.${N} ${C}View Agent Reasoning Logs${N}"
    echo -e "  ${W}0.${N} ${R}Exit${N}"
    echo
    sep2
    echo -ne "  ${W}Select an option:${N} "
}

# ---------------------------------------------------------------------------
# Detection results display
# ---------------------------------------------------------------------------
show_detection_summary() {
    local event_json="$1"
    local extra_label="${2:-}"
    local event_id event_type detector severity src_addr
    event_id=$(json_field "${event_json}" "event_id")
    event_type=$(json_field "${event_json}" "event_type")
    severity=$(json_field "${event_json}" "severity")
    src_addr=$(json_field "${event_json}" "source_address")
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
    [[ -n "${extra_label}" ]] && echo "${extra_label}"
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
}

show_no_detection_summary() {
    echo
    sep
    echo -e "${W}             DETECTION RESULTS${N}"
    sep
    printf "%-22s: %s\n" "Result"    "No alert generated"
    printf "%-22s: %s\n" "Expected"  "Thresholds not crossed — benign confirmed"
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
}

# ---------------------------------------------------------------------------
# Spool submission and agent-workflow polling
#
# Appends the event to the spool file; the existing intriqo-spool service
# deduplicates by event_id and delivers to the Control Plane.
# Operator token polling degrades gracefully when the token is absent.
# ---------------------------------------------------------------------------
submit_event_and_poll_agents() {
    local event_json="$1"
    local event_id
    event_id=$(json_field "${event_json}" "event_id")

    if [[ -z "${event_id}" ]]; then
        warn "Event JSON has no event_id — skipping spool submission."
        return 1
    fi

    step "Appending event to spool: ${SPOOL_FILE}"
    if ! append_to_spool "${event_json}"; then
        warn "Could not write to spool — event not queued for delivery."
        return 1
    fi
    ok "Event ${event_id:0:12}... appended to spool"

    # Try to load an operator token for API polling.
    # RC3 ships only the engine token; operator polling is best-effort.
    local operator_token=""
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") 2>/dev/null || true
    # Also accept a standalone INTRIQO_OPERATOR_TOKEN env var.
    : "${operator_token:=${INTRIQO_OPERATOR_TOKEN:-}}"

    if [[ -z "${operator_token}" ]]; then
        warn "No INTRIQO_OPERATOR_TOKEN available — skipping API polling."
        info "The spool service will deliver the event automatically."
        info "Check the dashboard: https://127.0.0.1:${DASHBOARD_PORT}"
        return 0
    fi

    # Wait for the event to appear via the API.
    step "Polling Control Plane for event delivery (up to ${SPOOL_WAIT}s)..."
    local deadline found_event=""
    deadline=$(( $(date +%s) + SPOOL_WAIT ))
    while (( $(date +%s) < deadline )); do
        sleep 0.6
        local resp
        resp=$(api_get "/api/v1/events/${event_id}" "${operator_token}" 2>/dev/null | head -n -1)
        if [[ -n "${resp}" ]] && \
           "${ML_PYTHON:-python3}" -c \
               "import json,sys; d=json.load(sys.stdin); assert d.get('event_id')" \
               <<< "${resp}" 2>/dev/null; then
            found_event="${resp}"
            break
        fi
    done

    if [[ -z "${found_event}" ]]; then
        warn "Event not yet visible via API after ${SPOOL_WAIT}s — it is durably queued."
        return 0
    fi
    ok "Event confirmed in Control Plane"

    # Poll for agent findings.
    step "Waiting for agent workflow (timeout: ${AGENT_TIMEOUT}s)..."
    local deadline2 finding="" dot_count=0
    deadline2=$(( $(date +%s) + AGENT_TIMEOUT ))
    while (( $(date +%s) < deadline2 )); do
        sleep 1
        (( dot_count++ )) || true
        (( dot_count % 5 == 0 )) && printf '.' >&2
        local findings_resp
        findings_resp=$(api_get "/api/v1/findings?event_id=${event_id}&page_size=5" \
            "${operator_token}" 2>/dev/null | head -n -1)
        [[ -z "${findings_resp}" ]] && continue
        local count
        count=$("${ML_PYTHON:-python3}" -c "
import json,sys
try:
    d=json.loads(sys.argv[1])
    hits=[i for i in d.get('items',[]) if i.get('event_id')==sys.argv[2]]
    print(len(hits))
except Exception:
    print(0)
" "${findings_resp}" "${event_id}" 2>/dev/null | head -1)
        if [[ "${count:-0}" -gt 0 ]]; then
            finding=$("${ML_PYTHON:-python3}" -c "
import json,sys
try:
    d=json.loads(sys.argv[1])
    hits=[i for i in d.get('items',[]) if i.get('event_id')==sys.argv[2]]
    if hits: print(json.dumps(hits[0]))
except Exception:
    pass
" "${findings_resp}" "${event_id}" 2>/dev/null)
            break
        fi
    done
    printf '\n' >&2

    if [[ -n "${finding}" ]]; then
        ok "Agent workflow completed"
        display_agent_finding "${finding}"
    else
        warn "No agent finding received within ${AGENT_TIMEOUT}s."
        info "The agent may still be processing; check the dashboard."
    fi
}

# ---------------------------------------------------------------------------
# Agent finding display
# ---------------------------------------------------------------------------
display_agent_finding() {
    local finding_json="$1"
    local status agent_name summary confidence llm_verdict
    status=$(json_field "${finding_json}" "status")
    agent_name=$(json_field "${finding_json}" "agent_name")
    confidence=$(json_field "${finding_json}" "confidence")
    summary=$("${ML_PYTHON:-python3}" -c "
import json,sys
try:
    d=json.loads(sys.argv[1])
    print((d.get('summary') or d.get('description') or '')[:240])
except Exception:
    pass
" "${finding_json}" 2>/dev/null)
    llm_verdict=$("${ML_PYTHON:-python3}" -c "
import json,sys
try:
    d=json.loads(sys.argv[1])
    r=d.get('reasoning_result') or {}
    print(r.get('verdict') or r.get('status') or '')
except Exception:
    pass
" "${finding_json}" 2>/dev/null)

    echo
    sep
    echo -e "${W}          AGENT WORKFLOW RECEIPT${N}"
    sep
    printf "%-22s: %s\n" "Agent"          "${agent_name:-unknown}"
    printf "%-22s: %s\n" "Finding status" "${status:-unknown}"
    [[ -n "${confidence}" ]] && printf "%-22s: %s\n" "Confidence" "${confidence}"
    if [[ -n "${llm_verdict}" ]]; then
        case "${llm_verdict^^}" in
            ACCEPTED)     printf "%-22s: ${G}%s${N}\n" "LLM reasoning" "ACCEPTED" ;;
            REJECTED)     printf "%-22s: ${R}%s${N}\n" "LLM reasoning" "REJECTED — deterministic fallback applied" ;;
            TIMEOUT)      printf "%-22s: ${Y}%s${N}\n" "LLM reasoning" "TIMEOUT — deterministic fallback applied" ;;
            DETERMINISTIC) printf "%-22s: ${C}%s${N}\n" "LLM reasoning" "DETERMINISTIC (no LLM)" ;;
            *)            printf "%-22s: %s\n"   "LLM reasoning" "${llm_verdict}" ;;
        esac
    fi
    if [[ -n "${summary}" ]]; then
        echo
        echo -e "  ${D}Summary:${N}"
        printf '%s\n' "  ${summary}" | fold -s -w 72 | sed 's/^/    /'
    fi
    sep
}

# ---------------------------------------------------------------------------
# Common: run a synthetic engine simulation, write events to file-sink,
# append to the spool, and collect results.
#
# FIX 2 + FIX 3: all simulations now use --sink file.  The engine writes to
# a unique temp path; this script appends non-empty events to the spool.
# No network namespace is required.
# ---------------------------------------------------------------------------
run_synthetic_simulation() {
    # Positional args:
    #   $1  display_name  — human label shown in the header
    #   $2… engine_args   — extra engine flags (after the common set)
    local display_name="$1"; shift
    local extra_engine_args=("$@")

    echo
    sep2
    echo -e "${W}  SYNTHETIC — ${display_name}${N}"
    sep2
    echo
    info "Mode: synthetic (no raw capture socket, no network namespaces)"
    info "Source: 192.0.2.10 → 198.51.100.20 (RFC 5737 documentation range)"
    echo

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."
        info "Check: systemctl status intriqo.target"
        pause_return; return 1
    fi
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"
    local engine_log="${TMPDIR_WORK}/engine.log"

    step "Running engine..."
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --sink file \
        --output "${events_out}" \
        --log-level error \
        "${extra_engine_args[@]}" \
        >"${TMPDIR_WORK}/engine.stdout" 2>"${engine_log}" || engine_exit=$?

    if (( engine_exit == 124 )); then
        fail "Engine timed out after ${ENGINE_TIMEOUT}s."
        head -10 "${engine_log}" | sed 's/^/    /' >&2
        pause_return; return 1
    elif (( engine_exit != 0 )); then
        fail "Engine exited with status ${engine_exit}."
        head -15 "${engine_log}" | sed 's/^/    /' >&2
        pause_return; return 1
    fi
    ok "Engine completed"

    # Count events produced.
    local event_count=0
    if [[ -f "${events_out}" ]]; then
        event_count=$(wc -l < "${events_out}" 2>/dev/null || echo 0)
        event_count=$(( event_count + 0 ))
    fi

    ok "Detection results collected"

    if (( event_count > 0 )); then
        # Pick the first event for display and spool submission.
        # Stamp wall-clock time — synthetic packets carry a fixed 2023 epoch.
        local first_event stamped_event
        first_event=$(head -1 "${events_out}")
        stamped_event=$(stamp_event_timestamp "${first_event}")
        show_detection_summary "${stamped_event}"
        step "Submitting event to spool for agent workflow..."
        submit_event_and_poll_agents "${stamped_event}"
    else
        show_no_detection_summary
    fi

    dim "Engine log: ${engine_log}"
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 1 — TCP Port Scan
#
# Primary path: bounded live capture on loopback (--interface lo).
# nmap sends a SYN scan across 10 ports on 127.0.0.1; the engine captures on
# lo and the PortScanDetector fires.  This was verified working on Dell RC3.
#
# Fallback: if nmap is absent or the live capture fails, run --synthetic.
# Both paths use --sink file and append to the spool.
# ---------------------------------------------------------------------------
sim_tcp_port_scan() {
    echo
    sep2
    echo -e "${W}  TCP PORT SCAN${N}"
    sep2
    echo

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi
    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."
        info "Check: systemctl status intriqo.target"
        pause_return; return 1
    fi
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"
    local engine_log="${TMPDIR_WORK}/engine.log"
    local used_synthetic=false   # track so we can stamp timestamps if needed

    if command -v nmap >/dev/null 2>&1; then
        info "Mode: live capture on loopback (--interface lo)"
        info "Traffic: nmap SYN scan → 127.0.0.1 ports 10080-10089"
        echo

        step "Starting capture engine on lo..."
        "${ENGINE_BIN}" \
            --interface lo \
            --no-promiscuous \
            --filter 'tcp and dst host 127.0.0.1 and dst portrange 10080-10089' \
            --sink file \
            --output "${events_out}" \
            --portscan-unique-port-threshold 10 \
            --portscan-minimum-attempts 10 \
            --log-level error \
            >"${TMPDIR_WORK}/engine.stdout" 2>"${engine_log}" &
        ENGINE_PID=$!
        CLEANUP_ENGINE=true

        # Give the engine 1.5 s to open the capture socket.
        sleep 1.5
        if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
            fail "Capture engine exited prematurely."
            head -15 "${engine_log}" | sed 's/^/    /' >&2
            CLEANUP_ENGINE=false
            info "Falling back to synthetic mode..."
            _tcp_scan_synthetic "${events_out}" "${engine_log}" || { pause_return; return 1; }
            used_synthetic=true
        else
            ok "Capture engine started (PID ${ENGINE_PID})"
            step "Generating TCP SYN scan on loopback (10 ports)..."
            nmap -sS -p 10080-10089 --max-retries 1 --host-timeout 5s \
                127.0.0.1 >/dev/null 2>&1 || true
            ok "Scan complete"

            step "Waiting for flow expiry and detection (3 s)..."
            sleep 3

            step "Stopping capture engine..."
            CLEANUP_ENGINE=false
            kill -TERM "${ENGINE_PID}" 2>/dev/null || true
            local sw=0
            while kill -0 "${ENGINE_PID}" 2>/dev/null && (( sw < 8 )); do
                sleep 0.5; (( sw++ )) || true
            done
            kill -KILL "${ENGINE_PID}" 2>/dev/null || true
            wait "${ENGINE_PID}" 2>/dev/null || true
            ENGINE_PID=""
            ok "Capture engine stopped"
        fi
    else
        warn "nmap not found — using synthetic mode (install nmap for live capture)"
        echo
        _tcp_scan_synthetic "${events_out}" "${engine_log}" || { pause_return; return 1; }
        used_synthetic=true
    fi

    local event_count=0
    [[ -f "${events_out}" ]] && \
        event_count=$(wc -l < "${events_out}" 2>/dev/null || echo 0)
    event_count=$(( event_count + 0 ))

    ok "Detection results collected"
    if (( event_count > 0 )); then
        local first_event stamped_event
        first_event=$(head -1 "${events_out}")
        # Stamp wall-clock time only for synthetic events (fixed 2023 epoch).
        if [[ "${used_synthetic}" == true ]]; then
            stamped_event=$(stamp_event_timestamp "${first_event}")
        else
            stamped_event="${first_event}"
        fi
        show_detection_summary "${stamped_event}"
        step "Submitting event to spool for agent workflow..."
        submit_event_and_poll_agents "${stamped_event}"
    else
        show_no_detection_summary
    fi

    dim "Engine log: ${engine_log}"
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# Shared synthetic fallback for TCP port scan.
_tcp_scan_synthetic() {
    local events_out="$1" engine_log="$2"
    info "Mode: synthetic (192.0.2.10 → 198.51.100.20)"
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 20 \
        --synthetic-unique-ports 10 \
        --portscan-unique-port-threshold 10 \
        --portscan-minimum-attempts 10 \
        --sink file \
        --output "${events_out}" \
        --log-level error \
        >/dev/null 2>"${engine_log}" || engine_exit=$?
    if (( engine_exit == 124 )); then
        fail "Engine timed out."; return 1
    elif (( engine_exit != 0 )); then
        fail "Engine exited with status ${engine_exit}."
        head -15 "${engine_log}" | sed 's/^/    /' >&2
        return 1
    fi
    ok "Synthetic engine completed"
}

# ---------------------------------------------------------------------------
# Option 2 — UDP Port Scan
#
# FIX 3b: The engine --synthetic source generates TCP SYNs only; it cannot
# produce UDP flows.  A UDP port scan therefore cannot be reproduced in
# synthetic mode without the lab topology.
#
# This option demonstrates the PortScanDetector with a TCP probe burst and
# labels the input type clearly so the audience understands the constraint.
# ---------------------------------------------------------------------------
sim_udp_port_scan() {
    echo
    sep2
    echo -e "${W}  UDP PORT SCAN — Synthetic Fallback${N}"
    sep2
    echo
    warn "INPUT TYPE: SYNTHETIC TCP (not native UDP)"
    warn "The engine --synthetic source generates TCP SYN packets only."
    warn "A genuine UDP port scan requires the isolated lab topology."
    warn "(scripts/lab/intriqo-demo.sh setup + generate-demo-traffic.sh udp-port-scan)"
    echo
    info "Demonstrating the PortScanDetector with a synthetic TCP probe burst instead."
    info "The detection logic, event schema, and agent workflow are identical."
    echo

    run_synthetic_simulation "Port Scan (Synthetic TCP — UDP label)" \
        --synthetic-packets 20 \
        --synthetic-unique-ports 10 \
        --portscan-unique-port-threshold 10 \
        --portscan-minimum-attempts 10
}

# ---------------------------------------------------------------------------
# Option 3 — SYN Flood Simulation
#
# The SynFloodDetector groups flows by BucketKey{src_ip, dst_ip, dst_port}.
# It requires minimum_attempts unique flow IDs *per bucket* (same dst_port).
#
# The engine --synthetic source sends packets with a fixed source port (49152)
# to rotating destination ports (1..unique_ports).  Each packet maps to a
# different dst_port → different bucket → each bucket has only 1 attempt and
# can never reach minimum_attempts.  Synthetic mode therefore cannot trigger
# SYN_FLOOD regardless of threshold settings.
#
# Primary path: live loopback capture (--interface lo) with hping3 generating
# 100 SYN packets with randomised source ports to a single destination port.
# This creates 100 unique 5-tuples in the same bucket and fires the detector
# at default or near-default thresholds.
#
# Fallback: if hping3 is absent, the simulation is marked UNAVAILABLE with a
# clear explanation rather than fabricating a result via synthetic mode.
# ---------------------------------------------------------------------------
sim_syn_flood() {
    echo
    sep2
    echo -e "${W}  SYN FLOOD SIMULATION${N}"
    sep2
    echo

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi
    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."
        info "Check: systemctl status intriqo.target"
        pause_return; return 1
    fi
    ok "Control Plane ready"

    if ! command -v hping3 >/dev/null 2>&1; then
        echo
        fail "hping3 not found — SYN flood simulation is UNAVAILABLE."
        echo
        warn "WHY synthetic mode cannot substitute:"
        dim "  The engine --synthetic source sends packets with a fixed source port"
        dim "  (49152) to rotating destination ports.  The SynFloodDetector groups"
        dim "  flows by {src_ip, dst_ip, dst_port}.  Each synthetic packet lands in"
        dim "  a different bucket with only 1 attempt — the minimum_attempts check"
        dim "  can never be satisfied regardless of threshold settings."
        echo
        info "Install hping3 to enable this simulation:"
        dim "  sudo apt install hping3"
        echo
        info "Manual equivalent (once hping3 is installed):"
        dim "  sudo hping3 -S --flood --rand-source -p 19999 127.0.0.1 -c 150"
        echo
        pause_return; return 0
    fi

    warn "INPUT TYPE: LIVE LOOPBACK"
    info "hping3 sends 150 TCP SYN packets with randomised source ports to 127.0.0.1:19999"
    info "BPF filter restricts capture to that port only — no other traffic is affected."
    echo

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"
    local engine_log="${TMPDIR_WORK}/engine.log"

    step "Starting capture engine on lo..."
    "${ENGINE_BIN}" \
        --interface lo \
        --no-promiscuous \
        --filter 'tcp and dst host 127.0.0.1 and dst port 19999' \
        --sink file \
        --output "${events_out}" \
        --synflood-window 10 \
        --synflood-minimum-observation 0.5 \
        --synflood-minimum-attempts 100 \
        --synflood-minimum-rate 50 \
        --synflood-incomplete-ratio 0.9 \
        --synflood-minimum-incomplete 50 \
        --synflood-cooldown 5 \
        --synflood-state-expiration 30 \
        --flow-idle-timeout 20 \
        --log-level error \
        >"${TMPDIR_WORK}/engine.stdout" 2>"${engine_log}" &
    ENGINE_PID=$!
    CLEANUP_ENGINE=true

    sleep 1.5
    if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
        fail "Capture engine exited prematurely."
        head -15 "${engine_log}" | sed 's/^/    /' >&2
        CLEANUP_ENGINE=false
        pause_return; return 1
    fi
    ok "Capture engine started (PID ${ENGINE_PID})"

    step "Sending 150 SYN packets to 127.0.0.1:19999 (randomised source ports)..."
    # hping3 --flood is unbounded; use -c 150 for a fixed burst.
    # --rand-source generates random source IPs AND random source ports.
    hping3 -S --rand-source -p 19999 -c 150 127.0.0.1 >/dev/null 2>&1 || true
    ok "SYN burst complete"

    step "Waiting for flow expiry and detection (12 s)..."
    sleep 12

    step "Stopping capture engine..."
    CLEANUP_ENGINE=false
    kill -TERM "${ENGINE_PID}" 2>/dev/null || true
    local sw=0
    while kill -0 "${ENGINE_PID}" 2>/dev/null && (( sw < 10 )); do
        sleep 0.5; (( sw++ )) || true
    done
    kill -KILL "${ENGINE_PID}" 2>/dev/null || true
    wait "${ENGINE_PID}" 2>/dev/null || true
    ENGINE_PID=""
    ok "Capture engine stopped"

    local event_count=0
    [[ -f "${events_out}" ]] && \
        event_count=$(wc -l < "${events_out}" 2>/dev/null || echo 0)
    event_count=$(( event_count + 0 ))

    ok "Detection results collected"
    if (( event_count > 0 )); then
        local first_event
        first_event=$(head -1 "${events_out}")
        show_detection_summary "${first_event}"
        step "Submitting event to spool for agent workflow..."
        submit_event_and_poll_agents "${first_event}"
    else
        show_no_detection_summary
        warn "No SYN_FLOOD event generated."
        info "Check the engine log: ${engine_log}"
        dim "  Common causes: hping3 rate was too low, or the BPF filter dropped packets."
    fi

    dim "Engine log: ${engine_log}"
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 4 — Normal / Benign Traffic
# Synthetic source emits 5 unique-port SYNs; thresholds are set to 20.
# No detection event should be produced.
# ---------------------------------------------------------------------------
sim_benign_traffic() {
    echo
    sep2
    echo -e "${W}  SYNTHETIC — Normal / Benign Traffic${N}"
    sep2
    echo
    info "Mode: synthetic (no raw capture socket)"
    info "Synthetic source: 5 unique-port TCP SYNs (192.0.2.10 → 198.51.100.20)"
    info "PortScan threshold: 20 unique ports — will NOT be crossed."
    info "Expected result: zero detection events."
    echo

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    step "Verifying Control Plane readiness..."
    if ! check_api_ready; then
        fail "Control Plane at ${API_BASE} is not responding."; pause_return; return 1
    fi
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"

    step "Running synthetic engine (5 packets, threshold=20 — below detection)..."
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 5 \
        --synthetic-unique-ports 5 \
        --portscan-unique-port-threshold 20 \
        --portscan-minimum-attempts 20 \
        --sink file \
        --output "${events_out}" \
        --log-level error \
        2>"${TMPDIR_WORK}/engine.log" || engine_exit=$?

    if (( engine_exit == 124 )); then
        warn "Engine timed out — unusual for synthetic mode."
    elif (( engine_exit != 0 )); then
        warn "Engine exited with status ${engine_exit}."
        head -10 "${TMPDIR_WORK}/engine.log" | sed 's/^/    /' >&2
    else
        ok "Synthetic engine completed"
    fi

    local event_count=0
    if [[ -f "${events_out}" ]]; then
        event_count=$(wc -l < "${events_out}" 2>/dev/null || echo 0)
        event_count=$(( event_count + 0 ))
    fi

    ok "Detection results collected"
    if (( event_count == 0 )); then
        ok "No detection event generated — benign traffic confirmed"
        show_no_detection_summary
    else
        warn "Unexpected event detected (count: ${event_count})"
        info "This may indicate a configuration difference on this deployment."
        local ev
        ev=$(head -1 "${events_out}")
        show_detection_summary "${ev}"
    fi

    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 5 — ML Anomaly Detection
#
# FIX 5: uses ML_PYTHON (venv interpreter) instead of system python3.
# FIX 5b: PYTHONPATH is NOT set — the venv already has intriqo_ml installed.
# FIX 5c: per-run output directories are created under ML_STAGING_DIR so the
#   ML worker's path-isolation requirement (outputs outside artifact dirs) is
#   always satisfied.  /tmp is used as an emergency fallback only.
# FIX 2: engine uses --sink file; events are appended to spool afterwards.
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
        [[ -f "${f}" ]] || { fail "ML artifact not found: ${f}"; ml_ok=false; }
    done
    if [[ "${ml_ok}" == false ]]; then
        warn "ML artifacts missing from: ${ML_ARTIFACTS_DIR}"
        info "Set ML_ARTIFACTS_DIR to the correct path before running."
        pause_return; return 1
    fi
    ok "ML artifacts present"

    # --- Check ML Python ---
    if [[ ! -x "${ML_PYTHON}" ]]; then
        fail "ML Python interpreter not found or not executable: ${ML_PYTHON}"
        info "Set ML_PYTHON or create the venv: ${ML_STAGING_DIR}/ml-venv"
        pause_return; return 1
    fi
    ok "ML Python: ${ML_PYTHON}"

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    # --- Create per-run staging dir under ML_STAGING_DIR ---
    # ML worker requires output/ledger/stats outside the staging and artifact dirs.
    local run_dir
    run_dir=$(mk_ml_run_dir)
    TMPDIR_WORK="${run_dir}"

    local features_file="${run_dir}/flow_features.jsonl"
    local events_out="${run_dir}/engine-events.jsonl"
    local ml_output="${run_dir}/ml_anomalies.jsonl"
    local ml_ledger="${run_dir}/ml_ledger.db"
    local ml_stats="${run_dir}/ml_stats.json"

    # --- Run engine: synthetic mode + feature extraction ---
    step "Running engine (synthetic + flow_features.v2 output)..."
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 20 \
        --synthetic-unique-ports 10 \
        --portscan-unique-port-threshold 10 \
        --portscan-minimum-attempts 10 \
        --sink file \
        --output "${events_out}" \
        --feature-output "${features_file}" \
        --feature-schema flow_features.v2 \
        --log-level error \
        2>"${run_dir}/engine.log" || engine_exit=$?

    if (( engine_exit == 124 )); then
        fail "Engine timed out generating features."; pause_return; return 1
    elif (( engine_exit != 0 )); then
        fail "Engine exited with status ${engine_exit}."
        head -15 "${run_dir}/engine.log" | sed 's/^/    /' >&2
        pause_return; return 1
    fi
    ok "Engine completed"

    local flow_count=0
    [[ -f "${features_file}" ]] && flow_count=$(wc -l < "${features_file}" 2>/dev/null || echo 0)
    flow_count=$(( flow_count + 0 ))
    info "Flows extracted: ${flow_count}"

    if (( flow_count == 0 )); then
        warn "No flow feature records produced by engine."
        info "The synthetic source may not have flushed flows in this run."
        pause_return; return 1
    fi

    # --- Run ML worker ---
    step "Running Isolation Forest inference on ${flow_count} flow(s)..."
    local ml_start ml_end ml_seconds ml_exit=0
    ml_start=$(date +%s%3N)

    # PYTHONPATH points to the staged intriqo_ml source; the venv supplies
    # all third-party dependencies (joblib, sklearn, pydantic, numpy).
    PYTHONPATH="${ML_SRC}" \
    INTRIQO_ML_ENABLED=true \
    INTRIQO_ML_MODEL_PATH="${ML_MODEL_PATH}" \
    INTRIQO_ML_THRESHOLD_PATH="${ML_THRESHOLD_PATH}" \
    INTRIQO_ML_FEATURE_SCHEMA_PATH="${ML_FEATURE_SCHEMA_PATH}" \
    INTRIQO_ML_FEATURE_CONTRACT_PATH="${ML_FEATURE_CONTRACT_PATH}" \
    INTRIQO_ML_MODEL_METADATA_PATH="${ML_MODEL_METADATA_PATH}" \
    INTRIQO_ML_EXPECTED_MODEL_SHA256="${ML_MODEL_SHA256}" \
    INTRIQO_ML_EXPECTED_THRESHOLD_SHA256="${ML_THRESHOLD_SHA256}" \
        "${ML_PYTHON}" -m intriqo_ml.ml_worker \
            "${features_file}" \
            --output "${ml_output}" \
            --ledger "${ml_ledger}" \
            --stats "${ml_stats}" \
            2>"${run_dir}/ml_worker.log" || ml_exit=$?

    ml_end=$(date +%s%3N)
    ml_seconds=$("${ML_PYTHON:-python3}" -c \
        "print(f'{(${ml_end}-${ml_start})/1000:.3f}')" 2>/dev/null || echo "?")

    if (( ml_exit != 0 )); then
        fail "ML worker exited with status ${ml_exit}."
        head -20 "${run_dir}/ml_worker.log" | sed 's/^/    /' >&2
        # Continue to show whatever stats were written.
    fi

    # --- Parse stats ---
    local stats_json="" anomaly_count=0 inference_count=0 inference_mean="" errors=0
    if [[ -f "${ml_stats}" ]]; then
        stats_json=$(cat "${ml_stats}" 2>/dev/null)
        anomaly_count=$(json_field "${stats_json}" "anomalies"); anomaly_count=$(( ${anomaly_count:-0} + 0 ))
        inference_count=$(json_field "${stats_json}" "inference_count"); inference_count=$(( ${inference_count:-0} + 0 ))
        errors=$(json_field "${stats_json}" "inference_errors"); errors=$(( ${errors:-0} + 0 ))
        inference_mean=$(json_field "${stats_json}" "inference_seconds_mean")
    fi
    local normal_count=$(( inference_count - anomaly_count ))
    [[ "${normal_count}" -lt 0 ]] && normal_count=0

    # --- Display ML summary ---
    ok "Inference completed"
    echo
    sep
    echo -e "${W}          ML DETECTION RESULTS${N}"
    sep
    printf "%-28s: %s\n" "Model"               "controlled-v2 / isolation_forest_v2"
    printf "%-28s: %s\n" "Flows extracted"     "${flow_count}"
    printf "%-28s: %s\n" "Flows analysed"      "${inference_count}"
    printf "%-28s: %s\n" "Anomalous flows"     "${anomaly_count}"
    printf "%-28s: %s\n" "Non-anomalous flows" "${normal_count}"
    printf "%-28s: %s\n" "Detection threshold" "0.5153855054112947"
    printf "%-28s: %s s\n" "Total inference time" "${ml_seconds}"
    if [[ -n "${inference_mean}" ]] && [[ "${inference_mean}" != "0.0" ]]; then
        printf "%-28s: %s s\n" "Mean latency / flow" "${inference_mean}"
    fi
    (( errors > 0 )) && printf "%-28s: %s\n" "Inference errors" "${errors}"

    if [[ -f "${ml_output}" ]] && [[ -s "${ml_output}" ]]; then
        echo
        echo -e "${Y}  Anomalous flows:${N}"
        local line_no=0
        while IFS= read -r line; do
            (( line_no++ )) || true
            (( line_no > 5 )) && { echo "    ... (further events omitted)"; break; }
            local score src attack_type
            score=$(json_field "${line}" "details.result.anomaly_score")
            src=$(json_field "${line}" "source_address")
            attack_type=$(json_field "${line}" "details.attack_type")
            [[ -z "${attack_type}" ]] && attack_type=$(json_field "${line}" "event_type")
            printf "    Flow %-3s src=%-15s type=%-20s score=%s\n" \
                "${line_no}" "${src:-?}" "${attack_type:-ML_ANOMALY}" "${score:-?}"
        done < "${ml_output}"
        echo

        # Submit at most ONE anomaly event to the spool.
        local first_anomaly stamped_anomaly
        first_anomaly=$(head -1 "${ml_output}")
        if [[ -n "${first_anomaly}" ]]; then
            info "Submitting one ML anomaly to spool (at-most-one per demo run)."
            stamped_anomaly=$(stamp_event_timestamp "${first_anomaly}")
            local score
            score=$(json_field "${stamped_anomaly}" "details.result.anomaly_score")
            show_detection_summary "${stamped_anomaly}" \
                "$(printf '%-22s: %s' 'ML anomaly score' "${score:-?}")"
            submit_event_and_poll_agents "${stamped_anomaly}"
        fi
    else
        echo
        if (( ml_exit == 0 )); then
            ok "No anomalies detected — flows scored below threshold"
        else
            warn "ML worker produced no output — see worker log."
        fi
    fi
    sep
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    dim "ML worker log: ${run_dir}/ml_worker.log"
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# Shared synthetic fallback for hybrid demo.
_hybrid_synthetic() {
    local ids_events="$1" features_file="$2" engine_log="$3"
    info "Mode: synthetic (192.0.2.10 → 198.51.100.20)"
    local engine_exit=0
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --synthetic \
        --synthetic-packets 20 \
        --synthetic-unique-ports 10 \
        --portscan-unique-port-threshold 10 \
        --portscan-minimum-attempts 10 \
        --sink file \
        --output "${ids_events}" \
        --feature-output "${features_file}" \
        --feature-schema flow_features.v2 \
        --log-level error \
        >/dev/null 2>"${engine_log}" || engine_exit=$?
    if (( engine_exit == 124 )); then
        fail "Engine timed out."; return 1
    elif (( engine_exit != 0 )); then
        fail "Engine exited with status ${engine_exit}."
        head -15 "${engine_log}" | sed 's/^/    /' >&2
        return 1
    fi
    ok "Synthetic engine completed"
    return 0
}

# ---------------------------------------------------------------------------
# Option 6 — Hybrid Detection Demo
#
# Primary path: live loopback capture (--interface lo) + feature extraction,
# followed by ML inference.  Verified working on Dell RC3.
# Falls back to synthetic if nmap is absent.
# ---------------------------------------------------------------------------
sim_hybrid() {
    echo
    sep2
    echo -e "${W}  HYBRID DETECTION — Live IDS + ML Inference${N}"
    sep2
    echo
    info "Runs the C++ IDS engine (live loopback or synthetic) alongside"
    info "the Isolation Forest anomaly detector on the same traffic."
    echo

    # --- ML artifacts ---
    local ml_ok=true
    for f in "${ML_MODEL_PATH}" "${ML_THRESHOLD_PATH}" "${ML_FEATURE_SCHEMA_PATH}" \
              "${ML_FEATURE_CONTRACT_PATH}"; do
        [[ -f "${f}" ]] || { fail "ML artifact missing: ${f}"; ml_ok=false; }
    done
    if [[ "${ml_ok}" == false ]]; then
        warn "ML artifacts missing — hybrid demo requires deployed ML artifacts."
        dim "  Set ML_ARTIFACTS_DIR to the correct path."
        pause_return; return 1
    fi
    ok "ML artifacts present"

    if [[ ! -x "${ML_PYTHON}" ]]; then
        fail "ML Python not found: ${ML_PYTHON}"; pause_return; return 1
    fi
    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    step "Verifying Control Plane readiness..."
    check_api_ready || { fail "Control Plane not responding."; pause_return; return 1; }
    ok "Control Plane ready"

    # ML worker requires output/ledger/stats outside the staging and artifact dirs.
    local run_dir hybrid_used_synthetic=false
    run_dir=$(mk_ml_run_dir)
    TMPDIR_WORK="${run_dir}"

    local ids_events="${run_dir}/ids-events.jsonl"
    local features_file="${run_dir}/flow_features.jsonl"
    local ml_output="${run_dir}/ml_anomalies.jsonl"
    local ml_ledger="${run_dir}/ml_ledger.db"
    local ml_stats="${run_dir}/ml_stats.json"

    # --- Run engine (live loopback preferred, synthetic fallback) ---
    local engine_exit=0
    if command -v nmap >/dev/null 2>&1; then
        info "Mode: live capture on loopback (--interface lo)"
        echo

        step "Starting capture engine on lo with feature extraction..."
        "${ENGINE_BIN}" \
            --interface lo \
            --no-promiscuous \
            --filter 'tcp and dst host 127.0.0.1 and dst portrange 10080-10089' \
            --sink file \
            --output "${ids_events}" \
            --feature-output "${features_file}" \
            --feature-schema flow_features.v2 \
            --portscan-unique-port-threshold 10 \
            --portscan-minimum-attempts 10 \
            --log-level error \
            >"${run_dir}/engine.stdout" 2>"${run_dir}/engine.log" &
        ENGINE_PID=$!
        CLEANUP_ENGINE=true

        sleep 1.5
        if ! kill -0 "${ENGINE_PID}" 2>/dev/null; then
            fail "Capture engine exited prematurely."
            head -15 "${run_dir}/engine.log" | sed 's/^/    /' >&2
            CLEANUP_ENGINE=false
            warn "Falling back to synthetic mode..."
            _hybrid_synthetic "${ids_events}" "${features_file}" "${run_dir}/engine.log"
            engine_exit=$?
            hybrid_used_synthetic=true
        else
            ok "Capture engine started (PID ${ENGINE_PID})"
            step "Generating TCP SYN scan on loopback (10 ports)..."
            nmap -sS -p 10080-10089 --max-retries 1 --host-timeout 5s \
                127.0.0.1 >/dev/null 2>&1 || true
            ok "Scan complete"
            step "Waiting for flow expiry (3 s)..."
            sleep 3
            step "Stopping capture engine..."
            CLEANUP_ENGINE=false
            kill -TERM "${ENGINE_PID}" 2>/dev/null || true
            local sw=0
            while kill -0 "${ENGINE_PID}" 2>/dev/null && (( sw < 8 )); do
                sleep 0.5; (( sw++ )) || true
            done
            kill -KILL "${ENGINE_PID}" 2>/dev/null || true
            wait "${ENGINE_PID}" 2>/dev/null || true
            ENGINE_PID=""
            ok "Capture engine stopped"
        fi
    else
        warn "nmap not found — using synthetic mode (install nmap for live capture)"
        echo
        _hybrid_synthetic "${ids_events}" "${features_file}" "${run_dir}/engine.log"
        engine_exit=$?
        hybrid_used_synthetic=true
    fi

    if (( engine_exit != 0 )); then
        pause_return; return 1
    fi

    local ids_count flow_count
    ids_count=$(wc -l < "${ids_events}" 2>/dev/null || echo 0); ids_count=$(( ids_count + 0 ))
    flow_count=$(wc -l < "${features_file}" 2>/dev/null || echo 0); flow_count=$(( flow_count + 0 ))
    info "IDS events: ${ids_count}"
    info "Flow feature records: ${flow_count}"

    # --- ML inference ---
    local ml_exit=0 ml_seconds="?"
    if (( flow_count > 0 )); then
        step "Running ML inference on ${flow_count} flow(s)..."
        local ml_start ml_end
        ml_start=$(date +%s%3N)
        PYTHONPATH="${ML_SRC}" \
        INTRIQO_ML_ENABLED=true \
        INTRIQO_ML_MODEL_PATH="${ML_MODEL_PATH}" \
        INTRIQO_ML_THRESHOLD_PATH="${ML_THRESHOLD_PATH}" \
        INTRIQO_ML_FEATURE_SCHEMA_PATH="${ML_FEATURE_SCHEMA_PATH}" \
        INTRIQO_ML_FEATURE_CONTRACT_PATH="${ML_FEATURE_CONTRACT_PATH}" \
        INTRIQO_ML_MODEL_METADATA_PATH="${ML_MODEL_METADATA_PATH}" \
        INTRIQO_ML_EXPECTED_MODEL_SHA256="${ML_MODEL_SHA256}" \
        INTRIQO_ML_EXPECTED_THRESHOLD_SHA256="${ML_THRESHOLD_SHA256}" \
            "${ML_PYTHON}" -m intriqo_ml.ml_worker \
                "${features_file}" \
                --output "${ml_output}" \
                --ledger "${ml_ledger}" \
                --stats "${ml_stats}" \
                2>"${run_dir}/ml_worker.log" || ml_exit=$?
        ml_end=$(date +%s%3N)
        ml_seconds=$("${ML_PYTHON:-python3}" -c \
            "print(f'{(${ml_end}-${ml_start})/1000:.3f}')" 2>/dev/null || echo "?")
        (( ml_exit != 0 )) && warn "ML worker exited ${ml_exit} — see ${run_dir}/ml_worker.log"
    fi

    # --- Combined summary ---
    ok "Detection results collected"
    echo
    sep
    echo -e "${W}        HYBRID DETECTION RESULTS${N}"
    sep
    printf "%-28s: %s\n" "IDS engine events"    "${ids_count}"
    printf "%-28s: %s\n" "Flows for ML"         "${flow_count}"

    local ml_anomalies=0
    if [[ -f "${ml_stats}" ]]; then
        ml_anomalies=$(json_field "$(cat "${ml_stats}")" "anomalies")
        ml_anomalies=$(( ${ml_anomalies:-0} + 0 ))
        printf "%-28s: %s\n" "ML anomalies"     "${ml_anomalies}"
        printf "%-28s: %s\n" "ML threshold"     "0.5153855054112947"
        printf "%-28s: %s s\n" "ML inference time" "${ml_seconds}"
    fi
    sep

    # Submit IDS event to spool.
    if (( ids_count > 0 )); then
        local ids_line stamped_ids
        ids_line=$(head -1 "${ids_events}")
        if [[ -n "${ids_line}" ]]; then
            echo
            info "IDS Event:"
            if [[ "${hybrid_used_synthetic}" == true ]]; then
                stamped_ids=$(stamp_event_timestamp "${ids_line}")
            else
                stamped_ids="${ids_line}"
            fi
            show_detection_summary "${stamped_ids}"
            step "Submitting IDS event to spool..."
            submit_event_and_poll_agents "${stamped_ids}"
        fi
    fi

    # Also display ML anomaly if present.
    if (( ml_anomalies > 0 )) && [[ -f "${ml_output}" ]] && [[ -s "${ml_output}" ]]; then
        local ml_line
        ml_line=$(head -1 "${ml_output}")
        if [[ -n "${ml_line}" ]]; then
            echo
            info "ML Anomaly:"
            local stamped_ml score
            stamped_ml=$(stamp_event_timestamp "${ml_line}")
            score=$(json_field "${stamped_ml}" "details.result.anomaly_score")
            show_detection_summary "${stamped_ml}" \
                "$(printf '%-22s: %s' 'ML anomaly score' "${score:-?}")"
        fi
    fi

    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 7 — PCAP Replay
# FIX 2: switched to --sink file; events appended to spool.
# ---------------------------------------------------------------------------
sim_pcap_replay() {
    echo
    sep2
    echo -e "${W}  PCAP REPLAY — Offline Attack Simulation${N}"
    sep2
    echo
    warn "INPUT TYPE: OFFLINE REPLAY"
    warn "This option requires an operator-supplied PCAP file."
    warn "No PCAP files are shipped with the INTRIQO release."
    echo

    # Search known locations.
    local pcap_dirs=(
        "${ML_STAGING_DIR}/pcaps"
        "${INSTALL_ROOT}/share/intriqo/pcaps"
    )

    local found_pcaps=()
    for dir in "${pcap_dirs[@]}"; do
        if [[ -d "${dir}" ]]; then
            while IFS= read -r -d '' f; do
                found_pcaps+=("${f}")
            done < <(find "${dir}" -maxdepth 2 \
                \( -name "*.pcap" -o -name "*.pcapng" \) -print0 2>/dev/null | sort -z || true)
        fi
    done

    if [[ ${#found_pcaps[@]} -eq 0 ]]; then
        fail "No PCAP files found."
        echo
        info "To use PCAP replay:"
        dim "  mkdir -p ${ML_STAGING_DIR}/pcaps"
        dim "  cp /path/to/capture.pcap ${ML_STAGING_DIR}/pcaps/"
        dim "  Re-run this option."
        echo
        dim "  Manual replay command:"
        dim "    ${ENGINE_BIN} --pcap FILE \\"
        dim "        --sink file --output /tmp/events.jsonl \\"
        dim "        --log-level info"
        echo
        pause_return; return 0
    fi

    echo -e "${G}  Available PCAP files:${N}"
    local i=1
    for f in "${found_pcaps[@]}"; do
        local sz
        sz=$(du -sh "${f}" 2>/dev/null | cut -f1 || echo "?")
        printf "  %2d. %-60s (%s)\n" "${i}" "${f}" "${sz}"
        (( i++ )) || true
    done
    echo
    echo -ne "  ${W}Select PCAP (1-${#found_pcaps[@]}, or 0 to cancel):${N} "
    local choice
    read -r choice
    if [[ "${choice}" == "0" ]] || [[ -z "${choice}" ]]; then
        pause_return; return 0
    fi
    if ! [[ "${choice}" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#found_pcaps[@]} )); then
        fail "Invalid selection."; pause_return; return 0
    fi

    local selected_pcap="${found_pcaps[$(( choice - 1 ))]}"
    echo
    info "Selected: ${selected_pcap}"
    warn "OFFLINE REPLAY — results are from pre-captured data, not live traffic."
    echo

    if [[ ! -x "${ENGINE_BIN}" ]]; then
        fail "Engine binary not found: ${ENGINE_BIN}"; pause_return; return 1
    fi

    step "Verifying Control Plane readiness..."
    check_api_ready || { fail "Control Plane not responding."; pause_return; return 1; }
    ok "Control Plane ready"

    TMPDIR_WORK=$(mktemp -d "/tmp/intriqo-demo-XXXXXXXXXX")
    local events_out="${TMPDIR_WORK}/engine-events.jsonl"

    step "Replaying PCAP through engine: $(basename "${selected_pcap}")"
    local engine_exit=0
    # FIX 2: --sink file; no token required.
    timeout "${ENGINE_TIMEOUT}" \
        "${ENGINE_BIN}" \
        --pcap "${selected_pcap}" \
        --sink file \
        --output "${events_out}" \
        --log-level info \
        2>"${TMPDIR_WORK}/engine.log" || engine_exit=$?

    if (( engine_exit == 124 )); then
        fail "Engine timed out replaying PCAP."; pause_return; return 1
    elif (( engine_exit != 0 )); then
        warn "Engine exited with status ${engine_exit}."
        head -20 "${TMPDIR_WORK}/engine.log" | sed 's/^/    /' >&2
    else
        ok "PCAP replay complete"
    fi

    local event_count=0
    [[ -f "${events_out}" ]] && event_count=$(wc -l < "${events_out}" 2>/dev/null || echo 0)
    event_count=$(( event_count + 0 ))

    ok "Detection results collected"
    if (( event_count > 0 )); then
        local ev stamped_ev
        ev=$(head -1 "${events_out}")
        # PCAP files carry capture-time timestamps; stamp to wall-clock for the demo.
        stamped_ev=$(stamp_event_timestamp "${ev}")
        show_detection_summary "${stamped_ev}"
        step "Submitting event to spool..."
        submit_event_and_poll_agents "${stamped_ev}"
    else
        warn "No detection events in PCAP output."
        info "The PCAP may not contain traffic that crosses detection thresholds."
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
# Option 8 — Service Status
# ---------------------------------------------------------------------------
view_service_status() {
    echo
    sep2
    echo -e "${W}  INTRIQO SERVICE STATUS${N}"
    sep2
    echo

    step "Checking systemd target: intriqo.target"
    if systemctl is-active --quiet intriqo.target 2>/dev/null; then
        ok "intriqo.target is active"
    else
        warn "intriqo.target is not active (or systemctl unavailable)"
    fi
    echo

    for svc in intriqo-control-plane intriqo-engine intriqo-agents \
                intriqo-ml-worker intriqo-spool intriqo-frontend; do
        if systemctl list-units --full --all --no-legend 2>/dev/null | grep -q "^${svc}"; then
            local state
            state=$(systemctl is-active "${svc}" 2>/dev/null || echo "unknown")
            case "${state}" in
                active)   printf "  ${G}%-32s${N} %s\n" "${svc}" "ACTIVE"   ;;
                inactive) printf "  ${D}%-32s${N} %s\n" "${svc}" "INACTIVE" ;;
                failed)   printf "  ${R}%-32s${N} %s\n" "${svc}" "FAILED"   ;;
                *)        printf "  ${Y}%-32s${N} %s\n" "${svc}" "${state}"  ;;
            esac
        fi
    done
    echo

    step "Checking Control Plane API: ${API_BASE}/ready"
    if check_api_ready; then
        ok "Control Plane is READY"
    else
        fail "Control Plane not responding at ${API_BASE}"
    fi

    # Event count — optional operator token.
    local operator_token=""
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") 2>/dev/null || true
    : "${operator_token:=${INTRIQO_OPERATOR_TOKEN:-}}"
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
        fi
    fi

    echo
    step "Credential file: ${CREDENTIAL_FILE}"
    if [[ -f "${CREDENTIAL_FILE}" ]]; then
        local tok
        tok=$(read_engine_token 2>/dev/null)
        if [[ -n "${tok}" ]]; then
            ok "Engine token present (${#tok} chars)"
        else
            warn "Credential file exists but returned an empty token"
        fi
    else
        fail "Credential file not found: ${CREDENTIAL_FILE}"
        dim "  Override: export CREDENTIAL_FILE=/path/to/token"
    fi

    echo
    step "Event spool: ${SPOOL_FILE}"
    if [[ -f "${SPOOL_FILE}" ]]; then
        local sz lines
        sz=$(du -sh "${SPOOL_FILE}" 2>/dev/null | cut -f1 || echo "?")
        lines=$(wc -l < "${SPOOL_FILE}" 2>/dev/null || echo "?")
        ok "Spool file present — ${lines} lines, ${sz}"
        if [[ -w "${SPOOL_FILE}" ]]; then
            ok "Spool file is writable by this process"
        else
            warn "Spool file is NOT writable — spool submission will fail"
            dim "  Contact your system administrator to grant write access."
        fi
    else
        warn "Spool file not found: ${SPOOL_FILE}"
    fi

    echo
    step "Engine binary: ${ENGINE_BIN}"
    if [[ -x "${ENGINE_BIN}" ]]; then
        ok "Engine binary present and executable"
    else
        fail "Engine binary not found or not executable"
    fi

    echo
    step "ML Python: ${ML_PYTHON}"
    if [[ -x "${ML_PYTHON}" ]]; then
        ok "ML Python present and executable"
    else
        warn "ML Python not found: ${ML_PYTHON}"
        dim "  Override: export ML_PYTHON=/path/to/python"
    fi

    echo
    step "ML source (PYTHONPATH): ${ML_SRC}"
    if [[ -d "${ML_SRC}" ]]; then
        ok "ML source directory present"
    else
        warn "ML source directory not found: ${ML_SRC}"
        dim "  Override: export ML_SRC=/home/sysadmin/intriqo-demo/ml/src"
    fi

    echo
    step "ML artifacts: ${ML_ARTIFACTS_DIR}"
    local ml_missing=0
    for f in "${ML_MODEL_PATH}" "${ML_THRESHOLD_PATH}" "${ML_FEATURE_SCHEMA_PATH}"; do
        [[ -f "${f}" ]] || { warn "Missing: ${f}"; (( ml_missing++ )) || true; }
    done
    (( ml_missing == 0 )) && ok "ML artifacts present"

    echo
    step "Local LLM endpoint: http://127.0.0.1:11435"
    if curl --silent --max-time 3 "http://127.0.0.1:11435/api/tags" >/dev/null 2>&1; then
        ok "Ollama endpoint responding (Qwen 2.5 7B via SSH tunnel)"
    else
        warn "Ollama not responding at port 11435"
        dim "  Ensure the SSH reverse tunnel from Victus is active."
    fi

    echo
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Option 9 — Agent Reasoning Logs
# FIX 7: removed hardcoded dev-machine path; added RC3 deployed log locations.
# ---------------------------------------------------------------------------
view_agent_logs() {
    echo
    sep2
    echo -e "${W}  AGENT REASONING LOGS${N}"
    sep2
    echo

    local operator_token=""
    operator_token=$(load_token "INTRIQO_OPERATOR_TOKEN" "${CREDENTIAL_FILE}") 2>/dev/null || true
    : "${operator_token:=${INTRIQO_OPERATOR_TOKEN:-}}"

    if [[ -n "${operator_token}" ]]; then
        step "Fetching recent agent findings from Control Plane..."
        local resp body status
        resp=$(api_get "/api/v1/findings?page=1&page_size=5" "${operator_token}" 2>/dev/null)
        status=$(echo "${resp}" | tail -n1)
        body=$(echo "${resp}" | head -n -1)

        if [[ "${status}" == "200" ]] && [[ -n "${body}" ]]; then
            "${ML_PYTHON:-python3}" - "${body}" <<'PY'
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

STATUS_COLOUR = {'SUCCESS': GREEN, 'FAILED': RED, 'INCONCLUSIVE': YELLOW}

if not items:
    print(f"  {DIM}No agent findings in the database.{RESET}")
else:
    print(f"  {BOLD}Recent agent findings ({len(items)} shown):{RESET}\n")
    for finding in items:
        fid        = (finding.get('finding_id') or '?')[:12]
        eid        = (finding.get('event_id') or '?')[:12]
        agent      = finding.get('agent_name', '?')
        status     = finding.get('status', '?')
        created    = (finding.get('created_at') or '?')[:19]
        summary    = (finding.get('summary') or finding.get('description') or '')[:160]
        confidence = finding.get('confidence', '')
        reasoning  = finding.get('reasoning_result') or {}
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
            if lv == 'ACCEPTED':
                print(f"  LLM:      {GREEN}ACCEPTED{RESET}")
            elif lv == 'REJECTED':
                print(f"  LLM:      {RED}REJECTED → deterministic fallback{RESET}")
            elif lv == 'TIMEOUT':
                print(f"  LLM:      {YELLOW}TIMEOUT → deterministic fallback{RESET}")
            elif lv == 'DETERMINISTIC':
                print(f"  LLM:      {CYAN}DETERMINISTIC (no LLM used){RESET}")
            else:
                print(f"  LLM:      {llm_verdict}")
        if summary:
            wrapped = textwrap.fill(summary, width=68,
                                    initial_indent='  ', subsequent_indent='  ')
            print(f"\n  {DIM}Summary:{RESET}")
            print(f"{DIM}{wrapped}{RESET}")
        print()
PY
        else
            warn "Could not fetch findings (HTTP ${status:-unknown})"
        fi
    else
        warn "No operator token available — API query unavailable."
        info "Export INTRIQO_OPERATOR_TOKEN to enable API-based log display."
    fi

    # journalctl — primary source for systemd-managed agent logs on RC3.
    echo
    step "Agent service logs (journalctl)"
    sep
    if journalctl -u intriqo-agents --no-pager -n 40 2>/dev/null | sed 's/^/  /'; then
        : # journalctl succeeded
    else
        warn "journalctl unavailable or unit not found."
        dim "  Try: journalctl -u intriqo-agents -n 50 --no-pager"
    fi
    sep

    # Flat-file fallback for deployments that redirect logs outside the journal.
    local log_candidates=(
        "/var/log/intriqo/agents.log"
        "${INSTALL_ROOT}/var/log/intriqo/agents.log"
        "/var/log/intriqo/intriqo-agents.log"
    )
    local found_log=""
    for lf in "${log_candidates[@]}"; do
        [[ -f "${lf}" ]] && { found_log="${lf}"; break; }
    done
    if [[ -n "${found_log}" ]]; then
        echo
        step "Supplementary flat log: ${found_log}"
        dim "(Last 20 lines)"
        sep
        tail -20 "${found_log}" 2>/dev/null | sed 's/^/  /' || true
        sep
    fi

    echo
    echo -e "  ${C}Dashboard:${N} https://127.0.0.1:${DASHBOARD_PORT}"
    echo
    echo -e "${D}  Returning to main menu...${N}"
    pause_return
}

# ---------------------------------------------------------------------------
# Main loop
# FIX 4: use safe_clear instead of bare clear.
# ---------------------------------------------------------------------------
main() {
    check_dependencies

    while true; do
        safe_clear
        print_menu
        local choice
        read -r choice

        case "${choice}" in
            1) sim_tcp_port_scan  ;;
            2) sim_udp_port_scan  ;;
            3) sim_syn_flood      ;;
            4) sim_benign_traffic ;;
            5) sim_ml_anomaly     ;;
            6) sim_hybrid         ;;
            7) sim_pcap_replay    ;;
            8) view_service_status ;;
            9) view_agent_logs    ;;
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
