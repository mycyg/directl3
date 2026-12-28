#!/usr/bin/env bash
# ==============================================================================
# DirectL3 v1.0 — Independent Blind Traffic Privacy Evaluation Capture Suite
# ==============================================================================
# Authorized, isolated testbed capture harness for outer-WAN PCAP collection.
#
# Design Principles:
#   1. 100% parameterized via environment variables: ZERO hardcoded IPs, ports,
#      domains, filesystem paths, or cryptographic keys.
#   2. Enforces >= 2 distinct temporal capture windows (recommended 3:
#      window_train, window_val, window_test) to prevent temporal leakage.
#   3. Tags every logical session with a unique `session_group_id` in
#      manifest.jsonl so all lanes (e.g., 5 DirectL3 lanes) of one tunnel
#      session stay atomically grouped and are NEVER split across Train/Val/Test.
#   4. Covers all 5 evaluation classes with optional randomized class order
#      within each window to mitigate time-of-day / network-drift confounding:
#        - normal_https            (negative control, is_tunnel=false)
#        - rfc9484_connect_ip      (pure standard RFC 9484 control, is_tunnel=true)
#        - directl3_perf           (unshaped baseline, is_tunnel=true)
#        - directl3_stealth_bucket (AGGFRAG bucketed shaping, is_tunnel=true)
#        - directl3_tfc_cbr        (constant-bitrate experimental shaping, is_tunnel=true)
# ==============================================================================

set -euo pipefail

readonly DEFAULT_WINDOWS="window_train window_val window_test"
readonly DEFAULT_CLASSES="normal_https rfc9484_connect_ip directl3_perf directl3_stealth_bucket directl3_tfc_cbr"
readonly VALID_CLASSES="normal_https rfc9484_connect_ip directl3_perf directl3_stealth_bucket directl3_tfc_cbr"

ACTIVE_TCPDUMP_PID=""

usage() {
  cat <<'EOF'
Usage:
  Configure all parameters via environment variables and run:
    ./capture_suite.sh

Required Environment Variables:
  OUTPUT_DIR                Target directory for captured PCAPs and manifest.jsonl
  CAPTURE_IFACE             Outer WAN network interface name (e.g., <WAN_IFACE>)
  CAPTURE_BPF_FILTER        tcpdump BPF filter isolating authorized test traffic
                            (e.g., "tcp and host <PEER_HOST> and port <PEER_PORT>")
  WORKLOAD_CMD              Shell command to run traffic inside each session
                            (or set all per-class WORKLOAD_CMD_<class> overrides)

Optional Hook Environment Variables (per <class> in the 5 classes):
  SETUP_CMD_<class>         Command executed before tcpdump starts for <class>
  WORKLOAD_CMD_<class>      Class-specific workload command (overrides WORKLOAD_CMD)
  TEARDOWN_CMD_<class>      Command executed after tcpdump stops for <class>

  Hook commands receive these exported environment variables:
    DL3_RUN_ID, DL3_WINDOW, DL3_LABEL_CLASS, DL3_IS_TUNNEL,
    DL3_SESSION_GROUP_ID, DL3_SESSION_INDEX, DL3_SESSION_DURATION_SEC,
    DL3_META_FILE
  Workload hooks may optionally write key=value lines into "$DL3_META_FILE":
    inner_payload_bytes=<integer>
    workload_profile=<label>

Optional Capture & Scheduling Environment Variables:
  CAPTURE_WINDOWS                 Space-separated windows (min 2 distinct; default:
                                  "window_train window_val window_test")
  CAPTURE_CLASSES                 Space-separated classes (default: all 5 classes)
  SESSIONS_PER_CLASS_PER_WINDOW   Default sessions per class per window (default: 10)
  SESSIONS_<window>               Override sessions per class for <window>
  SESSIONS_<window>_<class>       Override sessions for exact (<window>, <class>)
                                  (useful to set window_test normal_https >= 300 or >= 2995)
  SESSION_DURATION_SEC            Target duration hint exported to workload (default: 30)
  INTER_SESSION_SLEEP_SEC         Quiet pause between sessions in seconds (default: 5)
  INTER_WINDOW_SLEEP_SEC          Quiet pause between capture windows in seconds (default: 60)
  TCPDUMP_STARTUP_WAIT_SEC        Delay after starting tcpdump before workload (default: 1)
  POST_WORKLOAD_DRAIN_SEC         Delay after workload before stopping tcpdump (default: 2)
  CAPTURE_SNAPLEN                 tcpdump snaplen in bytes (default: 128)
  TUNNEL_LANES                    Expected lane count for DirectL3 classes (default: 5)
  CLIENT_WAN_IP                   Optional client outer WAN IP recorded in manifest for direction
  SERVER_WAN_IP                   Optional server outer WAN IP recorded in manifest for direction
  WORKLOAD_PROFILE                Default workload tag recorded in manifest (default: "unspecified")
  RANDOMIZE_CLASS_ORDER           1 to shuffle class order per round (default: 1), 0 for fixed
  RUN_ID                          Custom run identifier (default: UTC timestamp + random hex)
  TCPDUMP_BIN                     tcpdump binary name or path (default: "tcpdump")
  DRY_RUN                         1 to validate config and log plan without capturing (default: 0)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

log() {
  local level="$1"
  shift
  printf '[%s] [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${level}" "$*" >&2
}

die() {
  log "ERROR" "$*"
  exit 1
}

cleanup() {
  if [[ -n "${ACTIVE_TCPDUMP_PID}" ]]; then
    if kill -0 "${ACTIVE_TCPDUMP_PID}" 2>/dev/null; then
      kill -INT "${ACTIVE_TCPDUMP_PID}" 2>/dev/null || true
      wait "${ACTIVE_TCPDUMP_PID}" 2>/dev/null || true
    fi
    ACTIVE_TCPDUMP_PID=""
  fi
}

trap cleanup INT TERM EXIT

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "${s}"
}

is_nonneg_int() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

is_pos_int() {
  [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

is_valid_class() {
  local candidate="$1"
  local c
  for c in ${VALID_CLASSES}; do
    if [[ "${c}" == "${candidate}" ]]; then
      return 0
    fi
  done
  return 1
}

class_is_tunnel() {
  if [[ "$1" == "normal_https" ]]; then
    printf 'false'
  else
    printf 'true'
  fi
}

class_expected_lanes() {
  case "$1" in
    normal_https|rfc9484_connect_ip)
      printf '1'
      ;;
    directl3_perf|directl3_stealth_bucket|directl3_tfc_cbr)
      printf '%s' "${TUNNEL_LANES}"
      ;;
    *)
      printf '1'
      ;;
  esac
}

get_env_value() {
  local var_name="$1"
  printf '%s' "${!var_name-}"
}

get_session_count() {
  local window="$1"
  local cls="$2"
  local exact_var="SESSIONS_${window}_${cls}"
  local win_var="SESSIONS_${window}"
  local exact_val win_val
  exact_val="$(get_env_value "${exact_var}")"
  if [[ -n "${exact_val}" ]]; then
    printf '%s' "${exact_val}"
    return 0
  fi
  win_val="$(get_env_value "${win_var}")"
  if [[ -n "${win_val}" ]]; then
    printf '%s' "${win_val}"
    return 0
  fi
  printf '%s' "${SESSIONS_PER_CLASS_PER_WINDOW}"
}

get_workload_cmd() {
  local cls="$1"
  local cls_var="WORKLOAD_CMD_${cls}"
  local cls_val
  cls_val="$(get_env_value "${cls_var}")"
  if [[ -n "${cls_val}" ]]; then
    printf '%s' "${cls_val}"
    return 0
  fi
  printf '%s' "${WORKLOAD_CMD:-}"
}

shuffle_words() {
  # Fisher-Yates shuffle in pure bash (compatible with bash 3.2+)
  local items=("$@")
  local n="${#items[@]}"
  local i j tmp
  if (( n <= 1 )); then
    printf '%s\n' "${items[@]}"
    return 0
  fi
  for (( i = n - 1; i > 0; i-- )); do
    j=$(( RANDOM % (i + 1) ))
    tmp="${items[i]}"
    items[i]="${items[j]}"
    items[j]="${tmp}"
  done
  printf '%s\n' "${items[@]}"
}

# ---- Read & Validate Environment Configuration -------------------------------

OUTPUT_DIR="${OUTPUT_DIR:-}"
CAPTURE_IFACE="${CAPTURE_IFACE:-}"
CAPTURE_BPF_FILTER="${CAPTURE_BPF_FILTER:-}"
WORKLOAD_CMD="${WORKLOAD_CMD:-}"

CAPTURE_WINDOWS="${CAPTURE_WINDOWS:-${DEFAULT_WINDOWS}}"
CAPTURE_CLASSES="${CAPTURE_CLASSES:-${DEFAULT_CLASSES}}"
SESSIONS_PER_CLASS_PER_WINDOW="${SESSIONS_PER_CLASS_PER_WINDOW:-10}"
SESSION_DURATION_SEC="${SESSION_DURATION_SEC:-30}"
INTER_SESSION_SLEEP_SEC="${INTER_SESSION_SLEEP_SEC:-5}"
INTER_WINDOW_SLEEP_SEC="${INTER_WINDOW_SLEEP_SEC:-60}"
TCPDUMP_STARTUP_WAIT_SEC="${TCPDUMP_STARTUP_WAIT_SEC:-1}"
POST_WORKLOAD_DRAIN_SEC="${POST_WORKLOAD_DRAIN_SEC:-2}"
CAPTURE_SNAPLEN="${CAPTURE_SNAPLEN:-128}"
TUNNEL_LANES="${TUNNEL_LANES:-5}"
CLIENT_WAN_IP="${CLIENT_WAN_IP:-}"
SERVER_WAN_IP="${SERVER_WAN_IP:-}"
WORKLOAD_PROFILE="${WORKLOAD_PROFILE:-unspecified}"
RANDOMIZE_CLASS_ORDER="${RANDOMIZE_CLASS_ORDER:-1}"
DRY_RUN="${DRY_RUN:-0}"
TCPDUMP_BIN="${TCPDUMP_BIN:-tcpdump}"
RUN_ID="${RUN_ID:-run_$(date -u '+%Y%m%dT%H%M%SZ')_$(printf '%04x' "${RANDOM}")}"

[[ -n "${OUTPUT_DIR}" ]] || die "OUTPUT_DIR must be set (run with --help for usage)."
[[ -n "${CAPTURE_IFACE}" ]] || die "CAPTURE_IFACE must be set (run with --help for usage)."
[[ -n "${CAPTURE_BPF_FILTER}" ]] || die "CAPTURE_BPF_FILTER must be set (zero hardcoded IPs/ports)."

is_pos_int "${SESSIONS_PER_CLASS_PER_WINDOW}" || die "SESSIONS_PER_CLASS_PER_WINDOW must be a positive integer."
is_pos_int "${SESSION_DURATION_SEC}" || die "SESSION_DURATION_SEC must be a positive integer."
is_nonneg_int "${INTER_SESSION_SLEEP_SEC}" || die "INTER_SESSION_SLEEP_SEC must be a non-negative integer."
is_nonneg_int "${INTER_WINDOW_SLEEP_SEC}" || die "INTER_WINDOW_SLEEP_SEC must be a non-negative integer."
is_nonneg_int "${TCPDUMP_STARTUP_WAIT_SEC}" || die "TCPDUMP_STARTUP_WAIT_SEC must be a non-negative integer."
is_nonneg_int "${POST_WORKLOAD_DRAIN_SEC}" || die "POST_WORKLOAD_DRAIN_SEC must be a non-negative integer."
is_pos_int "${CAPTURE_SNAPLEN}" || die "CAPTURE_SNAPLEN must be a positive integer."
is_pos_int "${TUNNEL_LANES}" || die "TUNNEL_LANES must be a positive integer."

if [[ "${DRY_RUN}" != "0" && "${DRY_RUN}" != "1" ]]; then
  die "DRY_RUN must be 0 or 1."
fi

if [[ "${DRY_RUN}" == "0" ]]; then
  command -v "${TCPDUMP_BIN}" >/dev/null 2>&1 || die "Capture binary not found in PATH: ${TCPDUMP_BIN}"
fi

# Validate windows: require >= 2 distinct windows; recommend 3 (train/val/test)
WINDOWS=()
UNIQUE_WINDOWS_STR=" "
for w in ${CAPTURE_WINDOWS}; do
  if [[ ! "${w}" =~ ^[A-Za-z0-9_-]+$ ]]; then
    die "Invalid window name '${w}' (allowed: A-Z, a-z, 0-9, _, -)."
  fi
  if [[ "${UNIQUE_WINDOWS_STR}" == *" ${w} "* ]]; then
    die "Duplicate window name '${w}' in CAPTURE_WINDOWS."
  fi
  UNIQUE_WINDOWS_STR="${UNIQUE_WINDOWS_STR}${w} "
  WINDOWS+=("${w}")
done

if (( ${#WINDOWS[@]} < 2 )); then
  die "CAPTURE_WINDOWS must contain at least 2 distinct time windows (recommended: window_train window_val window_test)."
fi
if (( ${#WINDOWS[@]} < 3 )); then
  log "WARN" "Only ${#WINDOWS[@]} capture windows configured. Strict 3-way temporal split recommends 3 windows: window_train window_val window_test."
fi

# Validate classes & workload commands
CLASSES=()
for c in ${CAPTURE_CLASSES}; do
  is_valid_class "${c}" || die "Unsupported class '${c}'. Valid classes: ${VALID_CLASSES}"
  CLASSES+=("${c}")
  if [[ -z "$(get_workload_cmd "${c}")" ]]; then
    die "No workload command configured for class '${c}'. Set WORKLOAD_CMD or WORKLOAD_CMD_${c}."
  fi
done

if (( ${#CLASSES[@]} == 0 )); then
  die "CAPTURE_CLASSES must not be empty."
fi

# Validate all per-window/per-class session counts
for w in "${WINDOWS[@]}"; do
  for c in "${CLASSES[@]}"; do
    cnt="$(get_session_count "${w}" "${c}")"
    is_nonneg_int "${cnt}" || die "Invalid session count '${cnt}' for (${w}, ${c})."
  done
done

# ---- Prepare Output Layout ---------------------------------------------------

MANIFEST_PATH="${OUTPUT_DIR}/manifest.jsonl"
META_DIR="${OUTPUT_DIR}/meta"

if [[ "${DRY_RUN}" == "0" ]]; then
  mkdir -p "${OUTPUT_DIR}/pcaps" "${META_DIR}"
fi

log "INFO" "Run ID: ${RUN_ID}"
log "INFO" "Output directory: ${OUTPUT_DIR}"
log "INFO" "Capture interface: ${CAPTURE_IFACE} (snaplen=${CAPTURE_SNAPLEN})"
log "INFO" "Windows (${#WINDOWS[@]}): ${WINDOWS[*]}"
log "INFO" "Classes (${#CLASSES[@]}): ${CLASSES[*]}"
log "INFO" "Dry-run mode: ${DRY_RUN}"

# ---- Session Execution Helper ------------------------------------------------

run_single_session() {
  local window="$1"
  local cls="$2"
  local idx="$3"

  local is_tunnel expected_lanes rand_hex session_group_id
  is_tunnel="$(class_is_tunnel "${cls}")"
  expected_lanes="$(class_expected_lanes "${cls}")"
  rand_hex="$(printf '%04x%04x' "${RANDOM}" "${RANDOM}")"
  session_group_id="${RUN_ID}__${window}__${cls}__s$(printf '%04d' "${idx}")__${rand_hex}"

  local pcap_rel="pcaps/${window}/${cls}/${session_group_id}.pcap"
  local pcap_abs="${OUTPUT_DIR}/${pcap_rel}"
  local meta_file="${META_DIR}/${session_group_id}.meta"

  local setup_var="SETUP_CMD_${cls}"
  local teardown_var="TEARDOWN_CMD_${cls}"
  local setup_cmd teardown_cmd workload_cmd
  setup_cmd="$(get_env_value "${setup_var}")"
  teardown_cmd="$(get_env_value "${teardown_var}")"
  workload_cmd="$(get_workload_cmd "${cls}")"

  export DL3_RUN_ID="${RUN_ID}"
  export DL3_WINDOW="${window}"
  export DL3_LABEL_CLASS="${cls}"
  export DL3_IS_TUNNEL="${is_tunnel}"
  export DL3_SESSION_GROUP_ID="${session_group_id}"
  export DL3_SESSION_INDEX="${idx}"
  export DL3_SESSION_DURATION_SEC="${SESSION_DURATION_SEC}"
  export DL3_META_FILE="${meta_file}"

  if [[ "${DRY_RUN}" == "1" ]]; then
    log "DRYRUN" "window=${window} class=${cls} session_group_id=${session_group_id} pcap=${pcap_rel} expected_lanes=${expected_lanes}"
    return 0
  fi

  mkdir -p "$(dirname "${pcap_abs}")"
  : > "${meta_file}"

  if [[ -n "${setup_cmd}" ]]; then
    log "INFO" "[${session_group_id}] Running setup hook for ${cls}"
    bash -c "${setup_cmd}"
  fi

  local start_epoch end_epoch start_utc end_utc elapsed_sec
  start_epoch="$(date +%s)"
  start_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  "${TCPDUMP_BIN}" -i "${CAPTURE_IFACE}" -s "${CAPTURE_SNAPLEN}" -n -U -w "${pcap_abs}" "${CAPTURE_BPF_FILTER}" >/dev/null 2>&1 &
  ACTIVE_TCPDUMP_PID="$!"

  if (( TCPDUMP_STARTUP_WAIT_SEC > 0 )); then
    sleep "${TCPDUMP_STARTUP_WAIT_SEC}"
  fi

  if ! kill -0 "${ACTIVE_TCPDUMP_PID}" 2>/dev/null; then
    ACTIVE_TCPDUMP_PID=""
    die "[${session_group_id}] ${TCPDUMP_BIN} exited unexpectedly on interface '${CAPTURE_IFACE}'."
  fi

  log "INFO" "[${session_group_id}] Running workload (${cls}, window=${window}, idx=${idx})"
  local workload_status=0
  bash -c "${workload_cmd}" || workload_status=$?

  if (( POST_WORKLOAD_DRAIN_SEC > 0 )); then
    sleep "${POST_WORKLOAD_DRAIN_SEC}"
  fi

  if kill -0 "${ACTIVE_TCPDUMP_PID}" 2>/dev/null; then
    kill -INT "${ACTIVE_TCPDUMP_PID}" 2>/dev/null || true
    wait "${ACTIVE_TCPDUMP_PID}" 2>/dev/null || true
  fi
  ACTIVE_TCPDUMP_PID=""

  end_epoch="$(date +%s)"
  end_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  elapsed_sec=$(( end_epoch - start_epoch ))

  if [[ -n "${teardown_cmd}" ]]; then
    log "INFO" "[${session_group_id}] Running teardown hook for ${cls}"
    bash -c "${teardown_cmd}" || log "WARN" "[${session_group_id}] Teardown hook returned non-zero."
  fi

  # Read optional metadata produced by workload hook
  local inner_payload_bytes="null"
  local session_workload_profile="${WORKLOAD_PROFILE}"
  if [[ -f "${meta_file}" ]]; then
    local line key val
    while IFS='=' read -r key val; do
      case "${key}" in
        inner_payload_bytes)
          if is_nonneg_int "${val}"; then
            inner_payload_bytes="${val}"
          fi
          ;;
        workload_profile)
          if [[ -n "${val}" ]]; then
            session_workload_profile="${val}"
          fi
          ;;
      esac
    done < "${meta_file}"
    rm -f "${meta_file}"
  fi

  local client_ip_json="null"
  local server_ip_json="null"
  if [[ -n "${CLIENT_WAN_IP}" ]]; then
    client_ip_json="\"$(json_escape "${CLIENT_WAN_IP}")\""
  fi
  if [[ -n "${SERVER_WAN_IP}" ]]; then
    server_ip_json="\"$(json_escape "${SERVER_WAN_IP}")\""
  fi

  printf '{"run_id":"%s","session_group_id":"%s","window":"%s","label_class":"%s","is_tunnel":%s,"pcap_file":"%s","expected_lanes":%s,"session_index":%s,"start_utc":"%s","end_utc":"%s","duration_sec":%s,"client_ip":%s,"server_ip":%s,"inner_payload_bytes":%s,"workload_profile":"%s","workload_exit_code":%s}\n' \
    "$(json_escape "${RUN_ID}")" \
    "$(json_escape "${session_group_id}")" \
    "$(json_escape "${window}")" \
    "$(json_escape "${cls}")" \
    "${is_tunnel}" \
    "$(json_escape "${pcap_rel}")" \
    "${expected_lanes}" \
    "${idx}" \
    "${start_utc}" \
    "${end_utc}" \
    "${elapsed_sec}" \
    "${client_ip_json}" \
    "${server_ip_json}" \
    "${inner_payload_bytes}" \
    "$(json_escape "${session_workload_profile}")" \
    "${workload_status}" \
    >> "${MANIFEST_PATH}"

  if (( workload_status != 0 )); then
    log "WARN" "[${session_group_id}] Workload exited with status ${workload_status}; recorded in manifest."
  fi
}

# ---- Main Multi-Window Capture Loop ------------------------------------------

total_sessions=0
neg_test_sessions=0
window_idx=0

for window in "${WINDOWS[@]}"; do
  window_idx=$(( window_idx + 1 ))
  log "INFO" "=== Starting capture window ${window_idx}/${#WINDOWS[@]}: ${window} ==="

  # Compute max rounds needed across classes in this window so classes are interleaved
  max_rounds=0
  for cls in "${CLASSES[@]}"; do
    cnt="$(get_session_count "${window}" "${cls}")"
    if (( cnt > max_rounds )); then
      max_rounds="${cnt}"
    fi
    if [[ "${window}" == "window_test" && "${cls}" == "normal_https" ]]; then
      neg_test_sessions="${cnt}"
    fi
  done

  for (( round = 1; round <= max_rounds; round++ )); do
    ordered_classes=()
    if [[ "${RANDOMIZE_CLASS_ORDER}" == "1" ]]; then
      while IFS= read -r item; do
        [[ -n "${item}" ]] && ordered_classes+=("${item}")
      done < <(shuffle_words "${CLASSES[@]}")
    else
      ordered_classes=("${CLASSES[@]}")
    fi

    for cls in "${ordered_classes[@]}"; do
      target_cnt="$(get_session_count "${window}" "${cls}")"
      if (( round <= target_cnt )); then
        run_single_session "${window}" "${cls}" "${round}"
        total_sessions=$(( total_sessions + 1 ))
        if [[ "${DRY_RUN}" == "0" ]] && (( INTER_SESSION_SLEEP_SEC > 0 )); then
          sleep "${INTER_SESSION_SLEEP_SEC}"
        fi
      fi
    done
  done

  if (( window_idx < ${#WINDOWS[@]} )); then
    log "INFO" "Completed window '${window}'. Waiting ${INTER_WINDOW_SLEEP_SEC}s before next window..."
    if [[ "${DRY_RUN}" == "0" ]] && (( INTER_WINDOW_SLEEP_SEC > 0 )); then
      sleep "${INTER_WINDOW_SLEEP_SEC}"
    fi
  fi
done

# ---- Sample-Size Readiness Summary -------------------------------------------

log "INFO" "Capture suite finished. Planned/captured sessions: ${total_sessions}"
if [[ "${DRY_RUN}" == "0" ]]; then
  log "INFO" "Manifest written to: ${MANIFEST_PATH}"
fi

if (( neg_test_sessions > 0 )); then
  if (( neg_test_sessions < 300 )); then
    log "WARN" "window_test normal_https sessions = ${neg_test_sessions} (< 300): cannot certify FPR <= 1% at 95% Clopper-Pearson confidence even with 0 false positives."
  elif (( neg_test_sessions < 2995 )); then
    log "WARN" "window_test normal_https sessions = ${neg_test_sessions} (< 2995): sufficient for FPR <= 1% (if 0 FP), but CANNOT certify FPR <= 0.1% at 95% confidence."
  else
    log "INFO" "window_test normal_https sessions = ${neg_test_sessions} (>= 2995): meets 0-FP sample size threshold for FPR <= 0.1% at 95% Clopper-Pearson confidence."
  fi
fi
