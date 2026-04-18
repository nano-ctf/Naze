#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <subcommand> <target> <output_dir>

Manage interactsh-client lifecycle for OOB detection.

Arguments:
  subcommand   One of: start|check|stop|status
  target       Target domain/URL (used for naming)
  output_dir   Directory to store state files

Subcommands:
  start    Start interactsh-client in background, save PID and URL
  check    Check for new OOB callbacks
  stop     Stop running interactsh-client
  status   Show current status and callback count

Options:
  -h       Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
fi

SUBCMD="${1:-}"
TARGET="${2:-}"
OUTPUT_DIR="${3:-}"

if [[ -z "$SUBCMD" || -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    echo "[ERROR] subcommand, target, and output_dir are required." >&2
    usage
fi

if [[ ! "$SUBCMD" =~ ^(start|check|stop|status)$ ]]; then
    echo "[ERROR] Invalid subcommand: $SUBCMD. Must be start|check|stop|status" >&2
    exit 1
fi

# --- Tool check ---
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"

# State files
SAFE_TARGET=$(echo "$TARGET" | tr -dc 'a-zA-Z0-9._-' | head -c 50)
STATE_DIR="$OUTPUT_DIR/interactsh_state_${SAFE_TARGET}"
mkdir -p "$STATE_DIR"

PID_FILE="$STATE_DIR/interactsh.pid"
URL_FILE="$STATE_DIR/interactsh.url"
LOG_FILE="$STATE_DIR/interactsh.log"
CALLBACKS_FILE="$STATE_DIR/callbacks.jsonl"
RESULT_FILE="$OUTPUT_DIR/interactsh_status.json"

# --- Helper: check if interactsh-client is available ---
check_tool() {
    if ! command -v interactsh-client &>/dev/null; then
        echo "[ERROR] interactsh-client is not installed or not in PATH." >&2
        exit 5
    fi
}

# --- Helper: get current PID ---
get_pid() {
    if [[ -f "$PID_FILE" ]]; then
        cat "$PID_FILE"
    else
        echo ""
    fi
}

# --- Helper: check if process is running ---
is_running() {
    local PID
    PID=$(get_pid)
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        return 0
    fi
    return 1
}

# --- Subcommand: start ---
cmd_start() {
    check_tool

    if is_running; then
        local PID
        PID=$(get_pid)
        local URL
        URL=$(cat "$URL_FILE" 2>/dev/null || echo "unknown")
        echo "[INFO] interactsh-client already running (PID: $PID, URL: $URL)" >&2
        emit_status "running" "$PID" "$URL" 0
        return 0
    fi

    echo "[INFO] Starting interactsh-client for target: $TARGET" >&2

    # Start interactsh-client in background
    interactsh-client \
        -json \
        -v \
        2>&1 >> "$LOG_FILE" &

    local PID=$!
    echo "$PID" > "$PID_FILE"
    echo "[INFO] interactsh-client started with PID: $PID" >&2

    # Wait for URL to appear in log
    local OOB_URL=""
    for i in $(seq 1 15); do
        sleep 1
        OOB_URL=$(grep -oP 'https?://[^\s"]+\.interactsh\.com[^\s"]*' "$LOG_FILE" 2>/dev/null | head -1 || true)
        if [[ -z "$OOB_URL" ]]; then
            # Also check for interactsh domain without https
            OOB_URL=$(grep -oP '[a-z0-9]+\.interact\.sh' "$LOG_FILE" 2>/dev/null | head -1 | sed 's/^/https:\/\//' || true)
        fi
        if [[ -n "$OOB_URL" ]]; then
            break
        fi
        echo "[INFO] Waiting for interactsh URL... ($i/15)" >&2
    done

    if [[ -n "$OOB_URL" ]]; then
        echo "$OOB_URL" > "$URL_FILE"
        echo "[INFO] OOB URL: $OOB_URL" >&2
    else
        echo "[WARN] Could not extract OOB URL from logs. Check $LOG_FILE" >&2
    fi

    emit_status "started" "$PID" "${OOB_URL:-unknown}" 0
}

# --- Subcommand: check ---
cmd_check() {
    if ! is_running; then
        echo "[WARN] interactsh-client is not running" >&2
        emit_status "stopped" "" "" 0
        return 0
    fi

    local PID
    PID=$(get_pid)
    local URL
    URL=$(cat "$URL_FILE" 2>/dev/null || echo "unknown")

    # Count callbacks from log
    local NEW_CALLBACKS=0
    if [[ -f "$LOG_FILE" ]]; then
        # Extract JSON callback entries from log
        NEW_CALLBACKS=$(grep -c '"protocol"' "$LOG_FILE" 2>/dev/null || echo 0)

        # Extract and save callbacks to JSONL
        grep '{"protocol"' "$LOG_FILE" 2>/dev/null >> "$CALLBACKS_FILE" || true
    fi

    local TOTAL_CALLBACKS=0
    if [[ -f "$CALLBACKS_FILE" ]]; then
        TOTAL_CALLBACKS=$(wc -l < "$CALLBACKS_FILE" 2>/dev/null || echo 0)
    fi

    echo "[INFO] OOB callbacks: $TOTAL_CALLBACKS total" >&2

    # Read latest callbacks
    LATEST=$(tail -20 "$CALLBACKS_FILE" 2>/dev/null || true)

    python3 - <<PYEOF > "$RESULT_FILE"
import json
import os

callbacks = []
callbacks_file = "$CALLBACKS_FILE"
if os.path.exists(callbacks_file):
    with open(callbacks_file) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    callbacks.append(json.loads(line))
                except:
                    pass

output = {
    "action": "check",
    "target": "$TARGET",
    "status": "running",
    "pid": $PID,
    "oob_url": "$URL",
    "total_callbacks": len(callbacks),
    "callbacks": callbacks[-20:],  # last 20
    "log_file": "$LOG_FILE",
    "callbacks_file": "$CALLBACKS_FILE"
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

    cat "$RESULT_FILE"
}

# --- Subcommand: stop ---
cmd_stop() {
    if ! is_running; then
        echo "[INFO] interactsh-client is not running" >&2
        emit_status "already_stopped" "" "" 0
        return 0
    fi

    local PID
    PID=$(get_pid)
    echo "[INFO] Stopping interactsh-client (PID: $PID)..." >&2

    kill "$PID" 2>/dev/null || true
    sleep 1

    # Force kill if still running
    if kill -0 "$PID" 2>/dev/null; then
        kill -9 "$PID" 2>/dev/null || true
    fi

    rm -f "$PID_FILE"
    echo "[INFO] interactsh-client stopped" >&2

    local TOTAL_CALLBACKS=0
    [[ -f "$CALLBACKS_FILE" ]] && TOTAL_CALLBACKS=$(wc -l < "$CALLBACKS_FILE" 2>/dev/null || echo 0)

    emit_status "stopped" "" "" "$TOTAL_CALLBACKS"
}

# --- Subcommand: status ---
cmd_status() {
    local PID
    PID=$(get_pid)
    local URL
    URL=$(cat "$URL_FILE" 2>/dev/null || echo "unknown")
    local STATUS="stopped"
    is_running && STATUS="running"

    local TOTAL_CALLBACKS=0
    if [[ -f "$CALLBACKS_FILE" ]]; then
        TOTAL_CALLBACKS=$(wc -l < "$CALLBACKS_FILE" 2>/dev/null || echo 0)
    fi

    echo "[INFO] Status: $STATUS | PID: ${PID:-none} | URL: $URL | Callbacks: $TOTAL_CALLBACKS" >&2
    emit_status "$STATUS" "${PID:-}" "$URL" "$TOTAL_CALLBACKS"
}

# --- Helper: emit JSON status ---
emit_status() {
    local STATUS="$1"
    local PID="${2:-}"
    local URL="${3:-}"
    local CALLBACKS="${4:-0}"

    python3 - <<PYEOF > "$RESULT_FILE"
import json
output = {
    "action": "$SUBCMD",
    "target": "$TARGET",
    "status": "$STATUS",
    "pid": "$PID" if "$PID" else None,
    "oob_url": "$URL" if "$URL" else None,
    "total_callbacks": $CALLBACKS,
    "state_dir": "$STATE_DIR",
    "log_file": "$LOG_FILE",
    "callbacks_file": "$CALLBACKS_FILE"
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
    cat "$RESULT_FILE"
}

# --- Dispatch ---
case "$SUBCMD" in
    start)  cmd_start ;;
    check)  cmd_check ;;
    stop)   cmd_stop ;;
    status) cmd_status ;;
esac

exit 0
