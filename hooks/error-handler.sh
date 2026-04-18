#!/usr/bin/env bash
set -euo pipefail

# PostToolUse hook: error-handler.sh
# Reads JSON from stdin containing tool_name, tool_input, stdout, stderr,
# exit_code. Classifies errors and takes appropriate actions.

SCRIPT_DIR="$(dirname "$0")"
ROOT_DIR="${SCRIPT_DIR}/.."
LOG_DIR="${ROOT_DIR}/workspace/logs"
RATE_CONFIG="${ROOT_DIR}/workspace/config/rate_limits.json"

# Read JSON payload from stdin
INPUT="$(cat)"

# Parse exit_code and relevant fields from JSON
read -r EXIT_CODE TOOL_NAME TARGET_HOST <<< "$(python3 -c "
import sys, json, re

data = json.loads('''${INPUT//\'/\\\'}''')
exit_code = data.get('exit_code', 0)
tool_name = data.get('tool_name', 'unknown')
cmd = data.get('tool_input', {}).get('command', '')
m = re.search(r'(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)', cmd)
host = m.group(1) if m else ''
print(exit_code, tool_name, host)
" 2>/dev/null || echo "0 unknown ")"

# Safely re-parse using a file to avoid quoting issues
TMPFILE="$(mktemp)"
printf '%s' "$INPUT" > "$TMPFILE"

parse_fields() {
  python3 - "$TMPFILE" <<'PYEOF'
import sys, json

with open(sys.argv[1]) as f:
    try:
        data = json.load(f)
    except Exception:
        data = {}

exit_code = int(data.get('exit_code', 0))
tool_name = data.get('tool_name', 'unknown')
stderr_out = data.get('stderr', '')
stdout_out = data.get('stdout', '')

import re
cmd = data.get('tool_input', {}).get('command', '')
m = re.search(
    r'(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'
    r'(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)',
    cmd
)
host = m.group(1) if m else ''

print(json.dumps({
    "exit_code": exit_code,
    "tool_name": tool_name,
    "host": host,
    "stderr": stderr_out,
    "stdout": stdout_out
}))
PYEOF
}

PARSED="$(parse_fields)"
rm -f "$TMPFILE"

EXIT_CODE="$(printf '%s' "$PARSED" | python3 -c "import sys,json; print(json.load(sys.stdin)['exit_code'])")"
TOOL_NAME="$(printf '%s' "$PARSED" | python3 -c "import sys,json; print(json.load(sys.stdin)['tool_name'])")"
TARGET_HOST="$(printf '%s' "$PARSED" | python3 -c "import sys,json; print(json.load(sys.stdin)['host'])")"
STDERR_MSG="$(printf '%s' "$PARSED" | python3 -c "import sys,json; print(json.load(sys.stdin)['stderr'])")"

TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Ensure log directory exists
mkdir -p "$LOG_DIR"

log_error() {
  local level="$1"
  local msg="$2"
  printf '[%s] [%s] tool=%s host=%s msg=%s\n' \
    "$TIMESTAMP" "$level" "$TOOL_NAME" "$TARGET_HOST" "$msg" \
    >> "${LOG_DIR}/errors.log"
}

case "$EXIT_CODE" in
  0)
    # Success - do nothing
    ;;
  1)
    # Level 1: Auto-retry on network errors
    if printf '%s' "$STDERR_MSG" | grep -qiE 'timeout|connection refused|DNS|ETIMEDOUT|ECONNRESET'; then
      BB_RETRY_COUNT="${BB_RETRY_COUNT:-0}"
      if [ "$BB_RETRY_COUNT" -lt 3 ]; then
        NEXT_COUNT=$((BB_RETRY_COUNT + 1))
        printf 'RETRY: Attempt %d/3 - retrying in 5 seconds\n' "$NEXT_COUNT" >&2
        sleep 5
        exit 0
      else
        log_error "ERROR" "Network error after 3 retries: ${STDERR_MSG}"
      fi
    fi

    # Level 3: IP ban detection - check for repeated 403 Forbidden
    BAN_LOG="${LOG_DIR}/ban_suspects.json"
    FORBIDDEN_COUNT=0
    if [ -f "${LOG_DIR}/errors.log" ]; then
      FORBIDDEN_COUNT=$(grep -c "403 Forbidden" "${LOG_DIR}/errors.log" 2>/dev/null || echo 0)
    fi
    if printf '%s' "$STDERR_MSG" | grep -q "403 Forbidden" && [ "$FORBIDDEN_COUNT" -ge 4 ]; then
      # Record to ban_suspects.json
      python3 - "$BAN_LOG" "$TARGET_HOST" "$TIMESTAMP" <<'PYEOF'
import sys, json, os

ban_log = sys.argv[1]
host = sys.argv[2]
timestamp = sys.argv[3]

try:
    if os.path.exists(ban_log):
        with open(ban_log) as f:
            data = json.load(f)
    else:
        data = {"suspects": []}

    data["suspects"].append({"host": host, "timestamp": timestamp})

    with open(ban_log, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
except Exception as e:
    print(f"[error-handler] Failed to update ban_suspects.json: {e}", file=sys.stderr)
PYEOF
      "$(dirname "$0")/notify.sh" "IP_BAN_SUSPECTED: ${TARGET_HOST} - 403 Forbidden repeated 5+ times" || true
      printf 'IP_BAN_SUSPECTED: %s - switching to next target\n' "$TARGET_HOST" >&2
    else
      log_error "ERROR" "General error: ${STDERR_MSG}"
    fi
    ;;
  3)
    # Rate limit hit: halve the RPS for the target host
    log_error "RATE_LIMIT" "Rate limit encountered for host: ${TARGET_HOST}"
    if [[ -f "$RATE_CONFIG" && -n "$TARGET_HOST" ]]; then
      python3 - "$RATE_CONFIG" "$TARGET_HOST" <<'PYEOF'
import sys, json

config_path = sys.argv[1]
host = sys.argv[2]

try:
    with open(config_path) as f:
        config = json.load(f)

    overrides = config.setdefault("per_host_overrides", {})
    default_rps = config.get("default", {}).get("requests_per_second", 10)
    current_rps = overrides.get(host, {}).get("requests_per_second", default_rps)
    min_rps = config.get("adaptive", {}).get("min_rps", 1)

    new_rps = max(min_rps, current_rps / 2)
    overrides[host] = {"requests_per_second": new_rps}
    config["per_host_overrides"] = overrides

    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)
        f.write("\n")
except Exception as e:
    print(f"[error-handler] Failed to update rate config: {e}", file=sys.stderr)
PYEOF
    fi
    ;;
  4)
    log_error "CRASH" "Tool crash detected: ${STDERR_MSG}"
    echo "ALERT: Tool crash detected for '${TOOL_NAME}' targeting '${TARGET_HOST}'" >&2
    ;;
  5)
    log_error "FATAL" "Fatal error: ${STDERR_MSG}"
    "$(dirname "$0")/notify.sh" "FATAL error in tool '${TOOL_NAME}' on host '${TARGET_HOST}': ${STDERR_MSG}" || true
    ;;
  *)
    log_error "UNKNOWN" "Unhandled exit code ${EXIT_CODE}: ${STDERR_MSG}"
    ;;
esac

exit 0
