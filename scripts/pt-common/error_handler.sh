#!/usr/bin/env bash
set -euo pipefail

# error_handler.sh - Error classification and handling utility
# Usage: error_handler.sh <subcommand> [args...]
#
# Subcommands:
#   classify    <exit_code> <stderr_text>   Classify error level and suggest action
#   log         <level> <message>           Log error with timestamp
#   should_retry <exit_code> <retry_count>  Check if retry is appropriate
#   report_ban  <host>                      Record suspected IP ban
#
# Unlike hooks/error-handler.sh (which reads JSON from stdin as a PostToolUse
# hook), this script is a standalone utility that can be called directly from
# other scripts.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="${SCRIPT_DIR}/../.."
LOG_DIR="${ROOT_DIR}/workspace/logs"
NOTIFY_SCRIPT="${ROOT_DIR}/hooks/notify.sh"

# Ensure log directory exists
mkdir -p "$LOG_DIR"

usage() {
  cat <<EOF
Usage: $(basename "$0") <subcommand> [args]

Subcommands:
  classify <exit_code> <stderr_text>
      Classify error and output JSON:
      {"level": 1-5, "category": "...", "action": "retry|slowdown|skip|stop"}

      Levels:
        1 - Transient (timeout, DNS, connection refused)
        2 - Rate limit (429, throttled)
        3 - Ban suspected (repeated 403, IP block)
        4 - Tool crash (segfault, unexpected exit)
        5 - Fatal (out of memory, disk full, permission denied)

  log <level> <message>
      Append timestamped entry to workspace/logs/errors.log

  should_retry <exit_code> <retry_count>
      Exit 0 if retry is advisable, exit 1 otherwise.
      Retries allowed when: level=1 (transient) AND retry_count < 3.

  report_ban <host>
      Record host in workspace/logs/ban_suspects.json and send notification.

Log directory:
  ${LOG_DIR}
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing subcommand." >&2
  usage >&2
  exit 1
fi

SUBCMD="$1"
shift

case "$SUBCMD" in

  classify)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'classify' requires <exit_code> <stderr_text>" >&2
      usage >&2
      exit 1
    fi
    EXIT_CODE="$1"
    shift
    STDERR_TEXT="$*"

    python3 - <<PYEOF
import json, re, sys

exit_code = int("${EXIT_CODE}")
stderr = """${STDERR_TEXT}"""

level = 1
category = "unknown"
action = "retry"

# --- Classification logic ---

# Level 5: Fatal errors
fatal_patterns = [
    r'out of memory', r'OOM', r'cannot allocate',
    r'no space left on device', r'disk full',
    r'permission denied.*critical', r'SIGKILL',
    r'fatal error', r'panic:',
]
for pat in fatal_patterns:
    if re.search(pat, stderr, re.IGNORECASE):
        level = 5
        category = "fatal"
        action = "stop"
        break

# Level 4: Tool crash
if level < 4:
    crash_patterns = [
        r'segmentation fault', r'SIGSEGV', r'SIGABRT',
        r'core dumped', r'assertion failed',
        r'Traceback.*most recent', r'unhandled exception',
    ]
    for pat in crash_patterns:
        if re.search(pat, stderr, re.IGNORECASE):
            level = 4
            category = "crash"
            action = "skip"
            break

# Level 3: Ban / block
if level < 3:
    ban_patterns = [
        r'403 Forbidden', r'IP.*blocked', r'IP.*banned',
        r'access denied', r'firewall', r'cloudflare.*block',
        r'captcha', r'rate.*exceeded.*permanently',
    ]
    for pat in ban_patterns:
        if re.search(pat, stderr, re.IGNORECASE):
            level = 3
            category = "ban"
            action = "skip"
            break

# Level 2: Rate limiting
if level < 2:
    rate_patterns = [
        r'429', r'too many requests', r'rate.?limit',
        r'throttl', r'slow down', r'retry.?after',
    ]
    for pat in rate_patterns:
        if re.search(pat, stderr, re.IGNORECASE):
            level = 2
            category = "rate_limit"
            action = "slowdown"
            break

# Level 1: Transient / network errors
if level <= 1:
    transient_patterns = [
        r'timeout', r'ETIMEDOUT', r'ECONNRESET',
        r'connection refused', r'ECONNREFUSED',
        r'DNS', r'name.*resolution', r'resolve host',
        r'network.*unreachable', r'no route',
        r'connection reset', r'broken pipe',
    ]
    matched = False
    for pat in transient_patterns:
        if re.search(pat, stderr, re.IGNORECASE):
            matched = True
            break
    if matched:
        level = 1
        category = "timeout"
        action = "retry"
    elif exit_code != 0 and level <= 1:
        # Non-zero exit with no recognized pattern
        level = 1
        category = "timeout"
        action = "retry"

# Override by exit code if clearly fatal
if exit_code >= 128:
    signal_num = exit_code - 128
    if signal_num == 9:  # SIGKILL
        level = 5
        category = "fatal"
        action = "stop"
    elif signal_num == 11:  # SIGSEGV
        level = 4
        category = "crash"
        action = "skip"

result = {
    "level": level,
    "category": category,
    "action": action,
    "exit_code": exit_code
}

print(json.dumps(result, indent=2))
PYEOF
    ;;

  log)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'log' requires <level> <message>" >&2
      usage >&2
      exit 1
    fi
    LEVEL="$1"
    shift
    MESSAGE="$*"

    TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    printf '[%s] [%s] %s\n' "$TIMESTAMP" "$LEVEL" "$MESSAGE" \
      >> "${LOG_DIR}/errors.log"
    ;;

  should_retry)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'should_retry' requires <exit_code> <retry_count>" >&2
      usage >&2
      exit 1
    fi
    EXIT_CODE="$1"
    RETRY_COUNT="$2"

    # Only retry for transient errors (level 1) with retry_count < 3
    # Use the classify logic inline to determine level
    CLASSIFICATION="$("$0" classify "$EXIT_CODE" "exit_code_${EXIT_CODE}" 2>/dev/null || echo '{"level": 1}')"
    LEVEL="$(printf '%s' "$CLASSIFICATION" | python3 -c "import sys,json; print(json.load(sys.stdin).get('level', 1))" 2>/dev/null || echo "1")"

    if [[ "$LEVEL" == "1" && "$RETRY_COUNT" -lt 3 ]]; then
      # Retry is advisable
      exit 0
    else
      # Do not retry
      exit 1
    fi
    ;;

  report_ban)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'report_ban' requires <host>" >&2
      usage >&2
      exit 1
    fi
    HOST="$1"
    BAN_LOG="${LOG_DIR}/ban_suspects.json"
    TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

    python3 - <<PYEOF
import json, os, sys

ban_log = "${BAN_LOG}"
host = "${HOST}"
timestamp = "${TIMESTAMP}"

try:
    if os.path.exists(ban_log):
        with open(ban_log, "r") as f:
            data = json.load(f)
    else:
        data = {"suspects": []}

    data["suspects"].append({
        "host": host,
        "timestamp": timestamp,
        "reported_by": "error_handler.sh"
    })

    with open(ban_log, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(json.dumps({
        "reported": True,
        "host": host,
        "timestamp": timestamp,
        "total_suspects": len(data["suspects"])
    }, indent=2))
except Exception as e:
    print(json.dumps({"reported": False, "error": str(e)}, indent=2))
    sys.exit(1)
PYEOF

    # Send notification via notify.sh
    if [[ -x "$NOTIFY_SCRIPT" ]]; then
      "$NOTIFY_SCRIPT" "IP_BAN_SUSPECTED: ${HOST} reported at ${TIMESTAMP}" || true
    else
      echo "[BB-NOTIFY] IP_BAN_SUSPECTED: ${HOST} reported at ${TIMESTAMP}"
    fi
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
