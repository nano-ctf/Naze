#!/usr/bin/env bash
set -euo pipefail

# PreToolUse hook: rate-limiter.sh
# Enforces request rate limits based on workspace/config/rate_limits.json.
# Tracks request timestamps in workspace/.rate_history.

SCRIPT_DIR="$(dirname "$0")"
ROOT_DIR="${SCRIPT_DIR}/.."
RATE_CONFIG="${ROOT_DIR}/workspace/config/rate_limits.json"
RATE_HISTORY="${ROOT_DIR}/workspace/.rate_history"

# Consume stdin (required by hook protocol)
INPUT="$(cat)"

# Determine the target host from the command (for per_host_overrides)
COMMAND="$(printf '%s' "$INPUT" | python3 -c "
import sys, json
data = json.load(sys.stdin)
cmd = data.get('tool_input', {}).get('command', '')
print(cmd)
" 2>/dev/null || true)"

# Extract first hostname from command for per_host lookup
TARGET_HOST="$(printf '%s' "$COMMAND" | python3 -c "
import sys, re
cmd = sys.stdin.read()
m = re.search(r'(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)', cmd)
print(m.group(1) if m else '')
" 2>/dev/null || true)"

# Load rate limit config
python3 - "$RATE_CONFIG" "$RATE_HISTORY" "$TARGET_HOST" <<'PYEOF'
import sys
import json
import os
import time

config_path = sys.argv[1]
history_path = sys.argv[2]
target_host = sys.argv[3]

# Load config or use defaults
default_rps = 10
max_per_30s = 300  # 10 req/sec * 30 sec

if os.path.exists(config_path):
    try:
        with open(config_path) as f:
            config = json.load(f)
        default_rps = config.get("default", {}).get("requests_per_second", 10)
        per_host = config.get("per_host_overrides", {})
        if target_host and target_host in per_host:
            default_rps = per_host[target_host].get("requests_per_second", default_rps)
    except Exception:
        pass

max_per_30s = default_rps * 30

# Record current timestamp
now = time.time()

# Read history, filter to last 30 seconds
history = []
if os.path.exists(history_path):
    try:
        with open(history_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        ts = float(line)
                        if now - ts <= 30.0:
                            history.append(ts)
                    except ValueError:
                        pass
    except Exception:
        pass

recent_count = len(history)

if recent_count >= max_per_30s:
    # Calculate how long to wait
    oldest_relevant = history[0] if history else now
    wait_time = 30.0 - (now - oldest_relevant)
    if wait_time > 0:
        time.sleep(wait_time)

# Append current timestamp
history.append(now)

# Write updated history (only last 30s entries + current)
try:
    os.makedirs(os.path.dirname(history_path), exist_ok=True)
    with open(history_path, "w") as f:
        for ts in history:
            f.write(f"{ts}\n")
except Exception:
    pass
PYEOF

exit 0
