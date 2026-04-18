#!/usr/bin/env bash
set -euo pipefail

# PostToolUse hook: evidence-logger.sh
# Automatically logs Bash tool executions to the active engagement's activity log.
# Reads JSON from stdin (Claude Code hook payload).

WORKSPACE="$(dirname "$0")/../workspace"
CONFIG_FILE="${WORKSPACE}/config/scope.json"

# If no scope config, skip
if [[ ! -f "$CONFIG_FILE" ]]; then
  exit 0
fi

# Read the full JSON payload from stdin
INPUT="$(cat)"

# Extract tool name and command
python3 - "$INPUT" "$WORKSPACE" "$CONFIG_FILE" <<'PYEOF'
import sys
import json
import os
from datetime import datetime, timezone

payload_str = sys.argv[1]
workspace = sys.argv[2]
config_file = sys.argv[3]

try:
    payload = json.loads(payload_str)
except (json.JSONDecodeError, TypeError):
    sys.exit(0)

tool_name = payload.get("tool_name", "")
# Only log Bash tool executions
if tool_name != "Bash":
    sys.exit(0)

command = payload.get("tool_input", {}).get("command", "")
if not command:
    sys.exit(0)

# Find active engagement
try:
    with open(config_file) as f:
        scope = json.load(f)
except Exception:
    sys.exit(0)

active_engagement_id = None

# Check engagements first, then programs for backward compat
for eng in scope.get("engagements", []):
    if eng.get("status", "active") == "active":
        active_engagement_id = eng.get("id")
        break

if not active_engagement_id:
    sys.exit(0)

# Write to activity log
log_dir = os.path.join(workspace, "engagements", active_engagement_id)
if not os.path.isdir(log_dir):
    sys.exit(0)

log_file = os.path.join(log_dir, "activity_log.jsonl")

entry = {
    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "tool": tool_name,
    "command": command[:2000],  # Truncate very long commands
    "exit_code": payload.get("tool_result", {}).get("exit_code"),
}

with open(log_file, "a") as f:
    f.write(json.dumps(entry, ensure_ascii=False) + "\n")

PYEOF

exit 0
