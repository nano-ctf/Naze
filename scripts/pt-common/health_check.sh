#!/usr/bin/env bash
set -euo pipefail

# health_check.sh - Tool availability and server reachability health check
# Usage: health_check.sh [target_url]
#
# Optional argument:
#   target_url   If provided, verify the target is reachable via curl -sI
#
# Outputs a JSON object to stdout with tool versions and reachability status.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RATE_FILE="${SCRIPT_DIR}/../../workspace/config/rate_limits.json"
RATE_FILE="$(realpath -m "$RATE_FILE")"

TARGET_URL="${1:-}"

# List of tools to check
TOOLS=(
  subfinder
  amass
  assetfinder
  httpx
  nmap
  nuclei
  katana
  ffuf
  feroxbuster
  dalfox
  sqlmap
  interactsh-client
  gitleaks
  trufflehog
  gowitness
  arjun
  kiterunner
)

# interactsh server URL (read from config if available, else use public default)
INTERACTSH_URL="oast.pro"

# --- Tool check helper ---
# Returns JSON fragment: {"installed": true/false, "version": "..."}
check_tool() {
  local tool="$1"
  if command -v "$tool" &>/dev/null; then
    # Try --version; capture first line; suppress errors
    local ver
    ver="$("$tool" --version 2>&1 | head -1 | tr -d '\r')" || \
      ver="$("$tool" -version 2>&1 | head -1 | tr -d '\r')" || \
      ver="unknown"
    # Strip leading/trailing whitespace
    ver="$(echo "$ver" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    echo "installed=true version=$(printf '%s' "$ver")"
  else
    echo "installed=false version="
  fi
}

# Build tool results via Python for clean JSON construction
TMPFILE="$(mktemp)"
trap 'rm -f "$TMPFILE"' EXIT

{
  for tool in "${TOOLS[@]}"; do
    result="$(check_tool "$tool")"
    installed="$(echo "$result" | grep -oP 'installed=\K\S+')"
    version="$(echo "$result" | sed 's/installed=[^ ]* version=//')"
    echo "${tool}|||${installed}|||${version}"
  done
} > "$TMPFILE"

# --- Target reachability ---
TARGET_REACHABLE=false
TARGET_STATUS=""
if [[ -n "$TARGET_URL" ]]; then
  HTTP_CODE="$(curl -sI --connect-timeout 10 --max-time 20 \
    -o /dev/null -w "%{http_code}" "$TARGET_URL" 2>/dev/null || echo "000")"
  if [[ "$HTTP_CODE" =~ ^[123] ]]; then
    TARGET_REACHABLE=true
  fi
  TARGET_STATUS="$HTTP_CODE"
fi

# --- interactsh server reachability ---
INTERACTSH_REACHABLE=false
if curl -sI --connect-timeout 10 --max-time 15 \
    -o /dev/null "https://${INTERACTSH_URL}" 2>/dev/null; then
  INTERACTSH_REACHABLE=true
fi

# --- Emit JSON ---
python3 - <<PYEOF
import json

tool_data = {}
with open("${TMPFILE}", "r") as f:
    for line in f:
        line = line.rstrip("\n")
        if "|||" not in line:
            continue
        parts = line.split("|||", 2)
        if len(parts) != 3:
            continue
        tool_name, installed_str, version_str = parts
        tool_data[tool_name] = {
            "installed": installed_str == "true",
            "version": version_str if version_str else None
        }

target_url = "${TARGET_URL}" if "${TARGET_URL}" else None
target_reachable = ${TARGET_REACHABLE}
target_status = "${TARGET_STATUS}" if "${TARGET_STATUS}" else None
interactsh_reachable = ${INTERACTSH_REACHABLE}
interactsh_url = "${INTERACTSH_URL}"

installed_count = sum(1 for t in tool_data.values() if t["installed"])
total_count = len(tool_data)

result = {
    "tools": tool_data,
    "summary": {
        "tools_installed": installed_count,
        "tools_total": total_count,
        "all_tools_ready": installed_count == total_count
    },
    "target_url": target_url,
    "target_reachable": target_reachable,
    "target_http_status": target_status,
    "interactsh_url": interactsh_url,
    "interactsh_reachable": interactsh_reachable
}

print(json.dumps(result, indent=2, ensure_ascii=False))
PYEOF

exit 0
