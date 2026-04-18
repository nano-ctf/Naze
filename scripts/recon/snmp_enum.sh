#!/usr/bin/env bash
set -euo pipefail

# snmp_enum.sh - SNMP enumeration: community string brute force + MIB walk
# Usage: snmp_enum.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname with SNMP service (port 161)
  output_dir  Directory to write results

Tools: onesixtyone (community brute), snmpwalk (MIB enumeration)

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

TARGET="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"

OUTPUT_FILE="${OUTPUT_DIR}/snmp_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[snmp_enum] Enumerating SNMP on ${TARGET}..." >&2

# Common community strings
COMMUNITY_FILE="${OUTPUT_DIR}/communities.txt"
cat > "$COMMUNITY_FILE" <<EOF
public
private
community
manager
cisco
monitor
admin
snmp
default
test
EOF

VALID_COMMUNITIES=()

# 1. Community string brute force with onesixtyone
if command -v onesixtyone &>/dev/null; then
  echo "[snmp_enum] Brute-forcing community strings with onesixtyone..." >&2
  ONESIXTY_OUT="$(onesixtyone -c "$COMMUNITY_FILE" "$TARGET" 2>/dev/null || true)"
  while IFS= read -r line; do
    if [[ "$line" =~ \[(.+)\] ]]; then
      VALID_COMMUNITIES+=("${BASH_REMATCH[1]}")
    fi
  done <<< "$ONESIXTY_OUT"
else
  echo "[snmp_enum] onesixtyone not found, trying common strings manually..." >&2
  while IFS= read -r comm; do
    if snmpwalk -v 2c -c "$comm" "$TARGET" sysDescr 2>/dev/null | grep -q "STRING"; then
      VALID_COMMUNITIES+=("$comm")
    fi
  done < "$COMMUNITY_FILE"
fi

echo "[snmp_enum] Valid communities: ${VALID_COMMUNITIES[*]:-none}" >&2

# 2. MIB walk with first valid community
MIB_DATA=""
SYS_INFO=""
if [[ ${#VALID_COMMUNITIES[@]} -gt 0 ]]; then
  COMM="${VALID_COMMUNITIES[0]}"
  echo "[snmp_enum] Walking MIB tree with community '${COMM}'..." >&2

  # System info
  SYS_INFO="$(snmpwalk -v 2c -c "$COMM" "$TARGET" system 2>/dev/null | head -20 || true)"

  # Full walk (limited)
  snmpwalk -v 2c -c "$COMM" "$TARGET" 2>/dev/null | head -500 > "${OUTPUT_DIR}/snmpwalk_raw.txt" || true
fi

# 3. Compile results
python3 - "$TARGET" "$NOW" "$OUTPUT_FILE" <<PYEOF
import json, sys

target = "$TARGET"
scan_time = "$NOW"
output_file = "$OUTPUT_FILE"
communities = $(python3 -c "import json; print(json.dumps([$(printf '"%s",' "${VALID_COMMUNITIES[@]:-}" | sed 's/,$//')]))" 2>/dev/null || echo "[]")
sys_info_raw = """${SYS_INFO}"""

# Parse system info
sys_info = {}
for line in sys_info_raw.strip().split("\n"):
    if "sysDescr" in line and "STRING:" in line:
        sys_info["description"] = line.split("STRING:", 1)[1].strip()
    elif "sysName" in line and "STRING:" in line:
        sys_info["name"] = line.split("STRING:", 1)[1].strip()
    elif "sysContact" in line and "STRING:" in line:
        sys_info["contact"] = line.split("STRING:", 1)[1].strip()
    elif "sysLocation" in line and "STRING:" in line:
        sys_info["location"] = line.split("STRING:", 1)[1].strip()

result = {
    "target": target,
    "scan_time": scan_time,
    "valid_communities": communities,
    "system_info": sys_info,
    "findings": []
}

if communities:
    result["findings"].append({
        "type": "snmp_default_community",
        "severity": "high" if "private" in communities else "medium",
        "description": f"SNMP accessible with community string(s): {', '.join(communities)}"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "communities_found": len(communities)}))
PYEOF

rm -f "$COMMUNITY_FILE"
echo "[snmp_enum] Done. Results: ${OUTPUT_FILE}" >&2
