#!/usr/bin/env bash
set -euo pipefail

# smb_signing_check.sh - Check SMB signing on target(s)
# Usage: smb_signing_check.sh <target_or_file> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target_or_file> <output_dir>

Arguments:
  target_or_file  Single IP or file containing list of IPs (one per line)
  output_dir      Directory to write results

Checks SMB signing status using nmap smb2-security-mode script.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

TARGET_INPUT="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"

if ! command -v nmap &>/dev/null; then
  echo "[ERROR] nmap is not installed." >&2
  exit 1
fi

OUTPUT_FILE="${OUTPUT_DIR}/smb_signing_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Build target list
TARGETS_TMP="$(mktemp)"
trap 'rm -f "$TARGETS_TMP"' EXIT

if [[ -f "$TARGET_INPUT" ]]; then
  grep -v '^\s*$' "$TARGET_INPUT" | grep -v '^\s*#' > "$TARGETS_TMP"
  echo "[smb_signing_check] Loaded targets from file: $TARGET_INPUT" >&2
else
  echo "$TARGET_INPUT" > "$TARGETS_TMP"
fi

NMAP_XML="${OUTPUT_DIR}/smb_signing_scan.xml"
echo "[smb_signing_check] Scanning SMB signing on $(wc -l < "$TARGETS_TMP") target(s)..." >&2

set +e
nmap --script smb2-security-mode -p 445 -iL "$TARGETS_TMP" -oX "$NMAP_XML" 2>/dev/null
NMAP_EXIT=$?
set -e

if [[ ! -f "$NMAP_XML" ]]; then
  echo "[ERROR] nmap XML output not generated." >&2
  exit 4
fi

echo "[smb_signing_check] Parsing results..." >&2

python3 - "$NMAP_XML" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import sys, json, xml.etree.ElementTree as ET

xml_file = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]

result = {"scan_time": scan_time, "hosts": [], "findings": []}

try:
    tree = ET.parse(xml_file)
    root = tree.getroot()
except ET.ParseError as e:
    print(f"[ERROR] XML parse failed: {e}", file=sys.stderr)
    sys.exit(1)

for host in root.findall("host"):
    addr_el = host.find("address")
    ip = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"

    # Check if port 445 is open
    port_open = False
    signing_status = "unknown"
    script_output = ""

    ports_el = host.find("ports")
    if ports_el is not None:
        for port in ports_el.findall("port"):
            if port.get("portid") == "445":
                state_el = port.find("state")
                if state_el is not None and state_el.get("state") == "open":
                    port_open = True
                for script in port.findall("script"):
                    if script.get("id") == "smb2-security-mode":
                        script_output = script.get("output", "")
                        lower_out = script_output.lower()
                        if "signing enabled but not required" in lower_out or "not required" in lower_out:
                            signing_status = "not_required"
                        elif "signing enabled and required" in lower_out or "required" in lower_out:
                            signing_status = "required"
                        elif "disabled" in lower_out:
                            signing_status = "disabled"

    host_entry = {
        "target": ip,
        "port_445_open": port_open,
        "signing_status": signing_status,
        "raw_output": script_output.strip()
    }
    result["hosts"].append(host_entry)

    if signing_status in ("not_required", "disabled"):
        result["findings"].append({
            "target": ip,
            "type": f"smb_signing_{signing_status}",
            "severity": "medium" if signing_status == "not_required" else "high",
            "description": f"SMB signing is {signing_status.replace('_', ' ')} on {ip}. "
                           "This enables SMB relay attacks (e.g., ntlmrelayx)."
        })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

not_req = sum(1 for h in result["hosts"] if h["signing_status"] == "not_required")
disabled = sum(1 for h in result["hosts"] if h["signing_status"] == "disabled")
print(json.dumps({"status": "ok", "hosts_scanned": len(result["hosts"]),
                   "not_required": not_req, "disabled": disabled}))
PYEOF

echo "[smb_signing_check] Done. Results: ${OUTPUT_FILE}" >&2
