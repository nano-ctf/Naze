#!/usr/bin/env bash
set -euo pipefail

# service_enum.sh - Full port scan + service version detection
# Usage: service_enum.sh <target> <output_dir>
# Uses nmap with -sV -sC for service/version detection

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP, hostname, or CIDR range (e.g. 10.0.0.0/24)
  output_dir  Directory to write results

Runs nmap service version detection and outputs JSON.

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

OUTPUT_FILE="${OUTPUT_DIR}/services.json"
NMAP_XML="${OUTPUT_DIR}/nmap_services.xml"

echo "[service_enum] Starting full port scan on ${TARGET}..." >&2

# Phase 1: Quick SYN scan to find open ports
echo "[service_enum] Phase 1: Port discovery (-sS -p- --min-rate 1000)..." >&2
OPEN_PORTS_FILE="${OUTPUT_DIR}/open_ports.txt"

nmap -sS -p- --min-rate 1000 --max-retries 2 -T4 \
  -oG "${OUTPUT_DIR}/nmap_portscan.gnmap" \
  "$TARGET" 2>/dev/null || true

# Extract open ports
grep -oP '\d+/open' "${OUTPUT_DIR}/nmap_portscan.gnmap" 2>/dev/null \
  | cut -d/ -f1 | sort -un | tr '\n' ',' | sed 's/,$//' \
  > "$OPEN_PORTS_FILE" || true

PORTS="$(cat "$OPEN_PORTS_FILE" 2>/dev/null || echo "")"

if [[ -z "$PORTS" ]]; then
  echo "[service_enum] No open ports found." >&2
  echo '{"target":"'"$TARGET"'","services":[],"scan_time":"'"$(date -u +"%Y-%m-%dT%H:%M:%SZ")"'"}' > "$OUTPUT_FILE"
  exit 0
fi

echo "[service_enum] Phase 2: Service detection on ports: ${PORTS}" >&2

# Phase 2: Service version detection on discovered ports
nmap -sV -sC -p "$PORTS" -oX "$NMAP_XML" "$TARGET" 2>/dev/null || true

# Parse nmap XML to JSON
python3 - "$NMAP_XML" "$OUTPUT_FILE" "$TARGET" <<'PYEOF'
import sys
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

xml_file = sys.argv[1]
output_file = sys.argv[2]
target = sys.argv[3]

services = []

try:
    tree = ET.parse(xml_file)
    root = tree.getroot()

    for host in root.findall('.//host'):
        addr_el = host.find('address')
        ip = addr_el.get('addr', '') if addr_el is not None else ''

        hostname = ''
        hostnames_el = host.find('hostnames')
        if hostnames_el is not None:
            hn = hostnames_el.find('hostname')
            if hn is not None:
                hostname = hn.get('name', '')

        for port in host.findall('.//port'):
            state_el = port.find('state')
            if state_el is None or state_el.get('state') != 'open':
                continue

            service_el = port.find('service')
            svc = {
                'host': ip,
                'hostname': hostname,
                'port': int(port.get('portid', 0)),
                'protocol': port.get('protocol', 'tcp'),
                'state': 'open',
                'service': service_el.get('name', 'unknown') if service_el is not None else 'unknown',
                'version': service_el.get('version', '') if service_el is not None else '',
                'product': service_el.get('product', '') if service_el is not None else '',
                'extra_info': service_el.get('extrainfo', '') if service_el is not None else '',
            }

            # Collect script output
            scripts = []
            for script in port.findall('.//script'):
                scripts.append({
                    'id': script.get('id', ''),
                    'output': script.get('output', '')[:500]
                })
            if scripts:
                svc['scripts'] = scripts

            services.append(svc)

except ET.ParseError:
    pass

result = {
    'target': target,
    'services': services,
    'total_services': len(services),
    'scan_time': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
}

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({'status': 'ok', 'services_found': len(services)}))
PYEOF

echo "[service_enum] Done. Results: ${OUTPUT_FILE}" >&2
