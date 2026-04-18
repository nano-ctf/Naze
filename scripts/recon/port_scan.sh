#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain or IP to scan"
    echo "  output_dir  - Directory to store scan output"
    echo ""
    echo "Output: <output_dir>/nmap_scan.{nmap,xml,gnmap}"
    echo "        <output_dir>/ports.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if ! command -v nmap &>/dev/null; then
    echo "[ERROR] nmap is not installed. Install with: sudo apt install nmap" >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# Detect sudo availability for SYN scan
NMAP_FLAGS="-sV -sC --top-ports 1000"
if sudo -n true 2>/dev/null; then
    echo "[*] sudo available - enabling SYN scan (-sS)"
    NMAP_FLAGS="-sS $NMAP_FLAGS"
else
    echo "[*] sudo not available - using TCP connect scan"
fi

echo "[*] Starting nmap scan for: $DOMAIN"
echo "[*] Flags: $NMAP_FLAGS"

# Run nmap; capture exit code
set +e
nmap $NMAP_FLAGS -oA "$OUTPUT_DIR/nmap_scan" "$DOMAIN" 2>&1
NMAP_EXIT=$?
set -e

if [[ $NMAP_EXIT -ne 0 ]]; then
    echo "[WARN] nmap exited with code $NMAP_EXIT - attempting to parse partial output" >&2
fi

XML_FILE="$OUTPUT_DIR/nmap_scan.xml"
if [[ ! -f "$XML_FILE" ]]; then
    echo "[ERROR] nmap XML output not found: $XML_FILE" >&2
    exit 4
fi

echo "[*] Parsing XML output to JSON..."

python3 - "$XML_FILE" "$OUTPUT_DIR/ports.json" <<'PYEOF'
import sys
import json
import xml.etree.ElementTree as ET

xml_file = sys.argv[1]
json_file = sys.argv[2]

try:
    tree = ET.parse(xml_file)
    root = tree.getroot()
except ET.ParseError as e:
    print(f"[ERROR] Failed to parse XML: {e}", file=sys.stderr)
    sys.exit(1)

result = {
    "scan_info": {},
    "hosts": []
}

# Parse scan info
scaninfo = root.find("scaninfo")
if scaninfo is not None:
    result["scan_info"] = {
        "type": scaninfo.get("type", ""),
        "protocol": scaninfo.get("protocol", ""),
        "numservices": scaninfo.get("numservices", ""),
        "services": scaninfo.get("services", "")
    }

# Nmap run attributes
result["scan_info"]["start_time"] = root.get("start", "")
result["scan_info"]["version"] = root.get("version", "")
result["scan_info"]["args"] = root.get("args", "")

for host in root.findall("host"):
    host_data = {
        "status": "",
        "addresses": [],
        "hostnames": [],
        "ports": [],
        "os": []
    }

    # Status
    status_el = host.find("status")
    if status_el is not None:
        host_data["status"] = status_el.get("state", "")

    # Addresses
    for addr in host.findall("address"):
        host_data["addresses"].append({
            "addr": addr.get("addr", ""),
            "type": addr.get("addrtype", "")
        })

    # Hostnames
    hostnames_el = host.find("hostnames")
    if hostnames_el is not None:
        for hn in hostnames_el.findall("hostname"):
            host_data["hostnames"].append({
                "name": hn.get("name", ""),
                "type": hn.get("type", "")
            })

    # Ports
    ports_el = host.find("ports")
    if ports_el is not None:
        for port in ports_el.findall("port"):
            port_data = {
                "protocol": port.get("protocol", ""),
                "portid": port.get("portid", ""),
                "state": "",
                "service": {},
                "scripts": []
            }

            state_el = port.find("state")
            if state_el is not None:
                port_data["state"] = state_el.get("state", "")

            svc_el = port.find("service")
            if svc_el is not None:
                port_data["service"] = {
                    "name": svc_el.get("name", ""),
                    "product": svc_el.get("product", ""),
                    "version": svc_el.get("version", ""),
                    "extrainfo": svc_el.get("extrainfo", ""),
                    "tunnel": svc_el.get("tunnel", "")
                }

            for script in port.findall("script"):
                port_data["scripts"].append({
                    "id": script.get("id", ""),
                    "output": script.get("output", "")
                })

            host_data["ports"].append(port_data)

    # OS detection
    os_el = host.find("os")
    if os_el is not None:
        for osmatch in os_el.findall("osmatch"):
            host_data["os"].append({
                "name": osmatch.get("name", ""),
                "accuracy": osmatch.get("accuracy", "")
            })

    result["hosts"].append(host_data)

with open(json_file, "w") as f:
    json.dump(result, f, indent=2)

print(f"[+] Parsed {len(result['hosts'])} host(s) to JSON")
PYEOF

echo "[+] Port scan complete."
echo "    Output: $OUTPUT_DIR/nmap_scan.{nmap,xml,gnmap}"
echo "    Output: $OUTPUT_DIR/ports.json"
exit 0
