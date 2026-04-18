#!/usr/bin/env bash
set -euo pipefail

# patch_check.sh - Identify potentially unpatched services and known CVEs
# Usage: patch_check.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname to check
  output_dir  Directory to write results

Uses nmap vulners script and version detection. Checks for EternalBlue, BlueKeep, Log4Shell.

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

if ! command -v nmap &>/dev/null; then
  echo "[ERROR] nmap is not installed." >&2
  exit 1
fi

OUTPUT_FILE="${OUTPUT_DIR}/patch_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[patch_check] Scanning ${TARGET} for vulnerable services..." >&2

# Run version detection + vulners
NMAP_XML="${OUTPUT_DIR}/patch_scan.xml"
set +e
nmap -sV --script vulners,smb-vuln-ms17-010,rdp-vuln-ms12-020 \
  --top-ports 1000 -oX "$NMAP_XML" "$TARGET" 2>/dev/null
NMAP_EXIT=$?
set -e

if [[ ! -f "$NMAP_XML" ]]; then
  echo "[ERROR] nmap XML output not generated." >&2
  exit 4
fi

python3 - "$TARGET" "$NMAP_XML" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import sys, json, re, xml.etree.ElementTree as ET

target = sys.argv[1]
xml_file = sys.argv[2]
output_file = sys.argv[3]
scan_time = sys.argv[4]

result = {
    "target": target,
    "scan_time": scan_time,
    "services": [],
    "vulnerable_services": [],
    "known_vulns_checked": [],
    "findings": []
}

# Known high-profile CVEs to flag
KNOWN_CVES = {
    "CVE-2017-0144": {"name": "EternalBlue", "severity": "critical",
                       "description": "MS17-010 SMB RCE (EternalBlue/WannaCry)"},
    "CVE-2019-0708": {"name": "BlueKeep", "severity": "critical",
                       "description": "RDP RCE pre-authentication (BlueKeep)"},
    "CVE-2021-44228": {"name": "Log4Shell", "severity": "critical",
                        "description": "Apache Log4j2 RCE via JNDI injection"},
    "CVE-2021-34527": {"name": "PrintNightmare", "severity": "critical",
                        "description": "Windows Print Spooler RCE"},
    "CVE-2020-1472": {"name": "ZeroLogon", "severity": "critical",
                       "description": "Netlogon privilege escalation"},
    "CVE-2023-44487": {"name": "HTTP/2 Rapid Reset", "severity": "high",
                        "description": "HTTP/2 protocol DoS vulnerability"},
}

try:
    tree = ET.parse(xml_file)
    root = tree.getroot()
except ET.ParseError as e:
    print(f"[ERROR] XML parse failed: {e}", file=sys.stderr)
    sys.exit(1)

for host in root.findall("host"):
    ports_el = host.find("ports")
    if ports_el is None:
        continue
    for port in ports_el.findall("port"):
        state_el = port.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        portid = port.get("portid", "")
        svc_el = port.find("service")
        svc_info = {}
        if svc_el is not None:
            svc_info = {
                "name": svc_el.get("name", ""),
                "product": svc_el.get("product", ""),
                "version": svc_el.get("version", ""),
                "extrainfo": svc_el.get("extrainfo", "")
            }

        service_entry = {"port": portid, "protocol": port.get("protocol", "tcp"), **svc_info}
        result["services"].append(service_entry)

        cves_found = []
        for script in port.findall("script"):
            sid = script.get("id", "")
            out = script.get("output", "")

            # EternalBlue specific check
            if sid == "smb-vuln-ms17-010" and "VULNERABLE" in out:
                cves_found.append("CVE-2017-0144")

            # Vulners output parsing
            if sid == "vulners":
                for match in re.finditer(r'(CVE-\d{4}-\d+)', out):
                    cves_found.append(match.group(1))

        if cves_found:
            unique_cves = list(set(cves_found))
            vuln_entry = {
                "port": portid,
                "service": svc_info.get("name", ""),
                "product": svc_info.get("product", ""),
                "version": svc_info.get("version", ""),
                "cves": unique_cves
            }
            result["vulnerable_services"].append(vuln_entry)

            for cve in unique_cves:
                if cve in KNOWN_CVES:
                    info = KNOWN_CVES[cve]
                    result["known_vulns_checked"].append({
                        "cve": cve, "name": info["name"], "status": "vulnerable"
                    })
                    result["findings"].append({
                        "type": info["name"].lower().replace(" ", "_"),
                        "severity": info["severity"],
                        "cve": cve,
                        "port": portid,
                        "description": f"{info['description']} detected on port {portid}"
                    })

# Generic findings for services with many CVEs
for vs in result["vulnerable_services"]:
    high_cve_count = len(vs["cves"])
    already_reported = any(f["port"] == vs["port"] for f in result["findings"])
    if high_cve_count >= 3 and not already_reported:
        result["findings"].append({
            "type": "multiple_cves",
            "severity": "high",
            "port": vs["port"],
            "description": f"{vs['service']} ({vs['product']} {vs['version']}) on port {vs['port']} "
                           f"has {high_cve_count} known CVEs. Update recommended."
        })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "services": len(result["services"]),
                   "vulnerable": len(result["vulnerable_services"]),
                   "findings": len(result["findings"])}))
PYEOF

echo "[patch_check] Done. Results: ${OUTPUT_FILE}" >&2
