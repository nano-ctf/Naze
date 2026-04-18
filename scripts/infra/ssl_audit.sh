#!/usr/bin/env bash
set -euo pipefail

# ssl_audit.sh - SSL/TLS security audit
# Usage: ssl_audit.sh <target:port> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target:port> <output_dir>

Arguments:
  target:port   Host and port to scan (e.g., example.com:443)
  output_dir    Directory to write results

Checks: weak ciphers, expired certs, TLS 1.0/1.1, self-signed, BEAST/POODLE/Heartbleed.
Tools: testssl.sh (preferred), fallback to nmap ssl-enum-ciphers.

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

OUTPUT_FILE="${OUTPUT_DIR}/ssl_audit.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Parse host and port
HOST="${TARGET%%:*}"
PORT="${TARGET##*:}"
if [[ "$PORT" == "$HOST" ]]; then
  PORT="443"
fi

echo "[ssl_audit] Auditing SSL/TLS on ${HOST}:${PORT}..." >&2

RAW_OUT="${OUTPUT_DIR}/ssl_raw.json"
SCAN_TOOL="none"

if command -v testssl.sh &>/dev/null || command -v testssl &>/dev/null; then
  TESTSSL_CMD="testssl.sh"
  command -v testssl.sh &>/dev/null || TESTSSL_CMD="testssl"
  echo "[ssl_audit] Using testssl.sh..." >&2
  SCAN_TOOL="testssl"
  set +e
  "$TESTSSL_CMD" --jsonfile "$RAW_OUT" --severity LOW --warnings off \
    --quiet "$HOST:$PORT" 2>/dev/null
  set -e
elif command -v nmap &>/dev/null; then
  echo "[ssl_audit] testssl.sh not found, falling back to nmap..." >&2
  SCAN_TOOL="nmap"
  set +e
  nmap --script ssl-enum-ciphers,ssl-cert,ssl-heartbleed,ssl-poodle \
    -p "$PORT" "$HOST" -oX "${OUTPUT_DIR}/ssl_nmap.xml" 2>/dev/null
  set -e
else
  echo "[ERROR] Neither testssl.sh nor nmap available." >&2
  exit 1
fi

python3 - "$HOST" "$PORT" "$SCAN_TOOL" "$OUTPUT_DIR" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import sys, json, os, xml.etree.ElementTree as ET

host = sys.argv[1]
port = sys.argv[2]
scan_tool = sys.argv[3]
output_dir = sys.argv[4]
output_file = sys.argv[5]
scan_time = sys.argv[6]

result = {
    "target": f"{host}:{port}",
    "scan_time": scan_time,
    "scan_tool": scan_tool,
    "protocols": [],
    "weak_ciphers": [],
    "certificate": {},
    "vulnerabilities": [],
    "findings": []
}

if scan_tool == "testssl":
    raw_file = os.path.join(output_dir, "ssl_raw.json")
    if os.path.isfile(raw_file):
        try:
            with open(raw_file) as f:
                data = json.load(f)
            entries = data if isinstance(data, list) else data.get("scanResult", [{}])[0].get("findings", []) if isinstance(data, dict) else []
            for entry in entries:
                eid = entry.get("id", "")
                sev = entry.get("severity", "").upper()
                val = entry.get("finding", "")
                if any(p in eid for p in ["SSLv2", "SSLv3", "TLS1", "TLS1_1"]):
                    if "offered" in val.lower() or "yes" in val.lower():
                        proto = eid.replace("_", ".").upper()
                        result["protocols"].append({"protocol": proto, "status": "enabled"})
                if "cipher" in eid.lower() and sev in ("HIGH", "CRITICAL", "MEDIUM"):
                    result["weak_ciphers"].append({"cipher": val, "severity": sev.lower()})
                if "heartbleed" in eid.lower() and "vulnerable" in val.lower():
                    result["vulnerabilities"].append({"name": "Heartbleed", "cve": "CVE-2014-0160"})
                if "poodle" in eid.lower() and "vulnerable" in val.lower():
                    result["vulnerabilities"].append({"name": "POODLE", "cve": "CVE-2014-3566"})
                if "beast" in eid.lower() and "vulnerable" in val.lower():
                    result["vulnerabilities"].append({"name": "BEAST", "cve": "CVE-2011-3389"})
                if "cert_expir" in eid.lower() and ("expired" in val.lower() or sev in ("HIGH", "CRITICAL")):
                    result["certificate"]["expired"] = True
                if "self_signed" in eid.lower() or ("cert_trust" in eid.lower() and "self" in val.lower()):
                    result["certificate"]["self_signed"] = True
        except (json.JSONDecodeError, KeyError):
            pass

elif scan_tool == "nmap":
    xml_file = os.path.join(output_dir, "ssl_nmap.xml")
    if os.path.isfile(xml_file):
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            for h in root.findall("host"):
                ports_el = h.find("ports")
                if ports_el is None:
                    continue
                for p in ports_el.findall("port"):
                    for script in p.findall("script"):
                        sid = script.get("id", "")
                        out = script.get("output", "")
                        if sid == "ssl-enum-ciphers":
                            for proto in ["TLSv1.0", "TLSv1.1", "SSLv3"]:
                                if proto in out:
                                    result["protocols"].append({"protocol": proto, "status": "enabled"})
                            if "weak" in out.lower() or "grade" in out.lower():
                                for line in out.split("\n"):
                                    if "weak" in line.lower():
                                        result["weak_ciphers"].append({"cipher": line.strip(), "severity": "medium"})
                        if sid == "ssl-heartbleed" and "VULNERABLE" in out:
                            result["vulnerabilities"].append({"name": "Heartbleed", "cve": "CVE-2014-0160"})
                        if sid == "ssl-poodle" and "VULNERABLE" in out:
                            result["vulnerabilities"].append({"name": "POODLE", "cve": "CVE-2014-3566"})
                        if sid == "ssl-cert":
                            if "expired" in out.lower():
                                result["certificate"]["expired"] = True
                            if "self-signed" in out.lower():
                                result["certificate"]["self_signed"] = True
        except ET.ParseError:
            pass

# Generate findings
for proto_info in result["protocols"]:
    proto = proto_info["protocol"]
    result["findings"].append({
        "type": "deprecated_protocol",
        "severity": "medium" if "1.1" in proto else "high",
        "description": f"Deprecated protocol {proto} is enabled on {host}:{port}"
    })

if result["weak_ciphers"]:
    result["findings"].append({
        "type": "weak_ciphers",
        "severity": "medium",
        "description": f"Found {len(result['weak_ciphers'])} weak cipher(s) on {host}:{port}"
    })

for vuln in result["vulnerabilities"]:
    result["findings"].append({
        "type": vuln["name"].lower(),
        "severity": "critical",
        "description": f"{vuln['name']} ({vuln['cve']}) vulnerability detected on {host}:{port}"
    })

if result["certificate"].get("expired"):
    result["findings"].append({
        "type": "expired_certificate",
        "severity": "medium",
        "description": f"SSL certificate is expired on {host}:{port}"
    })

if result["certificate"].get("self_signed"):
    result["findings"].append({
        "type": "self_signed_certificate",
        "severity": "low",
        "description": f"Self-signed certificate detected on {host}:{port}"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "findings": len(result["findings"]),
                   "vulnerabilities": len(result["vulnerabilities"])}))
PYEOF

echo "[ssl_audit] Done. Results: ${OUTPUT_FILE}" >&2
