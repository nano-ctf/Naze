#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <url> <output_dir>"
  echo "  url        - Target URL to check"
  echo "  output_dir - Directory for output files"
  echo ""
  echo "Exit codes:"
  echo "  0 - Success"
  echo "  1 - General error"
  echo "  5 - Fatal error"
  exit 1
}

[ $# -lt 2 ] && usage

TARGET="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl python3; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [[ "$TARGET" != http* ]]; then
  TARGET="https://$TARGET"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
RESPONSE_FILE=$(mktemp)
HEADERS_FILE=$(mktemp)

echo "[*] Starting deserialization check on $TARGET" >&2

curl -sk -m 20 -D "$HEADERS_FILE" -o "$RESPONSE_FILE" "$TARGET" 2>/dev/null || {
  echo "[ERROR] Failed to connect to $TARGET" >&2
  rm -f "$RESPONSE_FILE" "$HEADERS_FILE"
  exit 1
}

# Also grab cookies
COOKIE_FILE=$(mktemp)
curl -sk -m 20 -c "$COOKIE_FILE" -o /dev/null "$TARGET" 2>/dev/null || true

python3 - "$RESPONSE_FILE" "$HEADERS_FILE" "$COOKIE_FILE" "$OUTPUT_DIR/deserialization_results.json" "$TARGET" "$TIMESTAMP" <<'PYEOF'
import json, sys, re, base64

resp_file, hdr_file, cookie_file = sys.argv[1], sys.argv[2], sys.argv[3]
output_file, target, ts = sys.argv[4], sys.argv[5], sys.argv[6]

with open(resp_file, errors="replace") as f:
    body = f.read()
with open(hdr_file, errors="replace") as f:
    headers = f.read()
cookies = {}
try:
    with open(cookie_file) as f:
        for line in f:
            if not line.startswith("#") and line.strip():
                parts = line.strip().split("\t")
                if len(parts) >= 7:
                    cookies[parts[5]] = parts[6]
except Exception:
    pass

findings = []

# Java deserialization markers
java_markers = [
    (r"rO0AB", "Base64-encoded Java serialized object (rO0AB prefix)"),
    (r"\xac\xed\x00\x05", "Raw Java serialization magic bytes"),
    (r"java\.io\.Serializable", "Java Serializable interface reference"),
    (r"ObjectInputStream", "Java ObjectInputStream reference"),
    (r"ysoserial", "ysoserial gadget chain reference"),
]
for pattern, desc in java_markers:
    if re.search(pattern, body, re.IGNORECASE):
        findings.append({"type": "java_deserialization", "location": "response_body",
                         "indicator": pattern, "description": desc,
                         "severity": "high", "vulnerable": True})
    for cname, cval in cookies.items():
        if re.search(pattern, cval, re.IGNORECASE):
            findings.append({"type": "java_deserialization", "location": f"cookie:{cname}",
                             "indicator": pattern, "description": desc,
                             "severity": "high", "vulnerable": True})

# .NET deserialization markers
dotnet_markers = [
    (r"__VIEWSTATE", ".NET ViewState detected"),
    (r"TypeNameHandling", ".NET JSON TypeNameHandling detected"),
    (r"\$type", ".NET JSON polymorphic type indicator"),
    (r"System\.Runtime\.Serialization", ".NET serialization namespace"),
    (r"BinaryFormatter", ".NET BinaryFormatter reference"),
]
for pattern, desc in dotnet_markers:
    if re.search(pattern, body, re.IGNORECASE):
        sev = "high" if "TypeNameHandling" in pattern or "BinaryFormatter" in pattern else "medium"
        findings.append({"type": "dotnet_deserialization", "location": "response_body",
                         "indicator": pattern, "description": desc,
                         "severity": sev, "vulnerable": True})

# ViewState analysis
vs_match = re.search(r'__VIEWSTATE[^>]*value="([^"]+)"', body)
if vs_match:
    vs_val = vs_match.group(1)
    mac_disabled = False
    try:
        decoded = base64.b64decode(vs_val)
        if len(decoded) > 0 and decoded[-20:] == b'\x00' * 20:
            mac_disabled = True
    except Exception:
        pass
    findings.append({"type": "viewstate_analysis", "location": "response_body",
                     "indicator": f"ViewState length: {len(vs_val)}",
                     "description": "ViewState MAC " + ("DISABLED - exploitable" if mac_disabled else "appears enabled"),
                     "severity": "critical" if mac_disabled else "info",
                     "vulnerable": mac_disabled})

# PHP serialization markers
php_markers = [
    (r'[Oo]:\d+:"[^"]+"\s*:\s*\d+\s*:', "PHP serialized object detected"),
    (r'a:\d+:{', "PHP serialized array detected"),
]
for pattern, desc in php_markers:
    for cname, cval in cookies.items():
        if re.search(pattern, cval):
            findings.append({"type": "php_deserialization", "location": f"cookie:{cname}",
                             "indicator": pattern, "description": desc,
                             "severity": "high", "vulnerable": True})
    if re.search(pattern, body):
        findings.append({"type": "php_deserialization", "location": "response_body",
                         "indicator": pattern, "description": desc,
                         "severity": "medium", "vulnerable": True})

# Content-Type checks
if "application/x-java-serialized-object" in headers.lower():
    findings.append({"type": "java_deserialization", "location": "content_type_header",
                     "indicator": "application/x-java-serialized-object",
                     "description": "Server accepts Java serialized objects",
                     "severity": "high", "vulnerable": True})

vuln_count = sum(1 for f in findings if f.get("vulnerable"))
output = {"scan_type": "deserialization_check", "target": target, "timestamp": ts,
          "summary": {"total_checks": len(findings), "vulnerable_count": vuln_count},
          "findings": findings}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] Deserialization check complete: {output_file}", file=sys.stderr)
print(f"[*] Potential deserialization points: {vuln_count}", file=sys.stderr)
PYEOF

rm -f "$RESPONSE_FILE" "$HEADERS_FILE" "$COOKIE_FILE"
exit 0
