#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <engagement_id>"
  echo "  engagement_id - Engagement identifier"
  echo ""
  echo "Maps findings to OWASP Top 10 2021 categories."
  echo "Reads:  workspace/engagements/<id>/findings.json"
  echo "Output: workspace/engagements/<id>/compliance/owasp_mapping.json"
  exit 1
}

[ $# -lt 1 ] && usage

ENGAGEMENT_ID="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENGAGEMENT_DIR="$BASE_DIR/workspace/engagements/$ENGAGEMENT_ID"
FINDINGS_FILE="$ENGAGEMENT_DIR/findings.json"
OUTPUT_DIR="$ENGAGEMENT_DIR/compliance"
OUTPUT_FILE="$OUTPUT_DIR/owasp_mapping.json"

for tool in python3 jq; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [ ! -f "$FINDINGS_FILE" ]; then
  echo "[ERROR] Findings file not found: $FINDINGS_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

echo "[*] Mapping findings to OWASP Top 10 2021 for engagement: $ENGAGEMENT_ID" >&2

python3 - "$FINDINGS_FILE" "$OUTPUT_FILE" <<'PYEOF'
import json, sys, os
from datetime import datetime, timezone

findings_file, output_file = sys.argv[1], sys.argv[2]
with open(findings_file) as f:
    findings = json.load(f)
if isinstance(findings, dict):
    findings = findings.get("findings", [])

OWASP = {
    "A01": {"name": "Broken Access Control",
            "cwes": [200,284,285,352,639],
            "types": ["idor","csrf","authorization"]},
    "A02": {"name": "Cryptographic Failures",
            "cwes": [259,327,328],
            "types": ["weak_crypto","tls_"]},
    "A03": {"name": "Injection",
            "cwes": [79,89,94,917],
            "types": ["sqli","xss","ssti","xxe","command_injection"]},
    "A04": {"name": "Insecure Design",
            "cwes": [209,256],
            "types": ["race_condition","business_logic"]},
    "A05": {"name": "Security Misconfiguration",
            "cwes": [16,611],
            "types": ["cors","security_headers","default_creds"]},
    "A06": {"name": "Vulnerable Components",
            "cwes": [1035],
            "types": ["outdated_component","cve_"]},
    "A07": {"name": "Authentication Failures",
            "cwes": [287,384],
            "types": ["jwt","oauth","saml","session","brute_force"]},
    "A08": {"name": "Data Integrity Failures",
            "cwes": [502],
            "types": ["deserialization","ci_cd"]},
    "A09": {"name": "Security Logging and Monitoring Failures",
            "cwes": [778],
            "types": ["logging_"]},
    "A10": {"name": "Server-Side Request Forgery",
            "cwes": [918],
            "types": ["ssrf"]},
}

def match_type(ftype, patterns):
    ftype = ftype.lower()
    for p in patterns:
        if p.endswith("_"):
            if ftype.startswith(p): return True
        elif ftype == p: return True
    return False

results = []
for cat_id, cat in OWASP.items():
    related = []
    for f in findings:
        cwe = f.get("cwe", 0)
        if isinstance(cwe, str):
            cwe = int(cwe.replace("CWE-","").strip()) if cwe.replace("CWE-","").strip().isdigit() else 0
        ftype = f.get("type", "")
        if cwe in cat["cwes"] or match_type(ftype, cat["types"]):
            related.append({"id": f.get("id",""), "title": f.get("title",""),
                            "type": ftype, "severity": f.get("severity","")})
    if related:
        high = any(r["severity"] in ("critical","high") for r in related)
        status = "fail" if high else "partial"
    else:
        status = "not_tested"
    results.append({"category": f"{cat_id} {cat['name']}", "status": status,
                     "related_findings": related, "finding_count": len(related),
                     "notes": f"{len(related)} finding(s) mapped" if related else "No findings mapped"})

output = {"framework": "OWASP Top 10 2021", "engagement_id": sys.argv[1].split("/")[-1] if "/" in sys.argv[1] else os.path.basename(os.path.dirname(os.path.dirname(output_file))),
          "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "total_findings": len(findings), "categories": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] OWASP mapping complete: {output_file}", file=sys.stderr)
PYEOF

echo "[*] Done." >&2
exit 0
