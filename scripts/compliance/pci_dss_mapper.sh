#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <engagement_id>"
  echo "  engagement_id - Engagement identifier"
  echo ""
  echo "Maps findings to PCI-DSS v4.0 requirements."
  echo "Output: workspace/engagements/<id>/compliance/pci_dss_mapping.json"
  exit 1
}

[ $# -lt 1 ] && usage

ENGAGEMENT_ID="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENGAGEMENT_DIR="$BASE_DIR/workspace/engagements/$ENGAGEMENT_ID"
FINDINGS_FILE="$ENGAGEMENT_DIR/findings.json"
OUTPUT_DIR="$ENGAGEMENT_DIR/compliance"
OUTPUT_FILE="$OUTPUT_DIR/pci_dss_mapping.json"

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

echo "[*] Mapping findings to PCI-DSS v4.0 for engagement: $ENGAGEMENT_ID" >&2

python3 - "$FINDINGS_FILE" "$OUTPUT_FILE" "$ENGAGEMENT_ID" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

findings_file, output_file, eng_id = sys.argv[1], sys.argv[2], sys.argv[3]
with open(findings_file) as f:
    findings = json.load(f)
if isinstance(findings, dict):
    findings = findings.get("findings", [])

REQUIREMENTS = {
    "2.2": {"name": "Change vendor-supplied defaults",
            "types": ["default_creds"], "cwes": [259, 798]},
    "4.1": {"name": "Strong cryptography for transmission",
            "types": ["tls_", "ssl_", "weak_crypto"], "cwes": [327, 328]},
    "6.2": {"name": "Secure development practices",
            "types": ["sqli", "xss", "ssti", "command_injection", "xxe"], "cwes": [79, 89, 94, 917]},
    "6.3": {"name": "Identify and manage vulnerabilities",
            "types": ["outdated_component", "cve_"], "cwes": [1035]},
    "8.2": {"name": "Strong authentication mechanisms",
            "types": ["weak_auth", "brute_force"], "cwes": [287, 307]},
    "8.3": {"name": "Multi-factor authentication",
            "types": ["mfa_missing", "mfa_bypass"], "cwes": [308]},
    "10.2": {"name": "Audit log implementation",
            "types": ["logging_", "audit_"], "cwes": [778]},
    "11.3": {"name": "Penetration testing",
            "types": [], "cwes": [], "meta": True},
}

def match_type(ftype, patterns):
    ftype = ftype.lower()
    for p in patterns:
        if p.endswith("_"):
            if ftype.startswith(p): return True
        elif ftype == p: return True
    return False

results = []
for req_id, req in REQUIREMENTS.items():
    related = []
    if not req.get("meta"):
        for f in findings:
            cwe = f.get("cwe", 0)
            if isinstance(cwe, str):
                cwe = int(cwe.replace("CWE-","").strip()) if cwe.replace("CWE-","").strip().isdigit() else 0
            ftype = f.get("type", "")
            if cwe in req["cwes"] or match_type(ftype, req["types"]):
                related.append({"id": f.get("id",""), "title": f.get("title",""),
                                "type": ftype, "severity": f.get("severity","")})
    is_meta = req.get("meta", False)
    if is_meta:
        status = "pass"
        notes = "This penetration test fulfills Req 11.3"
    elif related:
        high = any(r["severity"] in ("critical","high") for r in related)
        status = "fail" if high else "partial"
        notes = f"{len(related)} finding(s) indicate non-compliance"
    else:
        status = "not_tested"
        notes = "No relevant findings"

    results.append({"requirement": f"Req {req_id}", "name": req["name"],
                     "status": status, "related_findings": related,
                     "finding_count": len(related), "notes": notes})

output = {"framework": "PCI-DSS v4.0", "engagement_id": eng_id,
          "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "total_findings": len(findings), "requirements": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] PCI-DSS mapping complete: {output_file}", file=sys.stderr)
PYEOF

echo "[*] Done." >&2
exit 0
