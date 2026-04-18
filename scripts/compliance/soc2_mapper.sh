#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <engagement_id>"
  echo "  engagement_id - Engagement identifier"
  echo ""
  echo "Maps findings to SOC 2 Trust Services Criteria."
  echo "Output: workspace/engagements/<id>/compliance/soc2_mapping.json"
  exit 1
}

[ $# -lt 1 ] && usage

ENGAGEMENT_ID="$1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENGAGEMENT_DIR="$BASE_DIR/workspace/engagements/$ENGAGEMENT_ID"
FINDINGS_FILE="$ENGAGEMENT_DIR/findings.json"
OUTPUT_DIR="$ENGAGEMENT_DIR/compliance"
OUTPUT_FILE="$OUTPUT_DIR/soc2_mapping.json"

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

echo "[*] Mapping findings to SOC 2 TSC for engagement: $ENGAGEMENT_ID" >&2

python3 - "$FINDINGS_FILE" "$OUTPUT_FILE" "$ENGAGEMENT_ID" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

findings_file, output_file, eng_id = sys.argv[1], sys.argv[2], sys.argv[3]
with open(findings_file) as f:
    findings = json.load(f)
if isinstance(findings, dict):
    findings = findings.get("findings", [])

CRITERIA = {
    "CC6.1": {"name": "Logical and Physical Access Controls - Logical Access",
              "types": ["brute_force","weak_auth","jwt","oauth","saml","session","mfa_"],
              "cwes": [287,307,384]},
    "CC6.3": {"name": "Logical and Physical Access Controls - Role-Based Access",
              "types": ["authorization","idor","csrf","access_control"],
              "cwes": [284,285,352,639]},
    "CC7.1": {"name": "System Operations - Detection and Monitoring",
              "types": ["logging_","audit_","monitoring_"],
              "cwes": [778]},
    "CC7.2": {"name": "System Operations - Incident Detection",
              "types": ["monitoring_","alerting_","ids_"],
              "cwes": []},
    "CC8.1": {"name": "Change Management",
              "types": ["default_creds","security_headers","misconfiguration","cors","outdated_component"],
              "cwes": [16,611,1035]},
}

def match_type(ftype, patterns):
    ftype = ftype.lower()
    for p in patterns:
        if p.endswith("_"):
            if ftype.startswith(p): return True
        elif ftype == p: return True
    return False

results = []
for crit_id, crit in CRITERIA.items():
    related = []
    for f in findings:
        cwe = f.get("cwe", 0)
        if isinstance(cwe, str):
            cwe = int(cwe.replace("CWE-","").strip()) if cwe.replace("CWE-","").strip().isdigit() else 0
        ftype = f.get("type", "")
        if cwe in crit["cwes"] or match_type(ftype, crit["types"]):
            related.append({"id": f.get("id",""), "title": f.get("title",""),
                            "type": ftype, "severity": f.get("severity","")})
    if related:
        high = any(r["severity"] in ("critical","high") for r in related)
        status = "fail" if high else "partial"
    else:
        status = "not_tested"
    results.append({"criteria": crit_id, "name": crit["name"], "status": status,
                     "related_findings": related, "finding_count": len(related),
                     "notes": f"{len(related)} finding(s) mapped" if related else "No findings mapped"})

output = {"framework": "SOC 2 Trust Services Criteria", "engagement_id": eng_id,
          "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "total_findings": len(findings), "criteria": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] SOC 2 mapping complete: {output_file}", file=sys.stderr)
PYEOF

echo "[*] Done." >&2
exit 0
