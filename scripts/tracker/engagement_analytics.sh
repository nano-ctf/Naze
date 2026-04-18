#!/usr/bin/env bash
set -euo pipefail

# engagement_analytics.sh - Engagement-level analytics and metrics
# Usage: engagement_analytics.sh <engagement_id>
# Replaces bounty_analytics.sh with pentest-relevant metrics

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <engagement_id>

Generates analytics for a pentest engagement:
  - Findings by severity distribution
  - Risk score trends
  - Remediation status tracking
  - Test coverage metrics
  - Time-to-find by vulnerability type

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 1
fi

ENGAGEMENT_ID="$1"
ENGAGEMENT_DIR="${WORKSPACE}/engagements/${ENGAGEMENT_ID}"
FINDINGS_FILE="${ENGAGEMENT_DIR}/findings.json"
ENGAGEMENT_FILE="${ENGAGEMENT_DIR}/engagement.json"

if [[ ! -f "$FINDINGS_FILE" ]]; then
  echo "[analytics] ERROR: Findings file not found: $FINDINGS_FILE" >&2
  exit 1
fi

python3 - "$FINDINGS_FILE" "$ENGAGEMENT_FILE" "$ENGAGEMENT_DIR" <<'PYEOF'
import json
import sys
import os
from datetime import datetime, timezone
from collections import Counter

findings_file = sys.argv[1]
engagement_file = sys.argv[2]
engagement_dir = sys.argv[3]

with open(findings_file) as f:
    findings_data = json.load(f)

engagement = {}
if os.path.isfile(engagement_file):
    with open(engagement_file) as f:
        engagement = json.load(f)

findings = findings_data.get("findings", [])
now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# 1. Severity distribution
severity_dist = Counter(f.get("severity", "unknown") for f in findings)

# 2. Remediation status
remediation_dist = Counter(f.get("remediation_status", "open") for f in findings)

# 3. Findings by type
type_dist = Counter(f.get("type", "unknown") for f in findings)

# 4. CVSS score statistics
cvss_scores = [f.get("cvss", {}).get("score", 0) for f in findings if isinstance(f.get("cvss"), dict)]
avg_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else 0
max_cvss = max(cvss_scores) if cvss_scores else 0

# 5. Remediation priority distribution
priority_dist = Counter(f.get("remediation_priority", "unset") for f in findings)

# 6. Overall risk score (weighted severity)
risk_weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}
total_risk = sum(risk_weights.get(f.get("severity", ""), 0) for f in findings)

# 7. Engagement timeline
start_date = engagement.get("start_date", "")
end_date = engagement.get("end_date", "")
engagement_type = engagement.get("engagement_type", "unknown")

# 8. Retest metrics
retested = [f for f in findings if f.get("retest_result") is not None]
retest_passed = sum(1 for f in retested if f.get("retest_result") == "passed")
retest_failed = sum(1 for f in retested if f.get("retest_result") == "failed")

analytics = {
    "engagement_id": engagement.get("id", ""),
    "engagement_type": engagement_type,
    "generated_at": now,
    "summary": {
        "total_findings": len(findings),
        "total_risk_score": total_risk,
        "avg_cvss": round(avg_cvss, 1),
        "max_cvss": max_cvss,
    },
    "severity_distribution": dict(severity_dist),
    "remediation_status": dict(remediation_dist),
    "remediation_priority": dict(priority_dist),
    "findings_by_type": dict(type_dist.most_common(15)),
    "retest_metrics": {
        "total_retested": len(retested),
        "passed": retest_passed,
        "failed": retest_failed,
        "pending": remediation_dist.get("retest_pending", 0)
    },
    "timeline": {
        "start_date": start_date,
        "end_date": end_date,
    }
}

# Save analytics
analytics_file = os.path.join(engagement_dir, "analytics.json")
with open(analytics_file, 'w') as f:
    json.dump(analytics, f, indent=2, ensure_ascii=False)

# Print summary
print("=" * 60)
print(f"Engagement Analytics: {analytics['engagement_id']}")
print(f"Type: {engagement_type}")
print("=" * 60)
print(f"\nTotal Findings: {len(findings)}  |  Risk Score: {total_risk}")
print(f"Avg CVSS: {avg_cvss:.1f}  |  Max CVSS: {max_cvss}")
print(f"\nSeverity Distribution:")
for sev in ["critical", "high", "medium", "low", "info"]:
    count = severity_dist.get(sev, 0)
    bar = "#" * count
    print(f"  {sev:<10} {count:>3}  {bar}")

print(f"\nRemediation Status:")
for status, count in sorted(remediation_dist.items()):
    print(f"  {status:<25} {count:>3}")

if retested:
    print(f"\nRetest: {retest_passed} passed, {retest_failed} failed, "
          f"{remediation_dist.get('retest_pending', 0)} pending")

print(f"\nAnalytics saved to: {analytics_file}")
print(json.dumps(analytics, indent=2))
PYEOF
