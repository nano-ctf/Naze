#!/usr/bin/env bash
set -euo pipefail

# retest_manager.sh - Manage remediation verification (retest) workflow
# Usage: retest_manager.sh <action> <engagement_id> [finding_id]
# Actions: list, execute, summary

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <action> <engagement_id> [finding_id]

Actions:
  list      List findings pending retest
  execute   Execute retest for a finding (or all pending)
  summary   Show retest results summary

Arguments:
  engagement_id  Engagement ID (e.g. ENG-001)
  finding_id     Optional finding ID (e.g. FIND-001)

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

ACTION="$1"
ENGAGEMENT_ID="$2"
FINDING_ID="${3:-}"
ENGAGEMENT_DIR="${WORKSPACE}/engagements/${ENGAGEMENT_ID}"
FINDINGS_FILE="${ENGAGEMENT_DIR}/findings.json"

if [[ ! -f "$FINDINGS_FILE" ]]; then
  echo "[retest] ERROR: Findings file not found: $FINDINGS_FILE" >&2
  exit 1
fi

case "$ACTION" in
  list)
    python3 - "$FINDINGS_FILE" <<'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)

pending = [f for f in data.get("findings", [])
           if f.get("remediation_status") == "retest_pending"]

if not pending:
    print("No findings pending retest.")
    sys.exit(0)

print(f"Findings pending retest: {len(pending)}\n")
print(f"{'ID':<12} {'Severity':<10} {'Title':<50} {'Retest Date'}")
print("-" * 90)
for f in pending:
    print(f"{f.get('id',''):<12} {f.get('severity',''):<10} {f.get('title','')[:50]:<50} {f.get('retest_date','N/A')}")
PYEOF
    ;;

  execute)
    python3 - "$FINDINGS_FILE" "$FINDING_ID" "$ENGAGEMENT_DIR" <<'PYEOF'
import json, sys, os, subprocess
from datetime import datetime, timezone

findings_file = sys.argv[1]
target_id = sys.argv[2]
engagement_dir = sys.argv[3]

with open(findings_file) as f:
    data = json.load(f)

findings = data.get("findings", [])
targets = []

if target_id:
    targets = [f for f in findings if f.get("id") == target_id]
    if not targets:
        print(f"[retest] Finding {target_id} not found.", file=sys.stderr)
        sys.exit(1)
else:
    targets = [f for f in findings if f.get("remediation_status") == "retest_pending"]

if not targets:
    print("No findings to retest.")
    sys.exit(0)

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

for finding in targets:
    fid = finding.get("id", "")
    print(f"\n[retest] Retesting {fid}: {finding.get('title', '')}")

    # Create retest evidence directory
    retest_dir = os.path.join(engagement_dir, "evidence", fid, "retest")
    os.makedirs(retest_dir, exist_ok=True)

    # Record retest metadata
    retest_meta = {
        "finding_id": fid,
        "retest_timestamp": now,
        "original_severity": finding.get("severity"),
        "original_type": finding.get("type"),
        "retest_status": "pending"
    }

    # The actual retest would be performed by the agent using the original
    # test methodology. This script sets up the framework.
    retest_meta["retest_status"] = "awaiting_agent"

    meta_file = os.path.join(retest_dir, "retest_meta.json")
    with open(meta_file, 'w') as f:
        json.dump(retest_meta, f, indent=2)

    print(f"[retest] Evidence dir: {retest_dir}")
    print(f"[retest] Ready for agent to execute retest for {fid}")

results = {
    "action": "execute",
    "findings_prepared": len(targets),
    "timestamp": now
}
print(json.dumps(results, indent=2))
PYEOF
    ;;

  summary)
    python3 - "$FINDINGS_FILE" <<'PYEOF'
import json, sys

with open(sys.argv[1]) as f:
    data = json.load(f)

findings = data.get("findings", [])
retested = [f for f in findings if f.get("retest_result") is not None]
pending = [f for f in findings if f.get("remediation_status") == "retest_pending"]
fixed = [f for f in findings if f.get("remediation_status") == "verified_fixed"]
failed = [f for f in retested if f.get("retest_result") == "failed"]
passed = [f for f in retested if f.get("retest_result") == "passed"]

print("Retest Summary")
print("=" * 60)
print(f"Total retested:   {len(retested)}")
print(f"Passed (fixed):   {len(passed)}")
print(f"Failed:           {len(failed)}")
print(f"Still pending:    {len(pending)}")
print(f"Verified fixed:   {len(fixed)}")
print()

if retested:
    print(f"{'ID':<12} {'Severity':<10} {'Result':<10} {'Status'}")
    print("-" * 50)
    for f in retested:
        result = f.get("retest_result", "N/A")
        status = f.get("remediation_status", "")
        icon = "PASS" if result == "passed" else "FAIL"
        print(f"{f.get('id',''):<12} {f.get('severity',''):<10} {icon:<10} {status}")

summary = {
    "total_retested": len(retested),
    "passed": len(passed),
    "failed": len(failed),
    "pending": len(pending),
    "verified_fixed": len(fixed)
}
print()
print(json.dumps(summary))
PYEOF
    ;;

  *)
    echo "[retest] Unknown action: $ACTION" >&2
    usage >&2
    exit 1
    ;;
esac
