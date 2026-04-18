#!/usr/bin/env bash
set -euo pipefail

# bounty_analytics.sh - Cross-program bounty and ROI analytics
# Usage: bounty_analytics.sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0")

Aggregates findings across all programs under workspace/programs/*/findings.json

Outputs JSON containing:
  - Bounty totals by vulnerability type
  - ROI per program (findings / hours_invested)
  - Monthly bounty trend
  - Recommendations (most efficient program/vuln type)

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

export BB_WORKSPACE="$WORKSPACE"
export BB_NOW="$NOW"

python3 - <<'PYEOF'
import json, os, sys, glob
from collections import defaultdict
from datetime import datetime, timezone

workspace = os.environ["BB_WORKSPACE"]
now       = os.environ["BB_NOW"]

programs_root = os.path.join(workspace, "programs")

def load_json_safe(path, default=None):
    if default is None:
        default = {}
    if not os.path.isfile(path):
        return default
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default

def parse_bounty(bounty_raw):
    """Return numeric bounty value in dollars."""
    if bounty_raw is None:
        return 0.0
    if isinstance(bounty_raw, (int, float)):
        return float(bounty_raw)
    s = str(bounty_raw).replace("$", "").replace(",", "").strip().lower()
    multipliers = {"k": 1000, "m": 1_000_000}
    for suffix, mult in multipliers.items():
        if s.endswith(suffix):
            try:
                return float(s[:-1]) * mult
            except ValueError:
                pass
    try:
        return float(s)
    except ValueError:
        return 0.0

# Discover all programs
if not os.path.isdir(programs_root):
    print(json.dumps({"status": "ok", "message": "No programs directory found", "generated_at": now}))
    sys.exit(0)

domains = [d for d in os.listdir(programs_root)
           if os.path.isdir(os.path.join(programs_root, d))]

# --- Aggregate ---
bounty_by_type      = defaultdict(float)
findings_by_type    = defaultdict(int)
bounty_by_program   = defaultdict(float)
findings_by_program = defaultdict(int)
hours_by_program    = defaultdict(float)
monthly_trend       = defaultdict(float)  # "YYYY-MM" -> total bounty

all_findings = []

for domain in sorted(domains):
    pdir = os.path.join(programs_root, domain)
    findings_raw = load_json_safe(os.path.join(pdir, "findings.json"), {"findings": []})
    program_raw  = load_json_safe(os.path.join(pdir, "program.json"), {})

    hours_invested = float(program_raw.get("hours_invested", 0))
    hours_by_program[domain] = hours_invested

    for fnd in findings_raw.get("findings", []):
        # Only count accepted findings for bounty
        status = fnd.get("status", "")
        bounty = parse_bounty(fnd.get("bounty", 0))
        ftype  = fnd.get("type", "unknown")

        findings_by_program[domain] += 1
        findings_by_type[ftype]     += 1

        if status == "accepted":
            bounty_by_type[ftype]    += bounty
            bounty_by_program[domain] += bounty

            # Monthly trend
            created_at = fnd.get("created_at", fnd.get("updated_at", ""))
            if created_at and len(created_at) >= 7:
                month_key = created_at[:7]  # "YYYY-MM"
                monthly_trend[month_key] += bounty

        all_findings.append({
            "domain": domain,
            "id": fnd.get("id"),
            "type": ftype,
            "status": status,
            "bounty": bounty,
            "created_at": fnd.get("created_at", "")
        })

# --- ROI per program ---
roi_by_program = {}
for domain in domains:
    total_bounty  = bounty_by_program.get(domain, 0.0)
    total_findings = findings_by_program.get(domain, 0)
    hours = hours_by_program.get(domain, 0)

    roi_by_program[domain] = {
        "domain":        domain,
        "total_bounty":  round(total_bounty, 2),
        "total_findings": total_findings,
        "hours_invested": hours,
        "bounty_per_finding": round(total_bounty / total_findings, 2) if total_findings > 0 else 0,
        "bounty_per_hour":    round(total_bounty / hours, 2) if hours > 0 else None
    }

# Sort programs by total bounty
roi_ranked = sorted(roi_by_program.values(), key=lambda x: x["total_bounty"], reverse=True)

# --- Bounty by type ---
bounty_type_ranked = sorted(
    [{"type": t, "total_bounty": round(v, 2), "finding_count": findings_by_type.get(t, 0)}
     for t, v in bounty_by_type.items()],
    key=lambda x: x["total_bounty"],
    reverse=True
)

# --- Monthly trend ---
monthly_sorted = [
    {"month": k, "total_bounty": round(v, 2)}
    for k, v in sorted(monthly_trend.items())
]

# --- Recommendations ---
recommendations = []
if roi_ranked:
    top_program = roi_ranked[0]
    recommendations.append({
        "category": "most_profitable_program",
        "recommendation": f"最も稼げるプログラム: {top_program['domain']} "
                          f"(累計 ${top_program['total_bounty']:,.0f})"
    })

if bounty_type_ranked:
    top_type = bounty_type_ranked[0]
    recommendations.append({
        "category": "most_profitable_vuln_type",
        "recommendation": f"最も稼げる脆弱性タイプ: {top_type['type']} "
                          f"(累計 ${top_type['total_bounty']:,.0f}, "
                          f"{top_type['finding_count']}件)"
    })

# Best bounty/finding ratio type (min 2 findings)
efficient_types = [(t, bounty_by_type[t] / findings_by_type[t])
                   for t in bounty_by_type
                   if findings_by_type.get(t, 0) >= 2]
if efficient_types:
    best_eff = max(efficient_types, key=lambda x: x[1])
    recommendations.append({
        "category": "most_efficient_vuln_type",
        "recommendation": f"効率最高の脆弱性タイプ: {best_eff[0]} "
                          f"(平均 ${best_eff[1]:,.0f}/件)"
    })

# Programs with declining bounty (last month vs prev month)
if len(monthly_sorted) >= 2:
    last  = monthly_sorted[-1]["total_bounty"]
    prev  = monthly_sorted[-2]["total_bounty"]
    if last < prev * 0.5 and prev > 0:
        recommendations.append({
            "category": "declining_trend",
            "recommendation": f"直近月の報奨金が前月比 {round(last/prev*100, 1)}% に低下。"
                               f"新プログラムへの参入を検討してください。"
        })

output = {
    "generated_at":        now,
    "programs_analyzed":   len(domains),
    "total_findings":      len(all_findings),
    "total_accepted_bounty": round(sum(bounty_by_program.values()), 2),
    "bounty_by_type":      bounty_type_ranked,
    "roi_by_program":      roi_ranked,
    "monthly_trend":       monthly_sorted,
    "recommendations":     recommendations
}

print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
