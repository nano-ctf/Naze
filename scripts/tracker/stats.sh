#!/usr/bin/env bash
set -euo pipefail

# stats.sh - Statistics dashboard for one or all programs
# Usage: stats.sh [domain]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") [domain]

Arguments:
  domain    (optional) Target domain. If omitted, aggregates all programs.

Output: JSON dashboard including program info, asset counts,
        finding counts (by status), hypothesis counts, recent activity.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

DOMAIN="${1:-}"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, os, sys, glob
from collections import Counter
from datetime import datetime, timezone

workspace = "${WORKSPACE}"
domain_filter = "${DOMAIN}"
now = "${NOW}"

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

def program_stats(domain):
    pdir = os.path.join(programs_root, domain)

    program  = load_json_safe(os.path.join(pdir, "program.json"))
    assets   = load_json_safe(os.path.join(pdir, "assets.json"), {"hosts": [], "endpoints": []})
    findings = load_json_safe(os.path.join(pdir, "findings.json"), {"findings": []})
    hypo_raw = load_json_safe(os.path.join(pdir, "hypotheses", "hypotheses.json"), {"hypotheses": []})

    flist = findings.get("findings", [])
    hlist = hypo_raw.get("hypotheses", [])

    f_status   = Counter(f.get("status", "unknown") for f in flist)
    f_severity = Counter(f.get("severity", "unknown") for f in flist)
    h_status   = Counter(h.get("status", "unknown") for h in hlist)

    # Recent activity: last 5 findings by updated_at
    sorted_findings = sorted(
        flist,
        key=lambda x: x.get("updated_at", x.get("created_at", "")),
        reverse=True
    )
    recent_activity = [
        {"id": f.get("id"), "title": f.get("title"), "status": f.get("status"),
         "updated_at": f.get("updated_at", f.get("created_at", ""))}
        for f in sorted_findings[:5]
    ]

    return {
        "domain":          domain,
        "program":         program,
        "assets": {
            "hosts":        len(assets.get("hosts", [])),
            "endpoints":    len(assets.get("endpoints", [])),
            "technologies": len(assets.get("technologies", [])),
            "updated_at":   assets.get("updated_at", "")
        },
        "findings": {
            "total":      len(flist),
            "by_status":  dict(f_status),
            "by_severity":dict(f_severity)
        },
        "hypotheses": {
            "total":     len(hlist),
            "by_status": dict(h_status)
        },
        "recent_activity": recent_activity
    }

# Determine which domains to process
if domain_filter:
    pdir = os.path.join(programs_root, domain_filter)
    if not os.path.isdir(pdir):
        print(json.dumps({"status": "error",
            "message": f"Program not found: {domain_filter}"}), file=sys.stderr)
        sys.exit(1)
    domains = [domain_filter]
else:
    if os.path.isdir(programs_root):
        domains = [d for d in os.listdir(programs_root)
                   if os.path.isdir(os.path.join(programs_root, d))]
    else:
        domains = []

if not domains:
    print(json.dumps({"status": "ok", "generated_at": now, "programs": [],
                      "message": "No programs found"}), indent=2)
    sys.exit(0)

stats_list = [program_stats(d) for d in sorted(domains)]

# Aggregate totals when multiple programs
if len(stats_list) > 1:
    total_findings   = sum(s["findings"]["total"]   for s in stats_list)
    total_hypotheses = sum(s["hypotheses"]["total"]  for s in stats_list)
    total_hosts      = sum(s["assets"]["hosts"]      for s in stats_list)
    total_endpoints  = sum(s["assets"]["endpoints"]  for s in stats_list)
    aggregate = {
        "program_count":    len(stats_list),
        "total_hosts":      total_hosts,
        "total_endpoints":  total_endpoints,
        "total_findings":   total_findings,
        "total_hypotheses": total_hypotheses
    }
else:
    aggregate = None

output = {
    "generated_at": now,
    "programs": stats_list if len(stats_list) > 1 else stats_list[0]
}
if aggregate:
    output["aggregate"] = aggregate

print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
