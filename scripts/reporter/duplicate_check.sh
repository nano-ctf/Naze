#!/usr/bin/env bash
set -euo pipefail

# duplicate_check.sh - Duplicate report risk assessment
# Usage: duplicate_check.sh <type> <endpoint> [domain]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <type> <endpoint> [domain]

Arguments:
  type      Vulnerability type (e.g. idor, xss, ssrf, sqli)
  endpoint  Affected endpoint URL or path
  domain    (optional) Check own program's past findings for similarity

Output: JSON with duplicate_risk (low|medium|high), similar_reports,
        and recommendation (submit|review|skip)

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  echo "[ERROR] Missing required arguments." >&2
  usage >&2
  exit 1
fi

VULN_TYPE="$1"
ENDPOINT="$2"
DOMAIN="${3:-}"

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, sys, os, re
from difflib import SequenceMatcher

vuln_type = "${VULN_TYPE}"
endpoint  = "${ENDPOINT}"
domain    = "${DOMAIN}"
workspace = "${WORKSPACE}"
now       = "${NOW}"

def similarity(a, b):
    """Return similarity ratio between two strings (0-1)."""
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()

def normalise_endpoint(ep):
    """Strip query params and fragment, normalise IDs to placeholders."""
    ep = re.sub(r'\?.*$', '', ep)
    ep = re.sub(r'#.*$',  '', ep)
    ep = re.sub(r'/\d+',  '/{id}', ep)
    ep = re.sub(r'=[^&]*', '={val}', ep)
    return ep.rstrip('/')

norm_ep = normalise_endpoint(endpoint)

# -----------------------------------------------------------------------
# Simulated public report database
# Keyed by type -> list of {title, endpoint_pattern, program, url}
# In production, this would query HackerOne Hacktivity / Bugcrowd Crowdstream
# -----------------------------------------------------------------------
PUBLIC_REPORTS_DB = {
    "idor": [
        {"title": "IDOR in user profile API allows reading other users' PII",
         "endpoint_pattern": "/api/users/{id}", "program": "generic", "url": "https://hackerone.com/reports/XXXXXX"},
        {"title": "Insecure direct object reference in /account/settings",
         "endpoint_pattern": "/account/settings", "program": "generic", "url": ""},
        {"title": "IDOR via order ID exposes other customers' order details",
         "endpoint_pattern": "/orders/{id}", "program": "generic", "url": ""},
    ],
    "xss": [
        {"title": "Reflected XSS in search parameter",
         "endpoint_pattern": "/search", "program": "generic", "url": ""},
        {"title": "Stored XSS in user profile bio field",
         "endpoint_pattern": "/profile", "program": "generic", "url": ""},
        {"title": "DOM-based XSS via URL fragment",
         "endpoint_pattern": "/", "program": "generic", "url": ""},
    ],
    "ssrf": [
        {"title": "SSRF via image URL import feature",
         "endpoint_pattern": "/import", "program": "generic", "url": ""},
        {"title": "Blind SSRF in webhook URL validation",
         "endpoint_pattern": "/webhooks", "program": "generic", "url": ""},
        {"title": "SSRF in PDF generation endpoint allows internal network access",
         "endpoint_pattern": "/export/pdf", "program": "generic", "url": ""},
    ],
    "sqli": [
        {"title": "SQL injection in search endpoint",
         "endpoint_pattern": "/search", "program": "generic", "url": ""},
        {"title": "Blind SQLi in login form",
         "endpoint_pattern": "/login", "program": "generic", "url": ""},
    ],
    "oauth": [
        {"title": "OAuth state parameter not validated — CSRF on login flow",
         "endpoint_pattern": "/oauth/callback", "program": "generic", "url": ""},
        {"title": "Open redirect in OAuth redirect_uri allows token theft",
         "endpoint_pattern": "/oauth/authorize", "program": "generic", "url": ""},
    ],
    "ssti": [
        {"title": "Server-side template injection in email template editor",
         "endpoint_pattern": "/templates", "program": "generic", "url": ""},
    ],
    "race_condition": [
        {"title": "Race condition in coupon redemption allows multiple uses",
         "endpoint_pattern": "/redeem", "program": "generic", "url": ""},
        {"title": "TOCTOU race condition in balance transfer endpoint",
         "endpoint_pattern": "/transfer", "program": "generic", "url": ""},
    ],
}

# Check public DB
public_similar = []
for report in PUBLIC_REPORTS_DB.get(vuln_type, []):
    pattern_sim = similarity(normalise_endpoint(report["endpoint_pattern"]), norm_ep)
    if pattern_sim > 0.4:
        public_similar.append({
            "source": "public_hacktivity",
            "title": report["title"],
            "endpoint_pattern": report["endpoint_pattern"],
            "similarity": round(pattern_sim, 3),
            "url": report.get("url", "")
        })

# Check own program's past findings
own_similar = []
if domain:
    findings_file = os.path.join(workspace, "programs", domain, "findings.json")
    if os.path.isfile(findings_file):
        try:
            with open(findings_file) as f:
                fstore = json.load(f)
            for fnd in fstore.get("findings", []):
                if fnd.get("type", "") == vuln_type:
                    existing_ep   = normalise_endpoint(fnd.get("endpoint", ""))
                    ep_sim        = similarity(existing_ep, norm_ep)
                    title_sim     = similarity(fnd.get("title", ""), f"{vuln_type} {endpoint}")
                    combined_sim  = max(ep_sim, title_sim * 0.7)
                    if combined_sim > 0.5:
                        own_similar.append({
                            "source": "own_findings",
                            "finding_id": fnd.get("id"),
                            "title": fnd.get("title"),
                            "endpoint": fnd.get("endpoint"),
                            "status": fnd.get("status"),
                            "similarity": round(combined_sim, 3)
                        })
        except Exception as e:
            print(f"[WARN] Could not read own findings: {e}", file=sys.stderr)

all_similar = public_similar + own_similar
all_similar.sort(key=lambda x: x["similarity"], reverse=True)

# Determine duplicate risk
max_sim = max((s["similarity"] for s in all_similar), default=0.0)
own_dups = [s for s in own_similar if s["status"] in ("accepted", "reported", "verified")]

if own_dups or max_sim > 0.85:
    duplicate_risk = "high"
    recommendation = "skip"
    reason = "Very similar finding already exists in own program or public hacktivity"
elif max_sim > 0.6 or len(all_similar) >= 3:
    duplicate_risk = "medium"
    recommendation = "review"
    reason = "Similar findings exist; verify your specific endpoint/context is distinct before submitting"
else:
    duplicate_risk = "low"
    recommendation = "submit"
    reason = "No highly similar public reports found; proceed with submission"

print(json.dumps({
    "status": "ok",
    "type": vuln_type,
    "endpoint": endpoint,
    "normalised_endpoint": norm_ep,
    "duplicate_risk": duplicate_risk,
    "recommendation": recommendation,
    "reason": reason,
    "similar_reports": all_similar[:10],
    "checked_at": now
}, indent=2))
PYEOF
