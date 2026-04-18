#!/usr/bin/env bash
set -euo pipefail

# chain_analyzer.sh - Automated attack chain construction
# Usage: chain_analyzer.sh <domain>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"
CHAIN_TEMPLATES="${WORKSPACE}/../references/chain_templates"
CHAIN_TEMPLATES="$(realpath -m "$CHAIN_TEMPLATES")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain>

Arguments:
  domain    Target domain whose hypotheses to analyze

Reads:
  workspace/programs/<domain>/hypotheses/hypotheses.json

Writes:
  workspace/programs/<domain>/hypotheses/chains.json

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing required argument: domain" >&2
  usage >&2
  exit 1
fi

DOMAIN="$1"
HYPO_FILE="${WORKSPACE}/programs/${DOMAIN}/hypotheses/hypotheses.json"
CHAINS_FILE="${WORKSPACE}/programs/${DOMAIN}/hypotheses/chains.json"

if [[ ! -f "$HYPO_FILE" ]]; then
  echo "[ERROR] hypotheses.json not found: $HYPO_FILE" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, sys, os, re

hypo_file  = "${HYPO_FILE}"
chains_file = "${CHAINS_FILE}"
now = "${NOW}"
domain = "${DOMAIN}"

with open(hypo_file) as f:
    store = json.load(f)

hypotheses = store.get("hypotheses", [])

# Extract summary for each hypothesis
summaries = []
for h in hypotheses:
    summaries.append({
        "id":         h.get("id", ""),
        "title":      h.get("title", ""),
        "type":       h.get("type", ""),
        "confidence": h.get("confidence", 0.0),
        "host":       h.get("host", h.get("endpoint", "")),
        "status":     h.get("status", "pending"),
        "severity":   h.get("severity", "medium"),
    })

# Helper: get hypotheses matching one or more types
def by_type(*types):
    return [s for s in summaries if s["type"] in types]

chains = []
chain_num = 1

def make_chain(chain_id, name, template, steps, risk, impact, severity_upgrade):
    return {
        "chain_id":        chain_id,
        "name":            name,
        "template":        template,
        "steps":           steps,
        "combined_risk":   risk,
        "impact":          impact,
        "severity_upgrade": severity_upgrade,
        "discovered_at":   now,
        "status":          "identified"
    }

# ----------------------------------------------------------------
# Pattern 1: Info Leak / IDOR + Password Reset -> ATO
# ----------------------------------------------------------------
info_leak_hyps = by_type("idor", "info_leak", "orm_leak")
pwd_reset_hyps = by_type("business_logic")  # password reset logic bugs
if info_leak_hyps and pwd_reset_hyps:
    chain_id = f"CHAIN-{chain_num:03d}"
    chain_num += 1
    steps = []
    for h in info_leak_hyps[:2]:
        steps.append({"step": len(steps)+1, "hypothesis_id": h["id"],
                       "action": f"Leak user PII / token via {h['type']}: {h['title']}"})
    for h in pwd_reset_hyps[:1]:
        steps.append({"step": len(steps)+1, "hypothesis_id": h["id"],
                       "action": f"Abuse password reset flaw to take over account: {h['title']}"})
    chains.append(make_chain(
        chain_id, "Information Leak -> Account Takeover",
        "info_leak_to_ato.md", steps,
        "critical", "Full account takeover using leaked user data",
        "P3/P2 individual findings -> P1 combined"
    ))

# ----------------------------------------------------------------
# Pattern 2: SSRF + Internal Service -> RCE
# ----------------------------------------------------------------
ssrf_hyps = by_type("ssrf")
if ssrf_hyps:
    chain_id = f"CHAIN-{chain_num:03d}"
    chain_num += 1
    steps = []
    for h in ssrf_hyps[:2]:
        steps.append({"step": len(steps)+1, "hypothesis_id": h["id"],
                       "action": f"SSRF to pivot to internal services: {h['title']}"})
    steps.append({"step": len(steps)+1, "hypothesis_id": None,
                  "action": "Access internal metadata/admin APIs to gain code execution"})
    chains.append(make_chain(
        chain_id, "SSRF -> Internal Service Access -> RCE",
        "ssrf_to_rce.md", steps,
        "critical", "Remote code execution via SSRF pivoting to internal services",
        "P3 SSRF -> P1 RCE when internal services confirmed accessible"
    ))

# ----------------------------------------------------------------
# Pattern 3: XSS + CSRF Bypass -> ATO
# ----------------------------------------------------------------
xss_hyps = by_type("xss", "xs_leak")
csrf_hyps = by_type("business_logic", "oauth", "jwt")
if xss_hyps and csrf_hyps:
    chain_id = f"CHAIN-{chain_num:03d}"
    chain_num += 1
    steps = []
    for h in xss_hyps[:1]:
        steps.append({"step": 1, "hypothesis_id": h["id"],
                       "action": f"Deliver XSS payload to victim browser: {h['title']}"})
    for h in csrf_hyps[:1]:
        steps.append({"step": 2, "hypothesis_id": h["id"],
                       "action": f"Use XSS context to bypass CSRF protection: {h['title']}"})
    steps.append({"step": 3, "hypothesis_id": None,
                  "action": "Perform privileged action as victim (email/password change)"})
    chains.append(make_chain(
        chain_id, "XSS + CSRF Bypass -> Account Takeover",
        "xss_to_ato.md", steps,
        "high", "Account takeover via XSS-assisted CSRF bypass",
        "P3 XSS + P4 CSRF -> P1/P2 combined ATO"
    ))

# ----------------------------------------------------------------
# Pattern 4: IDOR + Mass Enumeration -> Data Breach
# ----------------------------------------------------------------
idor_hyps = by_type("idor")
if idor_hyps:
    chain_id = f"CHAIN-{chain_num:03d}"
    chain_num += 1
    steps = []
    for h in idor_hyps[:2]:
        steps.append({"step": len(steps)+1, "hypothesis_id": h["id"],
                       "action": f"Access other users' data via IDOR: {h['title']}"})
    steps.append({"step": len(steps)+1, "hypothesis_id": None,
                  "action": "Automate sequential ID enumeration to exfiltrate all user records"})
    chains.append(make_chain(
        chain_id, "IDOR + Mass Enumeration -> Data Breach",
        "idor_to_data_breach.md", steps,
        "critical", "Mass data breach via automated IDOR exploitation",
        "P3 IDOR -> P1 mass data breach (regulatory impact)"
    ))

# ----------------------------------------------------------------
# Pattern 5: Race Condition + Financial Operation -> Monetary Damage
# ----------------------------------------------------------------
race_hyps = by_type("race_condition")
if race_hyps:
    chain_id = f"CHAIN-{chain_num:03d}"
    chain_num += 1
    steps = []
    for h in race_hyps[:2]:
        steps.append({"step": len(steps)+1, "hypothesis_id": h["id"],
                       "action": f"Trigger race condition on financial endpoint: {h['title']}"})
    steps.append({"step": len(steps)+1, "hypothesis_id": None,
                  "action": "Exploit TOCTOU to duplicate credits / bypass balance check"})
    chains.append(make_chain(
        chain_id, "Race Condition + Financial Operation -> Monetary Damage",
        "race_to_financial.md", steps,
        "critical", "Direct financial loss through race condition exploitation",
        "P3 race condition -> P1 when financial impact confirmed"
    ))

# Build output
output = {
    "domain":       domain,
    "generated_at": now,
    "hypothesis_count": len(summaries),
    "chain_count":  len(chains),
    "chains":       chains
}

with open(chains_file, "w") as f:
    json.dump(output, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "chains_file": chains_file,
    "hypothesis_count": len(summaries),
    "chain_count": len(chains),
    "chains": [{"chain_id": c["chain_id"], "name": c["name"]} for c in chains]
}, indent=2))
PYEOF
