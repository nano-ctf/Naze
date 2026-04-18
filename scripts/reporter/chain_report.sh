#!/usr/bin/env bash
set -euo pipefail

# chain_report.sh - Generate attack chain report narrative
# Usage: chain_report.sh <domain> <chain_id>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <chain_id>

Arguments:
  domain    Target domain
  chain_id  Chain ID (e.g. CHAIN-001)

Reads:
  workspace/programs/<domain>/hypotheses/chains.json
  workspace/programs/<domain>/findings.json
  workspace/programs/<domain>/hypotheses/hypotheses.json

Writes:
  workspace/programs/<domain>/reports/<chain_id>_report.md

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

DOMAIN="$1"
CHAIN_ID="$2"

PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"
CHAINS_FILE="${PROGRAM_DIR}/hypotheses/chains.json"
FINDINGS_FILE="${PROGRAM_DIR}/findings.json"
HYPO_FILE="${PROGRAM_DIR}/hypotheses/hypotheses.json"
REPORTS_DIR="${PROGRAM_DIR}/reports"

if [[ ! -f "$CHAINS_FILE" ]]; then
  echo "[ERROR] chains.json not found: $CHAINS_FILE" >&2
  echo "[INFO] Run chain_analyzer.sh first." >&2
  exit 1
fi

mkdir -p "$REPORTS_DIR"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Pass variables via environment to avoid heredoc expansion issues
export BB_CHAINS_FILE="$CHAINS_FILE"
export BB_FINDINGS_FILE="$FINDINGS_FILE"
export BB_HYPO_FILE="$HYPO_FILE"
export BB_REPORTS_DIR="$REPORTS_DIR"
export BB_DOMAIN="$DOMAIN"
export BB_CHAIN_ID="$CHAIN_ID"
export BB_NOW="$NOW"

python3 - <<'PYEOF'
import json, sys, os

chains_file   = os.environ["BB_CHAINS_FILE"]
findings_file = os.environ["BB_FINDINGS_FILE"]
hypo_file     = os.environ["BB_HYPO_FILE"]
reports_dir   = os.environ["BB_REPORTS_DIR"]
domain        = os.environ["BB_DOMAIN"]
chain_id      = os.environ["BB_CHAIN_ID"]
now           = os.environ["BB_NOW"]

# Load chains
with open(chains_file) as f:
    chains_store = json.load(f)

chain = None
for c in chains_store.get("chains", []):
    if c.get("chain_id") == chain_id:
        chain = c
        break

if not chain:
    print(json.dumps({"status": "error", "message": "Chain " + chain_id + " not found"}),
          file=sys.stderr)
    sys.exit(1)

# Load findings
findings_map = {}
if os.path.isfile(findings_file):
    try:
        with open(findings_file) as f:
            fstore = json.load(f)
        for fnd in fstore.get("findings", []):
            findings_map[fnd.get("id", "")] = fnd
    except Exception:
        pass

# Load hypotheses
hypo_map = {}
if os.path.isfile(hypo_file):
    try:
        with open(hypo_file) as f:
            hstore = json.load(f)
        for h in hstore.get("hypotheses", []):
            hypo_map[h.get("id", "")] = h
    except Exception:
        pass

chain_name    = chain.get("name", "Attack Chain")
template      = chain.get("template", "")
steps         = chain.get("steps", [])
combined_risk = chain.get("combined_risk", "high")
impact        = chain.get("impact", "")
sev_upgrade   = chain.get("severity_upgrade", "")
discovered_at = chain.get("discovered_at", now)
chain_status  = chain.get("status", "identified")

# Build step details
step_details = []
for step in steps:
    step_num = step.get("step", 0)
    action   = step.get("action", "")
    hyp_id   = step.get("hypothesis_id")
    find_id  = step.get("finding_id")

    step_details.append({
        "step":       step_num,
        "action":     action,
        "hypothesis": hypo_map.get(hyp_id, {}) if hyp_id else None,
        "finding":    findings_map.get(find_id, {}) if find_id else None
    })

# Build Markdown sections using list concatenation (no f-strings with complex braces)
lines = [
    "# Attack Chain Report: " + chain_name,
    "",
    "**Chain ID:** " + chain_id,
    "**Status:** " + chain_status,
    "**Combined Risk:** " + combined_risk.upper(),
    "**Discovered At:** " + discovered_at,
    "**Domain:** " + domain,
    "",
    "---",
    "",
    "## Executive Summary",
    "",
    ("This report documents a multi-step attack chain identified against **" + domain + "**. "
     "Individual vulnerabilities in this chain may appear to have limited impact, "
     "but when chained together they enable significantly higher-impact exploitation."),
    "",
    "**" + sev_upgrade + "**",
    "",
    "---",
    "",
    "## Chain Overview",
    "",
    "| Field | Value |",
    "|-------|-------|",
    "| Chain ID | " + chain_id + " |",
    "| Chain Name | " + chain_name + " |",
    "| Number of Steps | " + str(len(steps)) + " |",
    "| Combined Risk | " + combined_risk.upper() + " |",
    "| Template | " + template + " |",
    "",
    "---",
    "",
    "## Impact",
    "",
    impact,
    "",
    "---",
    "",
    "## Attack Steps",
    "",
]

for sd in step_details:
    lines.append("### Step " + str(sd["step"]) + ": " + sd["action"])
    lines.append("")
    if sd["hypothesis"]:
        h = sd["hypothesis"]
        lines.append("- **Hypothesis:** " + h.get("id", "") + " — " + h.get("title", ""))
        lines.append("- **Type:** `" + h.get("type", "") + "`")
        lines.append("- **Confidence:** " + str(h.get("confidence", "N/A")))
        lines.append("- **Host:** `" + h.get("host", h.get("endpoint", "N/A")) + "`")
        desc = h.get("description", h.get("rationale", ""))
        if desc:
            lines.append("")
            lines.append("  > " + desc)
    if sd["finding"]:
        fnd = sd["finding"]
        lines.append("- **Finding:** " + fnd.get("id", "") + " — " + fnd.get("title", ""))
        lines.append("- **Severity:** " + fnd.get("severity", "N/A"))
        lines.append("- **Status:** " + fnd.get("status", "N/A"))
        ep = fnd.get("endpoint", "")
        if ep:
            lines.append("- **Endpoint:** `" + ep + "`")
    lines.append("")

# Narrative
lines += [
    "---",
    "",
    "## Chain Narrative",
    "",
    "An attacker targeting **" + domain + "** could execute the following sequence:",
    "",
]
for i, sd in enumerate(step_details):
    lines.append(str(i + 1) + ". **" + sd["action"] + "**")

impact_summary = impact.split(".")[0] if impact else "significant unauthorized access"
lines += [
    "",
    ("By executing these steps in sequence, an attacker can achieve "
     "**" + impact_summary + "**."),
    "",
    "---",
    "",
    "## Individual Finding Summary",
    "",
    "| Step | Hypothesis/Finding | Type | Severity |",
    "|------|-------------------|------|----------|",
]
for sd in step_details:
    if sd["hypothesis"]:
        ref      = sd["hypothesis"].get("id", "") + " " + sd["hypothesis"].get("title", "")
        ref_type = sd["hypothesis"].get("type", "")
        ref_sev  = sd["hypothesis"].get("severity", "N/A")
    elif sd["finding"]:
        ref      = sd["finding"].get("id", "") + " " + sd["finding"].get("title", "")
        ref_type = sd["finding"].get("type", "")
        ref_sev  = sd["finding"].get("severity", "N/A")
    else:
        ref      = sd["action"][:50]
        ref_type = "N/A"
        ref_sev  = "N/A"
    lines.append("| " + str(sd["step"]) + " | " + ref + " | " + ref_type + " | " + ref_sev + " |")

lines += [
    "",
    "---",
    "",
    "## Remediation Priority",
    "",
    ("Given the chained impact, this should be treated as **" + combined_risk.upper() + "** severity "
     "even if individual components are rated lower. All steps in the chain should be "
     "remediated to prevent exploitation."),
    "",
    "---",
    "",
    "## References",
    "",
    "- Generated by bb-hunter chain_report.sh",
    "- Report generated at: " + now,
]

report_content = "\n".join(lines) + "\n"

output_file = os.path.join(reports_dir, chain_id + "_report.md")
with open(output_file, "w") as f:
    f.write(report_content)

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "chain_id": chain_id,
    "chain_name": chain_name,
    "steps": len(steps),
    "report_file": output_file,
    "generated_at": now
}, indent=2))
PYEOF
