#!/usr/bin/env bash
set -euo pipefail

# generate_report.sh - Convert a finding into a platform-specific report
# Usage: generate_report.sh <domain> <finding_id> [platform]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <finding_id> [platform]

Arguments:
  domain       Target domain
  finding_id   Finding ID (e.g. FIND-001)
  platform     hackerone | bugcrowd  (default: hackerone)

Reads:
  workspace/programs/<domain>/findings.json
  workspace/programs/<domain>/hypotheses/hypotheses.json  (optional)

Writes:
  workspace/programs/<domain>/reports/<finding_id>_report.md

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
FIND_ID="$2"
PLATFORM="${3:-hackerone}"

PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"
FINDINGS_FILE="${PROGRAM_DIR}/findings.json"
HYPO_FILE="${PROGRAM_DIR}/hypotheses/hypotheses.json"
REPORTS_DIR="${PROGRAM_DIR}/reports"

if [[ ! -f "$FINDINGS_FILE" ]]; then
  echo "[ERROR] findings.json not found: $FINDINGS_FILE" >&2
  exit 1
fi

mkdir -p "$REPORTS_DIR"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Pass all variables as environment variables to avoid heredoc expansion issues
export BB_FINDINGS_FILE="$FINDINGS_FILE"
export BB_HYPO_FILE="$HYPO_FILE"
export BB_REPORTS_DIR="$REPORTS_DIR"
export BB_DOMAIN="$DOMAIN"
export BB_FIND_ID="$FIND_ID"
export BB_PLATFORM="$PLATFORM"
export BB_NOW="$NOW"

python3 - <<'PYEOF'
import json, sys, os

findings_file = os.environ["BB_FINDINGS_FILE"]
hypo_file     = os.environ["BB_HYPO_FILE"]
reports_dir   = os.environ["BB_REPORTS_DIR"]
domain        = os.environ["BB_DOMAIN"]
find_id       = os.environ["BB_FIND_ID"]
platform      = os.environ["BB_PLATFORM"]
now           = os.environ["BB_NOW"]

# Load finding
with open(findings_file) as f:
    store = json.load(f)

finding = None
for fnd in store.get("findings", []):
    if fnd.get("id") == find_id:
        finding = fnd
        break

if not finding:
    print(json.dumps({"status": "error", "message": f"Finding {find_id} not found"}),
          file=sys.stderr)
    sys.exit(1)

# Load related hypothesis
hypothesis = None
hyp_id = finding.get("hypothesis_id")
if hyp_id and os.path.isfile(hypo_file):
    try:
        with open(hypo_file) as f:
            hypo_store = json.load(f)
        for h in hypo_store.get("hypotheses", []):
            if h.get("id") == hyp_id:
                hypothesis = h
                break
    except Exception:
        pass

ftype       = finding.get("type", "")
severity    = finding.get("severity", "medium").upper()
title       = finding.get("title", "Untitled")
endpoint    = finding.get("endpoint", "")
description = finding.get("description", "")
poc         = finding.get("poc", "")
impact      = finding.get("impact", "")
cwe         = finding.get("cwe", "")
cvss        = finding.get("cvss", "")
remediation = finding.get("remediation", "")

hyp_context = ""
if hypothesis:
    hyp_context = (
        "**Hypothesis:** " + hypothesis.get("id", "") + " - " + hypothesis.get("title", "") + "\n"
        "**Confidence at discovery:** " + str(hypothesis.get("confidence", "N/A")) + "\n"
        "**Attack rationale:** " + hypothesis.get("rationale", hypothesis.get("description", ""))
    )

poc_fallback        = "1. [Describe step-by-step reproduction here]\n2. Observe the vulnerability"
impact_fallback     = ("This " + severity.lower() + " severity vulnerability in `" +
                       endpoint + "` allows an attacker to [describe impact].")
poc_code_fallback   = "# Add PoC curl command or request/response here"
remediation_fallback = (
    "- Implement proper input validation and output encoding\n"
    "- Apply the principle of least privilege\n"
    "- Review authentication and authorization logic"
)

cwe_line  = ("**CWE:** " + cwe)  if cwe  else ""
cvss_line = ("**CVSS Score:** " + cvss) if cvss else ""

# -----------------------------------------------------------------------
# HackerOne Markdown template
# -----------------------------------------------------------------------
if platform == "hackerone":
    lines = [
        "# " + title,
        "",
        "## Summary",
        "",
        description,
        "",
        "**Severity:** " + severity,
        "**Vulnerability Type:** " + ftype,
        "**Affected Endpoint:** `" + endpoint + "`",
    ]
    if cwe_line:
        lines.append(cwe_line)
    if cvss_line:
        lines.append(cvss_line)
    lines += [
        "",
        "---",
        "",
        "## Steps to Reproduce",
        "",
        poc if poc else poc_fallback,
        "",
        "---",
        "",
        "## Impact",
        "",
        impact if impact else impact_fallback,
        "",
        "---",
        "",
        "## Proof of Concept",
        "",
        "```",
        poc if poc else poc_code_fallback,
        "```",
        "",
        "---",
        "",
        "## Remediation",
        "",
        remediation if remediation else remediation_fallback,
        "",
        "---",
        "",
        "## Additional Context",
        "",
        "**Domain:** " + domain,
        "**Finding ID:** " + find_id,
        "**Reported At:** " + now,
    ]
    if hyp_context:
        lines += ["", hyp_context]

    report_content = "\n".join(lines) + "\n"

# -----------------------------------------------------------------------
# Bugcrowd template
# -----------------------------------------------------------------------
elif platform == "bugcrowd":
    steps_fallback = (
        "1. Navigate to the affected endpoint\n"
        "2. [Add reproduction steps]\n"
        "3. Observe the impact"
    )
    impact_bc = (impact if impact else
                 "Exploitation of this " + severity.lower() + " vulnerability could allow an attacker to "
                 "[describe impact]. Affected users: [scope of impact].")

    lines = [
        "# Bug Report: " + title,
        "",
        "## Target",
        "",
        "- **Domain:** " + domain,
        "- **Endpoint:** `" + endpoint + "`",
        "- **VRT Category:** " + ftype,
        "",
        "---",
        "",
        "## Vulnerability Details",
        "",
        "**Title:** " + title,
        "",
        "**Description:**",
        description,
        "",
        "**Severity:** " + severity,
    ]
    if cwe_line:
        lines.append(cwe_line)
    lines += [
        "",
        "---",
        "",
        "## Steps to Reproduce",
        "",
        poc if poc else steps_fallback,
        "",
        "---",
        "",
        "## Proof of Concept",
        "",
        "```",
        poc if poc else "# Insert request/response or curl command",
        "```",
        "",
        "---",
        "",
        "## Impact Statement",
        "",
        impact_bc,
        "",
        "---",
        "",
        "## Suggested Fix",
        "",
        remediation if remediation else "Please review the affected code and implement appropriate security controls.",
        "",
        "---",
        "",
        "## References",
        "",
        "- Finding ID: " + find_id,
        "- Generated: " + now,
    ]
    if hyp_context:
        lines += ["", hyp_context]

    report_content = "\n".join(lines) + "\n"

else:
    print(json.dumps({"status": "error",
        "message": f"Unknown platform: {platform}. Use hackerone or bugcrowd"}),
        file=sys.stderr)
    sys.exit(1)

output_file = os.path.join(reports_dir, find_id + "_report.md")
with open(output_file, "w") as f:
    f.write(report_content)

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "finding_id": find_id,
    "platform": platform,
    "report_file": output_file,
    "generated_at": now
}, indent=2))
PYEOF
