#!/usr/bin/env bash
set -euo pipefail

# priority_calculator.sh - Compute priority scores for penetration testing hypotheses
# Usage: echo '<hypotheses JSON>' | priority_calculator.sh [domain]
#
# Reads hypothesis JSON array from stdin.
# Optionally reads accuracy metrics for accuracy_adjustment.
# Outputs the same JSON with priority_score added to each hypothesis.
#
# Formula:
#   priority_score = confidence * 0.15
#                  + cvss_score_norm * 0.30
#                  + business_impact * 0.20
#                  + attack_surface * 0.15
#                  + accuracy_adj * 0.20

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"
ACCURACY_FILE="${WORKSPACE}/metrics/hypothesis_accuracy.json"

usage() {
  cat <<EOF
Usage: echo '<JSON>' | $(basename "$0") [domain]

Reads a JSON array (or object with "hypotheses" key) from stdin.
Each hypothesis may have:
  confidence       float 0-1        (default 0.5)
  severity         string           critical|high|medium|low|info (default medium)
  cvss_vector      string           CVSS 3.1 vector string (default "")
  business_impact  string           data_breach|account_takeover|privilege_escalation|
                                    financial_loss|service_disruption|
                                    information_disclosure|dos|low (default low)
  attack_surface   string           internet_facing|dmz|internal_segmented|isolated
                                    (default isolated)
  type             string           used for accuracy_adjustment lookup

Outputs the same structure with priority_score added to each hypothesis.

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
TMP_INPUT="$(mktemp)"
cat > "$TMP_INPUT"
trap 'rm -f "$TMP_INPUT"' EXIT

python3 - <<PYEOF
import json, sys, os, re

tmp_input     = "${TMP_INPUT}"
domain        = "${DOMAIN}"
accuracy_file = "${ACCURACY_FILE}"

# Parse input
try:
    with open(tmp_input) as _f:
        data = json.load(_f)
except (json.JSONDecodeError, OSError) as e:
    print(json.dumps({"status": "error", "message": f"Invalid JSON input: {e}"}), file=sys.stderr)
    sys.exit(1)

if isinstance(data, list):
    hypotheses = data
    wrap = False
elif isinstance(data, dict) and "hypotheses" in data:
    hypotheses = data["hypotheses"]
    wrap = True
else:
    print(json.dumps({"status": "error", "message": "Input must be a JSON array or object with 'hypotheses' key"}),
          file=sys.stderr)
    sys.exit(1)

# Load accuracy metrics
accuracy_by_type = {}
if os.path.isfile(accuracy_file):
    try:
        with open(accuracy_file) as f:
            acc_data = json.load(f)
        for t, v in acc_data.get("by_type", {}).items():
            total = v.get("total", 0)
            if total >= 3:
                accuracy_by_type[t] = v.get("accuracy", 0.5)
    except Exception:
        pass

# Severity -> numeric
SEVERITY_MAP = {
    "critical": 1.0,
    "high":     0.75,
    "medium":   0.5,
    "low":      0.25,
    "info":     0.1,
}

# Business impact -> numeric
BUSINESS_IMPACT_MAP = {
    "data_breach":              1.0,
    "account_takeover":         0.9,
    "privilege_escalation":     0.85,
    "financial_loss":           0.8,
    "service_disruption":       0.7,
    "information_disclosure":   0.5,
    "dos":                      0.4,
    "low":                      0.2,
}

# Attack surface -> numeric
ATTACK_SURFACE_MAP = {
    "internet_facing":      1.0,
    "dmz":                  0.8,
    "internal_segmented":   0.5,
    "isolated":             0.2,
}

def calculate_cvss(vector_string):
    """Parse a CVSS 3.1 vector string and return a score 0-10.

    Implements the CVSS 3.1 Base Score algorithm.
    Example vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    Returns 0.0 for unparseable strings.
    """
    if not vector_string or not isinstance(vector_string, str):
        return 0.0

    # Strip prefix
    v = vector_string.strip()
    if v.upper().startswith("CVSS:3.1/"):
        v = v[9:]
    elif v.upper().startswith("CVSS:3.0/"):
        v = v[9:]
    else:
        return 0.0

    metrics = {}
    for part in v.split("/"):
        if ":" in part:
            key, val = part.split(":", 1)
            metrics[key.upper()] = val.upper()

    # Required metrics
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    for r in required:
        if r not in metrics:
            return 0.0

    # Attack Vector
    av_values = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    # Attack Complexity
    ac_values = {"L": 0.77, "H": 0.44}
    # Privileges Required (depends on Scope)
    pr_values_unchanged = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_values_changed   = {"N": 0.85, "L": 0.68, "H": 0.50}
    # User Interaction
    ui_values = {"N": 0.85, "R": 0.62}
    # Impact values
    cia_values = {"H": 0.56, "L": 0.22, "N": 0.0}

    scope_changed = metrics["S"] == "C"

    av = av_values.get(metrics["AV"])
    ac = ac_values.get(metrics["AC"])
    pr = (pr_values_changed if scope_changed else pr_values_unchanged).get(metrics["PR"])
    ui = ui_values.get(metrics["UI"])
    c  = cia_values.get(metrics["C"])
    i  = cia_values.get(metrics["I"])
    a  = cia_values.get(metrics["A"])

    if any(x is None for x in [av, ac, pr, ui, c, i, a]):
        return 0.0

    # Exploitability sub-score
    exploitability = 8.22 * av * ac * pr * ui

    # Impact sub-score
    isc_base = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))

    if isc_base <= 0:
        return 0.0

    if scope_changed:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    else:
        impact = 6.42 * isc_base

    if impact <= 0:
        return 0.0

    # Combine
    if scope_changed:
        score = min(1.08 * (impact + exploitability), 10.0)
    else:
        score = min(impact + exploitability, 10.0)

    # Round up to nearest 0.1
    import math
    score = math.ceil(score * 10) / 10.0

    return score

scored = []
for hyp in hypotheses:
    confidence       = float(hyp.get("confidence", 0.5))
    severity         = SEVERITY_MAP.get(str(hyp.get("severity", "medium")).lower(), 0.5)
    cvss_vector      = hyp.get("cvss_vector", "")
    business_impact  = BUSINESS_IMPACT_MAP.get(str(hyp.get("business_impact", "low")).lower(), 0.2)
    attack_surface   = ATTACK_SURFACE_MAP.get(str(hyp.get("attack_surface", "isolated")).lower(), 0.2)
    hyp_type         = hyp.get("type", "")

    # CVSS score: use vector if provided, otherwise fall back to severity mapping
    cvss_raw = calculate_cvss(cvss_vector)
    if cvss_raw > 0:
        cvss_score_norm = cvss_raw / 10.0
    else:
        # Fallback to severity-based estimate
        cvss_score_norm = severity

    # accuracy_adjustment: from metrics, fallback to 0.5
    accuracy_adj = accuracy_by_type.get(hyp_type, 0.5)

    base_score = (
        confidence      * 0.15 +
        cvss_score_norm * 0.30 +
        business_impact * 0.20 +
        attack_surface  * 0.15 +
        accuracy_adj    * 0.20
    )
    base_score = round(min(1.0, max(0.0, base_score)), 4)

    # precondition_confidence multiplier (from Stage 2.5)
    preflight_verdict = hyp.get("preflight_verdict", "preconditions_unknown")
    preconditions = hyp.get("preconditions", [])

    if preflight_verdict == "refuted":
        precondition_confidence = 0.0
    elif preflight_verdict == "preconditions_confirmed":
        precondition_confidence = 1.0
    elif preconditions:
        # Compute product: confirmed=1.0, unknown=0.5, refuted=0.0 (required only)
        prec_factor = 1.0
        for p in preconditions:
            if not p.get("required", False):
                continue
            v = p.get("verdict", "unknown")
            if v == "confirmed":
                prec_factor *= 1.0
            elif v == "refuted":
                prec_factor *= 0.0
            else:
                prec_factor *= 0.5
        precondition_confidence = prec_factor
    else:
        precondition_confidence = 1.0  # no preconditions defined → no penalty

    score = round(base_score * precondition_confidence, 4)

    h = dict(hyp)
    h["priority_score"]        = score
    h["_score_components"] = {
        "confidence_contrib":       round(confidence      * 0.15, 4),
        "cvss_contrib":             round(cvss_score_norm * 0.30, 4),
        "cvss_score_raw":           round(cvss_raw, 1),
        "business_impact_contrib":  round(business_impact * 0.20, 4),
        "attack_surface_contrib":   round(attack_surface  * 0.15, 4),
        "accuracy_adj_contrib":     round(accuracy_adj    * 0.20, 4),
        "accuracy_adj_source":      "metrics" if hyp_type in accuracy_by_type else "default(0.5)",
        "base_score":               base_score,
        "precondition_confidence":  round(precondition_confidence, 4),
        "preflight_verdict":        preflight_verdict
    }
    scored.append(h)

# Sort by priority_score descending
scored.sort(key=lambda x: x["priority_score"], reverse=True)

if wrap:
    data["hypotheses"] = scored
    data["scored_at"] = "${NOW:-}"
    output = data
else:
    output = scored

print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
