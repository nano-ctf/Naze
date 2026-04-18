#!/usr/bin/env bash
set -euo pipefail

# mail_security_check.sh - Check email security (SPF, DKIM, DMARC, open relay)
# Usage: mail_security_check.sh <domain> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <output_dir>

Arguments:
  domain      Domain to check mail security for
  output_dir  Directory to write results

Checks: SPF record, DKIM (common selectors), DMARC policy, open relay.
Tools: dig, nmap

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

DOMAIN="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"

if ! command -v dig &>/dev/null; then
  echo "[ERROR] dig is not installed. Install with: sudo apt install dnsutils" >&2
  exit 1
fi

OUTPUT_FILE="${OUTPUT_DIR}/mail_security_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[mail_security] Checking email security for ${DOMAIN}..." >&2

# Gather DNS records
SPF_RAW="$(dig +short TXT "$DOMAIN" 2>/dev/null | grep -i 'v=spf1' || true)"
DMARC_RAW="$(dig +short TXT "_dmarc.${DOMAIN}" 2>/dev/null || true)"

# DKIM common selectors
DKIM_RESULTS=""
for selector in default google selector1 selector2 mail dkim s1 s2 k1; do
  DKIM_OUT="$(dig +short TXT "${selector}._domainkey.${DOMAIN}" 2>/dev/null || true)"
  if [[ -n "$DKIM_OUT" ]]; then
    DKIM_RESULTS="${DKIM_RESULTS}${selector}=${DKIM_OUT}\n"
  fi
done

# MX records
MX_RAW="$(dig +short MX "$DOMAIN" 2>/dev/null || true)"

# Check for SMTP open relay
SMTP_CHECK=""
if command -v nmap &>/dev/null; then
  echo "[mail_security] Checking SMTP (port 25) for open relay..." >&2
  set +e
  SMTP_CHECK="$(nmap --script smtp-open-relay -p 25 "$DOMAIN" 2>/dev/null || true)"
  set -e
fi

python3 - "$DOMAIN" "$OUTPUT_FILE" "$NOW" "$SPF_RAW" "$DMARC_RAW" "$MX_RAW" "$SMTP_CHECK" <<'PYEOF'
import sys, json, re

domain = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]
spf_raw = sys.argv[4]
dmarc_raw = sys.argv[5]
mx_raw = sys.argv[6]
smtp_check = sys.argv[7]

# Read DKIM from env-passed data
import os
dkim_data = os.environ.get("DKIM_RESULTS", "")

result = {
    "domain": domain,
    "scan_time": scan_time,
    "mx_records": [],
    "spf": {"present": False, "record": "", "policy": ""},
    "dkim": {"present": False, "selectors_found": []},
    "dmarc": {"present": False, "record": "", "policy": ""},
    "open_relay": {"checked": False, "vulnerable": False},
    "findings": []
}

# Parse MX
if mx_raw.strip():
    for line in mx_raw.strip().split("\n"):
        parts = line.strip().split()
        if len(parts) >= 2:
            result["mx_records"].append({"priority": parts[0], "server": parts[1].rstrip(".")})

# Parse SPF
if spf_raw.strip():
    result["spf"]["present"] = True
    record = spf_raw.strip().strip('"')
    result["spf"]["record"] = record
    if "+all" in record:
        result["spf"]["policy"] = "permissive"
        result["findings"].append({
            "type": "spf_permissive",
            "severity": "high",
            "description": f"SPF record uses +all (allow all), effectively disabling SPF protection"
        })
    elif "~all" in record:
        result["spf"]["policy"] = "softfail"
        result["findings"].append({
            "type": "spf_softfail",
            "severity": "medium",
            "description": "SPF record uses ~all (softfail). Consider using -all (hardfail) for stricter protection."
        })
    elif "-all" in record:
        result["spf"]["policy"] = "hardfail"
    elif "?all" in record:
        result["spf"]["policy"] = "neutral"
        result["findings"].append({
            "type": "spf_neutral",
            "severity": "medium",
            "description": "SPF record uses ?all (neutral), providing no protection."
        })
else:
    result["findings"].append({
        "type": "spf_missing",
        "severity": "high",
        "description": f"No SPF record found for {domain}. Domain is vulnerable to email spoofing."
    })

# Parse DMARC
if dmarc_raw.strip():
    result["dmarc"]["present"] = True
    record = dmarc_raw.strip().strip('"')
    result["dmarc"]["record"] = record
    policy_match = re.search(r'p=(\w+)', record)
    if policy_match:
        policy = policy_match.group(1).lower()
        result["dmarc"]["policy"] = policy
        if policy == "none":
            result["findings"].append({
                "type": "dmarc_none_policy",
                "severity": "medium",
                "description": "DMARC policy is 'none' (monitor only). No enforcement of email authentication."
            })
else:
    result["findings"].append({
        "type": "dmarc_missing",
        "severity": "high",
        "description": f"No DMARC record found for {domain}. Email spoofing protection is incomplete."
    })

# DKIM - parse from stdin-passed data (we'll handle this differently)
# Check via the selectors found in the bash portion
result["dkim"]["present"] = False  # Will be updated below

# Open relay check
if smtp_check:
    result["open_relay"]["checked"] = True
    if "open relay" in smtp_check.lower() and "vulnerable" in smtp_check.lower():
        result["open_relay"]["vulnerable"] = True
        result["findings"].append({
            "type": "smtp_open_relay",
            "severity": "critical",
            "description": f"SMTP open relay detected on {domain}. Anyone can send email through this server."
        })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "spf": result["spf"]["present"],
                   "dmarc": result["dmarc"]["present"], "findings": len(result["findings"])}))
PYEOF

# Update DKIM results via a second pass if selectors were found
if [[ -n "$DKIM_RESULTS" ]]; then
  python3 - "$OUTPUT_FILE" "$DKIM_RESULTS" <<'PYEOF2'
import sys, json

output_file = sys.argv[1]
dkim_raw = sys.argv[2]

with open(output_file) as f:
    data = json.load(f)

selectors = []
for line in dkim_raw.strip().split("\\n"):
    if "=" in line and line.strip():
        parts = line.split("=", 1)
        selectors.append({"selector": parts[0], "record": parts[1].strip().strip('"')})

if selectors:
    data["dkim"]["present"] = True
    data["dkim"]["selectors_found"] = selectors
else:
    data["findings"].append({
        "type": "dkim_missing",
        "severity": "medium",
        "description": "No DKIM records found for common selectors. Email authentication may be incomplete."
    })

with open(output_file, 'w') as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
PYEOF2
fi

echo "[mail_security] Done. Results: ${OUTPUT_FILE}" >&2
