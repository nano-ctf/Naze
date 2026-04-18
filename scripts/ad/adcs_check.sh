#!/usr/bin/env bash
set -euo pipefail

# adcs_check.sh - Check for vulnerable AD Certificate Services templates
# Usage: adcs_check.sh <dc_ip> <domain> <output_dir> <username> <password_env_var>

usage() {
  cat <<EOF
Usage: $(basename "$0") <dc_ip> <domain> <output_dir> <username> <password_env_var>

Arguments:
  dc_ip            Domain Controller IP
  domain           AD domain name
  output_dir       Directory to write results
  username         Domain username
  password_env_var Environment variable name holding the password

Checks for vulnerable ADCS certificate templates (ESC1-ESC8) using certipy.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 5 ]]; then
  usage >&2
  exit 1
fi

DC_IP="$1"
DOMAIN="$2"
OUTPUT_DIR="$3"
USERNAME="$4"
PASSWORD_ENV="$5"
PASSWORD="${!PASSWORD_ENV:-}"

if [[ -z "$PASSWORD" ]]; then
  echo "[ERROR] Password environment variable '${PASSWORD_ENV}' is empty or not set." >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/adcs_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[adcs_check] Checking ADCS templates on ${DC_IP} (${DOMAIN})..." >&2

if ! command -v certipy &>/dev/null; then
  echo "[ERROR] certipy is not installed. Install with: pip install certipy-ad" >&2
  exit 1
fi

# Run certipy find
CERTIPY_OUT="${OUTPUT_DIR}/certipy_output"
set +e
certipy find -u "${USERNAME}@${DOMAIN}" -p "$PASSWORD" -dc-ip "$DC_IP" \
  -vulnerable -json -output "$CERTIPY_OUT" 2>"${OUTPUT_DIR}/certipy_stderr.txt"
CERTIPY_EXIT=$?
set -e

# certipy outputs JSON file
CERTIPY_JSON="${CERTIPY_OUT}.json"
if [[ ! -f "$CERTIPY_JSON" ]]; then
  # Try alternate naming
  CERTIPY_JSON="$(ls "${OUTPUT_DIR}"/*_Certipy.json 2>/dev/null | head -1 || true)"
fi

python3 - "$DC_IP" "$DOMAIN" "$OUTPUT_FILE" "$NOW" "$CERTIPY_JSON" "$CERTIPY_EXIT" <<'PYEOF'
import sys, json, os

dc_ip = sys.argv[1]
domain = sys.argv[2]
output_file = sys.argv[3]
scan_time = sys.argv[4]
certipy_json = sys.argv[5]
certipy_exit = int(sys.argv[6])

result = {
    "dc_ip": dc_ip,
    "domain": domain,
    "scan_time": scan_time,
    "certificate_authorities": [],
    "vulnerable_templates": [],
    "findings": []
}

esc_descriptions = {
    "ESC1": "Template allows requestor to specify SAN, enabling impersonation of any user",
    "ESC2": "Template allows any purpose EKU, can be used for client/server authentication",
    "ESC3": "Enrollment agent template allows enrolling on behalf of other users",
    "ESC4": "Template ACL allows low-privileged users to modify template settings",
    "ESC5": "PKI object ACL allows modification of CA or template configuration",
    "ESC6": "CA has EDITF_ATTRIBUTESUBJECTALTNAME2 flag, allowing SAN specification",
    "ESC7": "CA ACL allows low-privileged users to manage CA or issue certificates",
    "ESC8": "NTLM relay to HTTP enrollment endpoint (web enrollment enabled)",
}

if certipy_json and os.path.isfile(certipy_json):
    try:
        with open(certipy_json) as f:
            data = json.load(f)

        # Parse CAs
        cas = data.get("Certificate Authorities", {})
        if isinstance(cas, dict):
            for ca_name, ca_info in cas.items():
                ca_entry = {"name": ca_name}
                vulns = ca_info.get("Vulnerabilities", {})
                if isinstance(vulns, dict):
                    for esc_id, vuln_info in vulns.items():
                        ca_entry.setdefault("vulnerabilities", []).append(esc_id)
                result["certificate_authorities"].append(ca_entry)

        # Parse templates
        templates = data.get("Certificate Templates", {})
        if isinstance(templates, dict):
            for tmpl_name, tmpl_info in templates.items():
                vulns = tmpl_info.get("Vulnerabilities", {})
                if not vulns:
                    continue
                esc_types = []
                if isinstance(vulns, dict):
                    esc_types = list(vulns.keys())
                elif isinstance(vulns, list):
                    esc_types = vulns

                template_entry = {
                    "name": tmpl_name,
                    "esc_types": esc_types,
                    "enabled": tmpl_info.get("Enabled", True),
                    "enrollee_supplies_subject": tmpl_info.get("Enrollee Supplies Subject", False),
                    "client_authentication": tmpl_info.get("Client Authentication", False),
                    "enrollment_rights": tmpl_info.get("Enrollment Rights", [])
                }
                result["vulnerable_templates"].append(template_entry)

    except (json.JSONDecodeError, KeyError) as e:
        result.setdefault("errors", []).append(f"Failed to parse certipy output: {str(e)}")
elif certipy_exit != 0:
    result.setdefault("errors", []).append(f"certipy exited with code {certipy_exit}")

# Generate findings
for tmpl in result["vulnerable_templates"]:
    for esc in tmpl["esc_types"]:
        esc_upper = esc.upper().replace(" ", "")
        severity = "critical" if esc_upper in ("ESC1", "ESC6", "ESC8") else "high"
        result["findings"].append({
            "type": f"adcs_{esc_upper.lower()}",
            "severity": severity,
            "template": tmpl["name"],
            "description": f"Certificate template '{tmpl['name']}' is vulnerable to {esc_upper}: "
                           f"{esc_descriptions.get(esc_upper, 'Vulnerable certificate template configuration')}"
        })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "vulnerable_templates": len(result["vulnerable_templates"]),
                   "findings": len(result["findings"])}))
PYEOF

echo "[adcs_check] Done. Results: ${OUTPUT_FILE}" >&2
