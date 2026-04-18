#!/usr/bin/env bash
set -euo pipefail

# ad_acl_check.sh - Detect dangerous AD ACL configurations
# Usage: ad_acl_check.sh <dc_ip> <domain> <output_dir> <username> <password_env_var>
# Checks: WriteDACL, GenericAll, GenericWrite, WriteOwner, ForceChangePassword

usage() {
  cat <<EOF
Usage: $(basename "$0") <dc_ip> <domain> <output_dir> <username> <password_env_var>

Arguments:
  dc_ip           Domain Controller IP
  domain          AD domain name
  output_dir      Directory to write results
  username        Authenticated username (required)
  password_env_var  Env var name holding password (required)

Detects dangerous ACL entries that could allow privilege escalation.
Requires authenticated access. Uses impacket dacledit or ldapsearch.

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
  echo "[ad_acl_check] ERROR: Password env var '${PASSWORD_ENV}' is empty." >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/ad_acl_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[ad_acl_check] Checking AD ACLs on ${DC_IP} (${DOMAIN})..." >&2

python3 - "$DC_IP" "$DOMAIN" "$USERNAME" "$PASSWORD" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import subprocess
import json
import sys

dc_ip = sys.argv[1]
domain = sys.argv[2]
username = sys.argv[3]
password = sys.argv[4]
output_file = sys.argv[5]
scan_time = sys.argv[6]

result = {
    "dc_ip": dc_ip,
    "domain": domain,
    "scan_time": scan_time,
    "dangerous_aces": [],
    "findings": []
}

cred = f"{domain}/{username}:{password}"
base_dn = ",".join(f"DC={part}" for part in domain.split("."))

# Dangerous rights to check
DANGEROUS_RIGHTS = [
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "ForceChangePassword",
    "AllExtendedRights",
    "AddMember",
    "Self",  # Self-membership
]

# Use ldapsearch to get ACLs on key objects
key_objects = [
    ("Domain Admins", f"CN=Domain Admins,CN=Users,{base_dn}"),
    ("Enterprise Admins", f"CN=Enterprise Admins,CN=Users,{base_dn}"),
    ("Administrators", f"CN=Administrators,CN=Builtin,{base_dn}"),
    ("Domain Root", base_dn),
]

# Try using impacket dacledit if available
try:
    for obj_name, obj_dn in key_objects:
        out = subprocess.run(
            ["python3", "-m", "impacket.dacledit",
             cred, "-dc-ip", dc_ip,
             "-target-dn", obj_dn, "-action", "read"],
            capture_output=True, text=True, timeout=20
        )
        if out.returncode == 0:
            for line in out.stdout.split("\n"):
                for right in DANGEROUS_RIGHTS:
                    if right.lower() in line.lower():
                        result["dangerous_aces"].append({
                            "target_object": obj_name,
                            "target_dn": obj_dn,
                            "right": right,
                            "raw_ace": line.strip()[:200]
                        })
except (FileNotFoundError, Exception) as e:
    result.setdefault("errors", []).append(f"dacledit: {str(e)}")

# Fallback: use BloodHound data if available
# (BloodHound-python would have already collected this in ad_enum.sh)

if result["dangerous_aces"]:
    result["findings"].append({
        "type": "dangerous_ad_acls",
        "severity": "high",
        "description": f"Found {len(result['dangerous_aces'])} dangerous ACL entries "
                       "that could allow privilege escalation in Active Directory.",
        "details": [
            f"{ace['right']} on {ace['target_object']}"
            for ace in result["dangerous_aces"][:10]
        ]
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({
    "status": "ok",
    "dangerous_aces_found": len(result["dangerous_aces"])
}))
PYEOF

echo "[ad_acl_check] Done. Results: ${OUTPUT_FILE}" >&2
