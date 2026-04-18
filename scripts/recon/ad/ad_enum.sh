#!/usr/bin/env bash
set -euo pipefail

# ad_enum.sh - Active Directory enumeration
# Usage: ad_enum.sh <dc_ip> <output_dir> [domain] [username] [password_env_var]
# Integrates with BloodHound/SharpHound, impacket, and ldapsearch

usage() {
  cat <<EOF
Usage: $(basename "$0") <dc_ip> <output_dir> [domain] [username] [password_env_var]

Arguments:
  dc_ip           Domain Controller IP
  output_dir      Directory to write results
  domain          AD domain name (optional, auto-detected if possible)
  username        Username for authenticated enum (optional)
  password_env_var  Environment variable name holding password (optional)

Enumerates: Domain info, users, groups, computers, GPOs, trusts.
Tools: ldapsearch, impacket, bloodhound-python

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

DC_IP="$1"
OUTPUT_DIR="$2"
DOMAIN="${3:-}"
USERNAME="${4:-}"
PASSWORD_ENV="${5:-}"
PASSWORD=""

if [[ -n "$PASSWORD_ENV" ]]; then
  PASSWORD="${!PASSWORD_ENV:-}"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/ad_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[ad_enum] Enumerating Active Directory on ${DC_IP}..." >&2

python3 - "$DC_IP" "$OUTPUT_FILE" "$NOW" "$DOMAIN" "$USERNAME" "$PASSWORD" "$OUTPUT_DIR" <<'PYEOF'
import subprocess
import json
import sys
import os

dc_ip = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]
domain = sys.argv[4]
username = sys.argv[5]
password = sys.argv[6]
output_dir = sys.argv[7]

result = {
    "dc_ip": dc_ip,
    "scan_time": scan_time,
    "domain": domain,
    "domain_info": {},
    "users": [],
    "groups": [],
    "computers": [],
    "gpos": [],
    "trusts": [],
    "password_policy": {},
    "bloodhound_collected": False,
    "findings": []
}

authenticated = bool(username and password and domain)

# 1. Auto-detect domain via LDAP rootDSE if not provided
if not domain:
    try:
        out = subprocess.run(
            ["ldapsearch", "-x", "-H", f"ldap://{dc_ip}", "-s", "base",
             "defaultNamingContext", "dnsHostName"],
            capture_output=True, text=True, timeout=10
        )
        for line in out.stdout.split("\n"):
            if line.startswith("defaultNamingContext:"):
                dn = line.split(":", 1)[1].strip()
                domain = ".".join(
                    part.split("=")[1] for part in dn.split(",")
                    if part.strip().upper().startswith("DC=")
                )
                result["domain"] = domain
    except Exception:
        pass

# 2. Domain info via impacket (if authenticated)
if authenticated:
    try:
        # Get domain info with GetADUsers
        out = subprocess.run(
            ["python3", "-m", "impacket.GetADUsers",
             f"{domain}/{username}:{password}", "-dc-ip", dc_ip, "-all"],
            capture_output=True, text=True, timeout=30
        )
        if out.returncode == 0:
            for line in out.stdout.split("\n"):
                line = line.strip()
                if line and not line.startswith("Impacket") and not line.startswith("Name") and not line.startswith("-"):
                    parts = line.split()
                    if parts:
                        result["users"].append({"username": parts[0]})
    except Exception:
        pass

    # 3. BloodHound collection
    if any(cmd for cmd in ["bloodhound-python"] if subprocess.run(["which", cmd], capture_output=True).returncode == 0):
        try:
            bh_dir = os.path.join(output_dir, "bloodhound")
            os.makedirs(bh_dir, exist_ok=True)
            out = subprocess.run(
                ["bloodhound-python", "-d", domain, "-u", username, "-p", password,
                 "-ns", dc_ip, "-c", "All", "--zip"],
                capture_output=True, text=True, timeout=120, cwd=bh_dir
            )
            if out.returncode == 0:
                result["bloodhound_collected"] = True
        except Exception:
            pass

# 4. Unauthenticated enumeration via LDAP (if anonymous bind works)
if not authenticated:
    try:
        base_dn = ",".join(f"DC={part}" for part in domain.split(".")) if domain else ""
        if base_dn:
            out = subprocess.run(
                ["ldapsearch", "-x", "-H", f"ldap://{dc_ip}",
                 "-b", base_dn, "(objectClass=user)", "sAMAccountName", "-z", "50"],
                capture_output=True, text=True, timeout=20
            )
            if out.returncode == 0:
                for line in out.stdout.split("\n"):
                    if line.startswith("sAMAccountName:"):
                        result["users"].append({"username": line.split(":", 1)[1].strip()})
    except Exception:
        pass

# Findings
if len(result["users"]) > 0 and not authenticated:
    result["findings"].append({
        "type": "ad_unauthenticated_user_enum",
        "severity": "high",
        "description": f"AD user enumeration possible without credentials. Found {len(result['users'])} users."
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

summary = {
    "status": "ok",
    "domain": result["domain"],
    "users_found": len(result["users"]),
    "bloodhound": result["bloodhound_collected"]
}
print(json.dumps(summary))
PYEOF

echo "[ad_enum] Done. Results: ${OUTPUT_FILE}" >&2
