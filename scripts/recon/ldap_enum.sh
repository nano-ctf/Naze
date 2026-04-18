#!/usr/bin/env bash
set -euo pipefail

# ldap_enum.sh - LDAP enumeration: anonymous bind, base DN, users/groups, signing
# Usage: ldap_enum.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname with LDAP service (port 389/636)
  output_dir  Directory to write results

Checks: anonymous bind, base DN, user/group enumeration, LDAP signing.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

TARGET="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"

OUTPUT_FILE="${OUTPUT_DIR}/ldap_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[ldap_enum] Enumerating LDAP on ${TARGET}..." >&2

python3 - "$TARGET" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import subprocess
import json
import sys
import re

target = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]

result = {
    "target": target,
    "scan_time": scan_time,
    "anonymous_bind": False,
    "base_dn": "",
    "naming_contexts": [],
    "users": [],
    "groups": [],
    "ldap_signing": "unknown",
    "findings": []
}

# 1. Check anonymous bind and get base DN via ldapsearch
try:
    out = subprocess.run(
        ["ldapsearch", "-x", "-H", f"ldap://{target}", "-s", "base", "namingContexts"],
        capture_output=True, text=True, timeout=15
    )
    if out.returncode == 0:
        result["anonymous_bind"] = True
        # Extract naming contexts
        for line in out.stdout.split("\n"):
            if line.startswith("namingContexts:"):
                nc = line.split(":", 1)[1].strip()
                result["naming_contexts"].append(nc)
                if not result["base_dn"] and "DC=" in nc.upper():
                    result["base_dn"] = nc
except (subprocess.TimeoutExpired, FileNotFoundError):
    pass

# 2. Enumerate users if anonymous bind works
if result["anonymous_bind"] and result["base_dn"]:
    try:
        out = subprocess.run(
            ["ldapsearch", "-x", "-H", f"ldap://{target}",
             "-b", result["base_dn"],
             "(objectClass=user)", "sAMAccountName", "cn", "mail",
             "-z", "100"],
            capture_output=True, text=True, timeout=30
        )
        if out.returncode == 0:
            current_user = {}
            for line in out.stdout.split("\n"):
                if line.startswith("sAMAccountName:"):
                    current_user["username"] = line.split(":", 1)[1].strip()
                elif line.startswith("cn:"):
                    current_user["cn"] = line.split(":", 1)[1].strip()
                elif line.startswith("mail:"):
                    current_user["mail"] = line.split(":", 1)[1].strip()
                elif line.strip() == "" and current_user:
                    if "username" in current_user:
                        result["users"].append(current_user)
                    current_user = {}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # 3. Enumerate groups
    try:
        out = subprocess.run(
            ["ldapsearch", "-x", "-H", f"ldap://{target}",
             "-b", result["base_dn"],
             "(objectClass=group)", "cn", "description",
             "-z", "100"],
            capture_output=True, text=True, timeout=30
        )
        if out.returncode == 0:
            current_group = {}
            for line in out.stdout.split("\n"):
                if line.startswith("cn:"):
                    current_group["name"] = line.split(":", 1)[1].strip()
                elif line.startswith("description:"):
                    current_group["description"] = line.split(":", 1)[1].strip()
                elif line.strip() == "" and current_group:
                    if "name" in current_group:
                        result["groups"].append(current_group)
                    current_group = {}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

# 4. Check LDAP signing via nmap script
try:
    out = subprocess.run(
        ["nmap", "--script", "ldap-rootdse", "-p", "389", target],
        capture_output=True, text=True, timeout=15
    )
    if "not enforced" in out.stdout.lower() or "not required" in out.stdout.lower():
        result["ldap_signing"] = "not_required"
    elif "required" in out.stdout.lower():
        result["ldap_signing"] = "required"
except (subprocess.TimeoutExpired, FileNotFoundError):
    pass

# Auto-detect findings
if result["anonymous_bind"]:
    result["findings"].append({
        "type": "ldap_anonymous_bind",
        "severity": "high",
        "description": f"LDAP anonymous bind allowed on {target}. "
                       f"Exposed {len(result['users'])} users and {len(result['groups'])} groups."
    })

if result["ldap_signing"] == "not_required":
    result["findings"].append({
        "type": "ldap_signing_not_required",
        "severity": "medium",
        "description": "LDAP signing is not required, enabling potential relay attacks"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

summary = {
    "status": "ok",
    "anonymous_bind": result["anonymous_bind"],
    "users_found": len(result["users"]),
    "groups_found": len(result["groups"]),
    "ldap_signing": result["ldap_signing"]
}
print(json.dumps(summary))
PYEOF

echo "[ldap_enum] Done. Results: ${OUTPUT_FILE}" >&2
