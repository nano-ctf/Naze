#!/usr/bin/env bash
set -euo pipefail

# azure_enum.sh - Azure security configuration enumeration
# Usage: azure_enum.sh <output_dir>
# Requires: az-cli with authenticated session

usage() {
  cat <<EOF
Usage: $(basename "$0") <output_dir>

Arguments:
  output_dir  Directory to write results

Enumerates: Azure AD, RBAC assignments, NSG rules, Key Vault, Storage accounts.
Requires: az-cli with valid login session.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 1
fi

OUTPUT_DIR="$1"
mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/azure_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[azure_enum] Enumerating Azure configuration..." >&2

python3 - "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import subprocess
import json
import sys

output_file = sys.argv[1]
scan_time = sys.argv[2]

result = {
    "scan_time": scan_time,
    "tenant_id": "",
    "subscription": "",
    "users": [],
    "rbac_assignments": [],
    "nsg_open_rules": [],
    "storage_accounts": [],
    "key_vaults": [],
    "findings": []
}

def az_cmd(*args):
    cmd = ["az"] + list(args) + ["--output", "json"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            return json.loads(out.stdout)
    except Exception:
        pass
    return None

# 1. Account info
account = az_cmd("account", "show")
if account:
    result["tenant_id"] = account.get("tenantId", "")
    result["subscription"] = account.get("name", "")

# 2. Azure AD users
users = az_cmd("ad", "user", "list", "--query", "[].{upn:userPrincipalName,displayName:displayName,accountEnabled:accountEnabled}")
if users:
    result["users"] = users[:100]  # Limit

# 3. RBAC role assignments (look for overprivileged)
rbac = az_cmd("role", "assignment", "list", "--all")
if rbac:
    for assignment in rbac:
        role = assignment.get("roleDefinitionName", "")
        principal = assignment.get("principalName", "")
        scope = assignment.get("scope", "")
        if role in ["Owner", "Contributor", "User Access Administrator"]:
            result["rbac_assignments"].append({
                "role": role,
                "principal": principal,
                "scope": scope
            })

# 4. NSG rules open to internet
nsgs = az_cmd("network", "nsg", "list")
if nsgs:
    for nsg in nsgs:
        nsg_name = nsg.get("name", "")
        rules = az_cmd("network", "nsg", "rule", "list", "--nsg-name", nsg_name, "--resource-group", nsg.get("resourceGroup", ""))
        if rules:
            for rule in rules:
                if rule.get("access") == "Allow" and rule.get("direction") == "Inbound":
                    src = rule.get("sourceAddressPrefix", "")
                    if src in ["*", "0.0.0.0/0", "Internet"]:
                        result["nsg_open_rules"].append({
                            "nsg": nsg_name,
                            "rule": rule.get("name", ""),
                            "port": rule.get("destinationPortRange", ""),
                            "source": src
                        })

# 5. Storage accounts (check public access)
storage = az_cmd("storage", "account", "list")
if storage:
    for sa in storage:
        sa_info = {
            "name": sa.get("name", ""),
            "public_access": sa.get("allowBlobPublicAccess", False),
            "https_only": sa.get("enableHttpsTrafficOnly", True)
        }
        result["storage_accounts"].append(sa_info)
        if sa_info["public_access"]:
            result["findings"].append({
                "type": "azure_storage_public",
                "severity": "high",
                "description": f"Storage account '{sa_info['name']}' allows public blob access"
            })

# 6. Key Vaults
vaults = az_cmd("keyvault", "list")
if vaults:
    result["key_vaults"] = [{"name": v.get("name", ""), "location": v.get("location", "")} for v in vaults]

# Findings
if result["nsg_open_rules"]:
    result["findings"].append({
        "type": "nsg_open_to_internet",
        "severity": "high",
        "description": f"{len(result['nsg_open_rules'])} NSG rule(s) allow inbound from Internet/0.0.0.0/0"
    })

owner_assignments = [a for a in result["rbac_assignments"] if a["role"] == "Owner" and "/" == a.get("scope", "")]
if owner_assignments:
    result["findings"].append({
        "type": "rbac_excessive_owner",
        "severity": "medium",
        "description": f"{len(owner_assignments)} principal(s) have Owner role at subscription level"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "findings": len(result["findings"])}))
PYEOF

echo "[azure_enum] Done. Results: ${OUTPUT_FILE}" >&2
