#!/usr/bin/env bash
set -euo pipefail

# gcp_enum.sh - GCP security configuration enumeration
# Usage: gcp_enum.sh <project_id> <output_dir>
# Requires: gcloud CLI with authenticated session

usage() {
  cat <<EOF
Usage: $(basename "$0") <project_id> <output_dir>

Arguments:
  project_id  GCP project ID
  output_dir  Directory to write results

Enumerates: IAM bindings, firewall rules, Cloud Storage ACLs, service accounts.
Requires: gcloud CLI with valid auth.

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

PROJECT_ID="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/gcp_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[gcp_enum] Enumerating GCP project ${PROJECT_ID}..." >&2

python3 - "$PROJECT_ID" "$OUTPUT_FILE" "$NOW" <<'PYEOF'
import subprocess
import json
import sys

project_id = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]

result = {
    "project_id": project_id,
    "scan_time": scan_time,
    "iam_bindings": [],
    "firewall_rules_open": [],
    "storage_buckets": [],
    "service_accounts": [],
    "findings": []
}

def gcloud_cmd(*args):
    cmd = ["gcloud"] + list(args) + ["--project", project_id, "--format", "json"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            return json.loads(out.stdout)
    except Exception:
        pass
    return None

# 1. IAM policy bindings
iam = gcloud_cmd("projects", "get-iam-policy", project_id)
if iam:
    for binding in iam.get("bindings", []):
        role = binding.get("role", "")
        members = binding.get("members", [])
        # Flag overprivileged
        if "Owner" in role or "Editor" in role or "admin" in role.lower():
            for member in members:
                result["iam_bindings"].append({
                    "role": role,
                    "member": member
                })
                # Check for allUsers/allAuthenticatedUsers
                if member in ["allUsers", "allAuthenticatedUsers"]:
                    result["findings"].append({
                        "type": "gcp_public_iam",
                        "severity": "critical",
                        "description": f"Role '{role}' granted to '{member}' at project level"
                    })

# 2. Firewall rules open to 0.0.0.0/0
firewalls = gcloud_cmd("compute", "firewall-rules", "list")
if firewalls:
    for fw in firewalls:
        if fw.get("direction") == "INGRESS" and "0.0.0.0/0" in fw.get("sourceRanges", []):
            result["firewall_rules_open"].append({
                "name": fw.get("name", ""),
                "allowed": fw.get("allowed", []),
                "source": "0.0.0.0/0",
                "priority": fw.get("priority", 1000)
            })

# 3. Storage buckets
buckets = gcloud_cmd("storage", "buckets", "list")
if buckets:
    for b in buckets:
        bucket_name = b.get("name", "")
        result["storage_buckets"].append({"name": bucket_name})

        # Check IAM for public access
        bucket_iam = gcloud_cmd("storage", "buckets", "get-iam-policy", f"gs://{bucket_name}")
        if bucket_iam:
            for binding in bucket_iam.get("bindings", []):
                for member in binding.get("members", []):
                    if member in ["allUsers", "allAuthenticatedUsers"]:
                        result["findings"].append({
                            "type": "gcp_public_bucket",
                            "severity": "critical",
                            "description": f"Bucket '{bucket_name}' accessible by '{member}' with role '{binding.get('role', '')}'"
                        })

# 4. Service accounts
sas = gcloud_cmd("iam", "service-accounts", "list")
if sas:
    for sa in sas:
        sa_info = {
            "email": sa.get("email", ""),
            "name": sa.get("displayName", ""),
            "disabled": sa.get("disabled", False)
        }
        # Check for user-managed keys
        keys = gcloud_cmd("iam", "service-accounts", "keys", "list",
                          "--iam-account", sa_info["email"],
                          "--managed-by", "user")
        if keys:
            sa_info["user_managed_keys"] = len(keys)
            if len(keys) > 0:
                result["findings"].append({
                    "type": "gcp_sa_user_keys",
                    "severity": "medium",
                    "description": f"Service account '{sa_info['email']}' has {len(keys)} user-managed key(s)"
                })
        result["service_accounts"].append(sa_info)

# Findings for firewall
if result["firewall_rules_open"]:
    result["findings"].append({
        "type": "gcp_firewall_open",
        "severity": "high",
        "description": f"{len(result['firewall_rules_open'])} firewall rule(s) allow ingress from 0.0.0.0/0"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "findings": len(result["findings"])}))
PYEOF

echo "[gcp_enum] Done. Results: ${OUTPUT_FILE}" >&2
