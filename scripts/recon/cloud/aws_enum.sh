#!/usr/bin/env bash
set -euo pipefail

# aws_enum.sh - AWS security configuration enumeration
# Usage: aws_enum.sh <output_dir> [profile]
# Requires: aws-cli configured with appropriate credentials

usage() {
  cat <<EOF
Usage: $(basename "$0") <output_dir> [aws_profile]

Arguments:
  output_dir   Directory to write results
  aws_profile  AWS CLI profile name (optional, uses default if omitted)

Enumerates: S3 buckets, IAM policies, Security Groups, CloudTrail, public resources.
Requires: aws-cli with valid credentials.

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
AWS_PROFILE="${2:-}"
mkdir -p "$OUTPUT_DIR"

OUTPUT_FILE="${OUTPUT_DIR}/aws_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

AWS_OPTS=()
if [[ -n "$AWS_PROFILE" ]]; then
  AWS_OPTS+=(--profile "$AWS_PROFILE")
fi

echo "[aws_enum] Enumerating AWS configuration..." >&2

python3 - "$OUTPUT_FILE" "$NOW" "$AWS_PROFILE" <<'PYEOF'
import subprocess
import json
import sys

output_file = sys.argv[1]
scan_time = sys.argv[2]
profile = sys.argv[3]

aws_opts = ["--profile", profile] if profile else []

result = {
    "scan_time": scan_time,
    "account_id": "",
    "s3_buckets": [],
    "public_buckets": [],
    "iam_users": [],
    "iam_policies_attached": [],
    "security_groups_open": [],
    "cloudtrail_enabled": None,
    "findings": []
}

def aws_cmd(service, *args):
    cmd = ["aws"] + aws_opts + [service] + list(args) + ["--output", "json"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if out.returncode == 0:
            return json.loads(out.stdout)
    except Exception:
        pass
    return None

# 1. Account identity
sts = aws_cmd("sts", "get-caller-identity")
if sts:
    result["account_id"] = sts.get("Account", "")

# 2. S3 buckets
buckets = aws_cmd("s3api", "list-buckets")
if buckets:
    for b in buckets.get("Buckets", []):
        bucket_name = b.get("Name", "")
        result["s3_buckets"].append(bucket_name)

        # Check bucket ACL for public access
        acl = aws_cmd("s3api", "get-bucket-acl", "--bucket", bucket_name)
        if acl:
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                if grantee.get("URI", "").endswith("AllUsers") or \
                   grantee.get("URI", "").endswith("AuthenticatedUsers"):
                    result["public_buckets"].append({
                        "bucket": bucket_name,
                        "permission": grant.get("Permission", ""),
                        "grantee": grantee.get("URI", "")
                    })

# 3. IAM users (check for access keys, MFA)
users = aws_cmd("iam", "list-users")
if users:
    for u in users.get("Users", []):
        username = u.get("UserName", "")
        user_info = {"username": username}

        # Check MFA
        mfa = aws_cmd("iam", "list-mfa-devices", "--user-name", username)
        if mfa:
            user_info["mfa_enabled"] = len(mfa.get("MFADevices", [])) > 0

        # Check access keys
        keys = aws_cmd("iam", "list-access-keys", "--user-name", username)
        if keys:
            user_info["access_keys"] = len(keys.get("AccessKeyMetadata", []))

        result["iam_users"].append(user_info)

# 4. Security Groups with 0.0.0.0/0
sgs = aws_cmd("ec2", "describe-security-groups")
if sgs:
    for sg in sgs.get("SecurityGroups", []):
        for perm in sg.get("IpPermissions", []):
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    result["security_groups_open"].append({
                        "group_id": sg.get("GroupId", ""),
                        "group_name": sg.get("GroupName", ""),
                        "port": perm.get("FromPort", "all"),
                        "protocol": perm.get("IpProtocol", ""),
                        "cidr": "0.0.0.0/0"
                    })

# 5. CloudTrail status
trails = aws_cmd("cloudtrail", "describe-trails")
if trails:
    result["cloudtrail_enabled"] = len(trails.get("trailList", [])) > 0
    if not result["cloudtrail_enabled"]:
        result["findings"].append({
            "type": "cloudtrail_disabled",
            "severity": "high",
            "description": "CloudTrail is not enabled. No audit logging of API activity."
        })

# Findings
if result["public_buckets"]:
    result["findings"].append({
        "type": "s3_public_access",
        "severity": "critical",
        "description": f"{len(result['public_buckets'])} S3 bucket(s) with public access",
        "buckets": [b["bucket"] for b in result["public_buckets"]]
    })

if result["security_groups_open"]:
    result["findings"].append({
        "type": "security_group_open_to_world",
        "severity": "high",
        "description": f"{len(result['security_groups_open'])} security group rule(s) open to 0.0.0.0/0",
        "groups": list(set(sg["group_id"] for sg in result["security_groups_open"]))
    })

no_mfa_users = [u["username"] for u in result["iam_users"] if not u.get("mfa_enabled", True)]
if no_mfa_users:
    result["findings"].append({
        "type": "iam_no_mfa",
        "severity": "medium",
        "description": f"{len(no_mfa_users)} IAM user(s) without MFA enabled",
        "users": no_mfa_users
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({
    "status": "ok",
    "buckets": len(result["s3_buckets"]),
    "public_buckets": len(result["public_buckets"]),
    "open_sgs": len(result["security_groups_open"]),
    "findings": len(result["findings"])
}))
PYEOF

echo "[aws_enum] Done. Results: ${OUTPUT_FILE}" >&2
