#!/usr/bin/env bash
set -euo pipefail

# policy_audit.sh - Audit Active Directory password policy
# Usage: policy_audit.sh <dc_ip> <domain> <output_dir> [username] [password_env_var]

usage() {
  cat <<EOF
Usage: $(basename "$0") <dc_ip> <domain> <output_dir> [username] [password_env_var]

Arguments:
  dc_ip            Domain Controller IP
  domain           AD domain name
  output_dir       Directory to write results
  username         Domain username (optional)
  password_env_var Env var name holding password (optional)

Checks: password length, complexity, lockout threshold, max age.
Flags weak policies (length < 12, no complexity, no lockout).

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 3 ]]; then
  usage >&2
  exit 1
fi

DC_IP="$1"
DOMAIN="$2"
OUTPUT_DIR="$3"
USERNAME="${4:-}"
PASSWORD_ENV="${5:-}"
PASSWORD=""

if [[ -n "$PASSWORD_ENV" ]]; then
  PASSWORD="${!PASSWORD_ENV:-}"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}/policy_audit.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[policy_audit] Auditing password policy on ${DC_IP} (${DOMAIN})..." >&2

python3 - "$DC_IP" "$DOMAIN" "$OUTPUT_FILE" "$NOW" "$USERNAME" "$PASSWORD" "$OUTPUT_DIR" <<'PYEOF'
import subprocess, json, sys, re, os

dc_ip = sys.argv[1]
domain = sys.argv[2]
output_file = sys.argv[3]
scan_time = sys.argv[4]
username = sys.argv[5]
password = sys.argv[6]
output_dir = sys.argv[7]

result = {
    "dc_ip": dc_ip,
    "domain": domain,
    "scan_time": scan_time,
    "password_policy": {
        "min_length": None,
        "complexity_required": None,
        "lockout_threshold": None,
        "lockout_duration_mins": None,
        "lockout_observation_mins": None,
        "max_age_days": None,
        "min_age_days": None,
        "history_length": None
    },
    "source": "unknown",
    "findings": []
}

authenticated = bool(username and password)
base_dn = ",".join(f"DC={p}" for p in domain.split("."))

policy_found = False

# 1. Try LDAP query for domain password policy
if authenticated:
    try:
        cmd = ["ldapsearch", "-x", "-H", f"ldap://{dc_ip}",
               "-D", f"{username}@{domain}", "-w", password,
               "-b", base_dn, "(objectClass=domain)",
               "minPwdLength", "pwdProperties", "lockoutThreshold",
               "lockoutDuration", "lockOutObservationWindow",
               "maxPwdAge", "minPwdAge", "pwdHistoryLength"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)

        if out.returncode == 0 and "minPwdLength" in out.stdout:
            result["source"] = "ldap"
            policy_found = True
            for line in out.stdout.split("\n"):
                line = line.strip()
                if line.startswith("minPwdLength:"):
                    result["password_policy"]["min_length"] = int(line.split(":")[-1].strip())
                elif line.startswith("pwdProperties:"):
                    props = int(line.split(":")[-1].strip())
                    result["password_policy"]["complexity_required"] = bool(props & 1)
                elif line.startswith("lockoutThreshold:"):
                    result["password_policy"]["lockout_threshold"] = int(line.split(":")[-1].strip())
                elif line.startswith("lockoutDuration:"):
                    # AD stores as negative 100ns intervals
                    val = int(line.split(":")[-1].strip())
                    if val < 0:
                        result["password_policy"]["lockout_duration_mins"] = abs(val) // 600000000
                elif line.startswith("maxPwdAge:"):
                    val = int(line.split(":")[-1].strip())
                    if val < 0:
                        result["password_policy"]["max_age_days"] = abs(val) // 864000000000
                elif line.startswith("pwdHistoryLength:"):
                    result["password_policy"]["history_length"] = int(line.split(":")[-1].strip())
    except Exception:
        pass

# 2. Try crackmapexec/netexec
if not policy_found:
    for tool in ["netexec", "crackmapexec"]:
        try:
            cmd = [tool, "smb", dc_ip, "--pass-pol"]
            if authenticated:
                cmd.extend(["-u", username, "-p", password])
            else:
                cmd.extend(["-u", "", "-p", ""])
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)

            if out.returncode == 0 and "Minimum password length" in out.stdout:
                result["source"] = tool
                policy_found = True
                for line in out.stdout.split("\n"):
                    if "Minimum password length" in line:
                        m = re.search(r'(\d+)', line)
                        if m:
                            result["password_policy"]["min_length"] = int(m.group(1))
                    elif "Account Lockout Threshold" in line:
                        m = re.search(r'(\d+)', line)
                        if m:
                            result["password_policy"]["lockout_threshold"] = int(m.group(1))
                    elif "Password Complexity" in line:
                        result["password_policy"]["complexity_required"] = "enabled" in line.lower() or "1" in line
                    elif "Maximum password age" in line:
                        m = re.search(r'(\d+)', line)
                        if m:
                            result["password_policy"]["max_age_days"] = int(m.group(1))
                break
        except Exception:
            continue

# 3. Fallback: enum4linux-ng
if not policy_found:
    try:
        cmd = ["enum4linux-ng", "-P", dc_ip]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if "min_pwd_length" in out.stdout.lower():
            result["source"] = "enum4linux-ng"
            policy_found = True
    except Exception:
        pass

# Analyze policy for weaknesses
pol = result["password_policy"]

if pol["min_length"] is not None and pol["min_length"] < 12:
    result["findings"].append({
        "type": "weak_password_length",
        "severity": "high" if pol["min_length"] < 8 else "medium",
        "description": f"Minimum password length is {pol['min_length']} characters (recommended: 12+)."
    })

if pol["complexity_required"] is False:
    result["findings"].append({
        "type": "no_complexity_requirement",
        "severity": "medium",
        "description": "Password complexity is not required. Passwords may be simple dictionary words."
    })

if pol["lockout_threshold"] is not None and pol["lockout_threshold"] == 0:
    result["findings"].append({
        "type": "no_account_lockout",
        "severity": "high",
        "description": "Account lockout is disabled. Brute force attacks are unrestricted."
    })
elif pol["lockout_threshold"] is not None and pol["lockout_threshold"] > 10:
    result["findings"].append({
        "type": "high_lockout_threshold",
        "severity": "medium",
        "description": f"Account lockout threshold is {pol['lockout_threshold']} (recommended: 5 or less)."
    })

if pol["max_age_days"] is not None and pol["max_age_days"] == 0:
    result["findings"].append({
        "type": "no_password_expiry",
        "severity": "low",
        "description": "Passwords never expire. Consider implementing password rotation."
    })

if pol["history_length"] is not None and pol["history_length"] < 5:
    result["findings"].append({
        "type": "short_password_history",
        "severity": "low",
        "description": f"Password history is {pol['history_length']} (recommended: 12+). Users can reuse recent passwords."
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "policy_found": policy_found,
                   "source": result["source"], "findings": len(result["findings"])}))
PYEOF

echo "[policy_audit] Done. Results: ${OUTPUT_FILE}" >&2
