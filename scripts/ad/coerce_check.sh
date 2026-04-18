#!/usr/bin/env bash
set -euo pipefail

# coerce_check.sh - Check for authentication coercion vulnerabilities
# Usage: coerce_check.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname to check
  output_dir  Directory to write results

Checks: PetitPotam (MS-EFSRPC), PrinterBug (MS-RPRN), DFSCoerce (MS-DFSNM).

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

OUTPUT_FILE="${OUTPUT_DIR}/coerce_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[coerce_check] Checking authentication coercion on ${TARGET}..." >&2

python3 - "$TARGET" "$OUTPUT_FILE" "$NOW" "$OUTPUT_DIR" <<'PYEOF'
import subprocess, json, sys, os, re

target = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]
output_dir = sys.argv[4]

result = {
    "target": target,
    "scan_time": scan_time,
    "checks": [],
    "coercible_services": [],
    "findings": []
}

def run_cmd(cmd, timeout=20):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout + out.stderr, out.returncode
    except FileNotFoundError:
        return "tool_not_found", -1
    except subprocess.TimeoutExpired:
        return "timeout", -2
    except Exception as e:
        return str(e), -1

def has_tool(name):
    return subprocess.run(["which", name], capture_output=True).returncode == 0

# 1. Check MS-RPRN (Print Spooler / PrinterBug)
result["checks"].append("MS-RPRN (PrinterBug)")
rprn_vulnerable = False

# Try rpcdump to check if spooler pipe is available
out, rc = run_cmd(["python3", "-m", "impacket.rpcdump", target])
if rc == 0 and "MS-RPRN" in out:
    rprn_vulnerable = True

# Also check via nmap
if not rprn_vulnerable:
    out, rc = run_cmd(["nmap", "--script", "msrpc-enum", "-p", "135", target])
    if rc == 0 and ("spoolss" in out.lower() or "spooler" in out.lower()):
        rprn_vulnerable = True

if rprn_vulnerable:
    result["coercible_services"].append({
        "service": "MS-RPRN",
        "name": "PrinterBug / Print Spooler",
        "port": 445,
        "status": "potentially_vulnerable",
        "description": "Print Spooler service is running. Can be abused to coerce NTLM authentication."
    })

# 2. Check MS-EFSRPC (PetitPotam)
result["checks"].append("MS-EFSRPC (PetitPotam)")
efsrpc_vulnerable = False

if out and "MS-EFSR" in out:
    efsrpc_vulnerable = True

# Try rpcdump specifically for EFSRPC
out2, rc2 = run_cmd(["python3", "-m", "impacket.rpcdump", target, "-port", "445"])
if rc2 == 0 and "EFSR" in out2.upper():
    efsrpc_vulnerable = True

# Check named pipe
out3, rc3 = run_cmd(["nmap", "--script", "smb-enum-services", "-p", "445", target])
if "efsrpc" in (out3 or "").lower() or "lsarpc" in (out3 or "").lower():
    efsrpc_vulnerable = True

if efsrpc_vulnerable:
    result["coercible_services"].append({
        "service": "MS-EFSRPC",
        "name": "PetitPotam",
        "port": 445,
        "status": "potentially_vulnerable",
        "description": "EFS RPC interface accessible. PetitPotam coercion may be possible."
    })

# 3. Check MS-DFSNM (DFSCoerce)
result["checks"].append("MS-DFSNM (DFSCoerce)")
dfs_vulnerable = False

if out and "MS-DFSNM" in out:
    dfs_vulnerable = True

out4, rc4 = run_cmd(["nmap", "--script", "smb-enum-services", "-p", "445", target])
if "dfsnm" in (out4 or "").lower() or "netdfs" in (out4 or "").lower():
    dfs_vulnerable = True

if dfs_vulnerable:
    result["coercible_services"].append({
        "service": "MS-DFSNM",
        "name": "DFSCoerce",
        "port": 445,
        "status": "potentially_vulnerable",
        "description": "DFS namespace interface accessible. DFSCoerce authentication coercion may be possible."
    })

# Generate findings
for svc in result["coercible_services"]:
    severity = "high"
    if svc["service"] == "MS-EFSRPC":
        severity = "critical"  # PetitPotam is most commonly exploited
    result["findings"].append({
        "type": f"coerce_{svc['service'].lower().replace('-', '_')}",
        "severity": severity,
        "description": f"{svc['name']} ({svc['service']}): {svc['description']}. "
                       "Can be chained with NTLM relay for privilege escalation."
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "checks": len(result["checks"]),
                   "coercible": len(result["coercible_services"])}))
PYEOF

echo "[coerce_check] Done. Results: ${OUTPUT_FILE}" >&2
