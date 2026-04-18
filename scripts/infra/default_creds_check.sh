#!/usr/bin/env bash
set -euo pipefail

# default_creds_check.sh - Check common services for default credentials
# Usage: default_creds_check.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname to check
  output_dir  Directory to write results

Checks: SSH, FTP, MSSQL, MySQL, PostgreSQL, MongoDB, Redis, Tomcat, Jenkins.
Tools: hydra, nmap, curl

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

OUTPUT_FILE="${OUTPUT_DIR}/default_creds_check.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[default_creds] Checking default credentials on ${TARGET}..." >&2

# First do a quick port scan to see what's open
OPEN_PORTS=""
if command -v nmap &>/dev/null; then
  echo "[default_creds] Scanning for open service ports..." >&2
  set +e
  OPEN_PORTS="$(nmap -p 21,22,1433,3306,5432,6379,8080,8443,27017 --open -oG - "$TARGET" 2>/dev/null | grep 'Ports:' || true)"
  set -e
fi

python3 - "$TARGET" "$OUTPUT_FILE" "$NOW" "$OPEN_PORTS" "$OUTPUT_DIR" <<'PYEOF'
import subprocess, json, sys, os, re

target = sys.argv[1]
output_file = sys.argv[2]
scan_time = sys.argv[3]
open_ports_line = sys.argv[4]
output_dir = sys.argv[5]

result = {
    "target": target,
    "scan_time": scan_time,
    "checks_performed": [],
    "default_creds_found": [],
    "findings": []
}

def port_open(port):
    return str(port) in open_ports_line if open_ports_line else True

def run_cmd(cmd, timeout=15):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout + out.stderr, out.returncode
    except Exception as e:
        return str(e), -1

has_hydra = subprocess.run(["which", "hydra"], capture_output=True).returncode == 0
has_nmap = subprocess.run(["which", "nmap"], capture_output=True).returncode == 0

# Service checks: (service, port, cred_pairs)
checks = [
    ("ssh", 22, [("root", "root"), ("admin", "admin"), ("admin", "password")]),
    ("ftp", 21, [("anonymous", "")]),
    ("mssql", 1433, [("sa", "sa"), ("sa", "")]),
    ("mysql", 3306, [("root", ""), ("root", "root")]),
    ("postgres", 5432, [("postgres", "postgres")]),
]

for service, port, creds in checks:
    if not port_open(port):
        continue
    result["checks_performed"].append(service)

    for user, passwd in creds:
        if has_hydra:
            cmd = ["hydra", "-l", user, "-p", passwd, "-t", "1", "-w", "5",
                   "-s", str(port), target, service]
            out, rc = run_cmd(cmd, timeout=20)
            if "successfully completed" in out.lower() and "1 valid password" in out.lower():
                result["default_creds_found"].append({
                    "service": service, "port": port,
                    "username": user, "password": passwd if passwd else "(empty)",
                    "method": "hydra"
                })

# MongoDB no-auth check
if port_open(27017):
    result["checks_performed"].append("mongodb")
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((target, 27017))
        # Send isMaster command (minimal wire protocol)
        s.close()
        if has_nmap:
            out, rc = run_cmd(["nmap", "--script", "mongodb-info", "-p", "27017", target])
            if "mongodb-info" in out.lower() and "authorizationenabled" not in out.lower():
                result["default_creds_found"].append({
                    "service": "mongodb", "port": 27017,
                    "username": "(none)", "password": "(none)",
                    "method": "nmap", "note": "No authentication required"
                })
    except Exception:
        pass

# Redis no-auth check
if port_open(6379):
    result["checks_performed"].append("redis")
    out, rc = run_cmd(["redis-cli", "-h", target, "ping"], timeout=5)
    if "PONG" in out:
        result["default_creds_found"].append({
            "service": "redis", "port": 6379,
            "username": "(none)", "password": "(none)",
            "method": "redis-cli", "note": "No authentication required"
        })

# Tomcat manager
for tport in [8080, 8443]:
    if not port_open(tport):
        continue
    result["checks_performed"].append(f"tomcat:{tport}")
    scheme = "https" if tport == 8443 else "http"
    for user, passwd in [("tomcat", "tomcat"), ("admin", "admin"), ("manager", "manager")]:
        out, rc = run_cmd(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
                           "-u", f"{user}:{passwd}",
                           f"{scheme}://{target}:{tport}/manager/html"], timeout=10)
        if out.strip() == "200":
            result["default_creds_found"].append({
                "service": "tomcat", "port": tport,
                "username": user, "password": passwd, "method": "curl"
            })
            break

# Jenkins
if port_open(8080):
    result["checks_performed"].append("jenkins")
    out, rc = run_cmd(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
                        f"http://{target}:8080/script"], timeout=10)
    if out.strip() == "200":
        result["default_creds_found"].append({
            "service": "jenkins", "port": 8080,
            "username": "(none)", "password": "(none)",
            "method": "curl", "note": "Script console accessible without auth"
        })

# Build findings
for cred in result["default_creds_found"]:
    svc = cred["service"]
    severity = "critical" if svc in ("mssql", "postgres", "mongodb", "jenkins") else "high"
    result["findings"].append({
        "type": "default_credentials",
        "severity": severity,
        "service": svc,
        "port": cred["port"],
        "description": f"Default/no credentials on {svc} ({target}:{cred['port']}): "
                       f"{cred['username']}:{cred['password']}"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "checks": len(result["checks_performed"]),
                   "creds_found": len(result["default_creds_found"])}))
PYEOF

echo "[default_creds] Done. Results: ${OUTPUT_FILE}" >&2
