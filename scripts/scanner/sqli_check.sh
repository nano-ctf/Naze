#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Run SQL injection scan using sqlmap against target.

Arguments:
  target       Target URL
  output_dir   Directory to store results

Options:
  -T <scripts> Comma-separated tamper scripts (e.g., space2comment,between)
  -t <sec>     Request timeout in seconds [default: 30]
  -h           Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

TAMPER=""
TIMEOUT=30
TARGET=""
OUTPUT_DIR=""

while getopts ":T:t:h" opt; do
    case $opt in
        T) TAMPER="$OPTARG" ;;
        t) TIMEOUT="$OPTARG" ;;
        h) usage ;;
        :) echo "[ERROR] Option -$OPTARG requires an argument." >&2; exit 1 ;;
        \?) echo "[ERROR] Unknown option: -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))

TARGET="${1:-}"
OUTPUT_DIR="${2:-}"

if [[ -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    echo "[ERROR] target and output_dir are required." >&2
    usage
fi

# --- Tool check ---
if ! command -v sqlmap &>/dev/null; then
    echo "[ERROR] sqlmap is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/sqli_results.json"
SQLMAP_OUTPUT_DIR="$OUTPUT_DIR/sqlmap_data"
mkdir -p "$SQLMAP_OUTPUT_DIR"

# --- Build sqlmap command ---
SQLMAP_ARGS=(
    -u "$TARGET"
    --batch
    --risk=2
    --level=3
    --output-dir="$SQLMAP_OUTPUT_DIR"
    --forms
    --crawl=2
    --timeout="$TIMEOUT"
    --retries=2
    --threads=5
    --smart
)

if [[ -n "$TAMPER" ]]; then
    echo "[INFO] Using tamper scripts: $TAMPER" >&2
    SQLMAP_ARGS+=(--tamper="$TAMPER")
fi

echo "[INFO] Starting sqlmap scan against $TARGET" >&2
echo "[INFO] Output dir: $SQLMAP_OUTPUT_DIR" >&2

EXIT_CODE=0
sqlmap "${SQLMAP_ARGS[@]}" \
    >"$OUTPUT_DIR/sqlmap_stdout.log" \
    2>"$OUTPUT_DIR/sqlmap_stderr.log" || EXIT_CODE=$?

if [[ $EXIT_CODE -gt 1 ]]; then
    echo "[WARN] sqlmap exited with code $EXIT_CODE" >&2
    if [[ $EXIT_CODE -ge 4 ]]; then
        EXIT_CODE=4
    fi
fi

# --- Convert sqlmap results to JSON ---
python3 - <<'PYEOF' > "$RESULT_FILE"
import json
import os
import re
import sys

target = os.environ.get("TARGET", "")
sqlmap_output_dir = os.environ.get("SQLMAP_OUTPUT_DIR", "")
stdout_log = os.environ.get("STDOUT_LOG", "")

findings = []
databases = []
tables = []
vulnerable_params = []
injection_types = []

# Parse stdout log for findings
if os.path.exists(stdout_log):
    with open(stdout_log, 'r', errors='replace') as f:
        content = f.read()

    # Extract vulnerable parameters
    param_matches = re.findall(r"Parameter: ([^\s]+) \(([^)]+)\)", content)
    for param, method in param_matches:
        vulnerable_params.append({"parameter": param, "method": method})

    # Extract injection types
    type_matches = re.findall(r"Type: (.+)", content)
    injection_types = list(set(type_matches))

    # Extract databases
    db_matches = re.findall(r"\[\*\] (.+)", content)
    databases = list(set(db_matches))

    # Check for WAF detection
    waf_detected = "WAF/IPS" in content or "firewall" in content.lower()

    findings.append({
        "vulnerable_parameters": vulnerable_params,
        "injection_types": injection_types,
        "databases_found": databases,
        "waf_detected": waf_detected,
        "raw_log": stdout_log
    })

# Parse sqlmap session files if they exist
session_dir = os.path.join(sqlmap_output_dir)
if os.path.exists(session_dir):
    for root, dirs, files in os.walk(session_dir):
        for fname in files:
            if fname.endswith('.sqlite'):
                findings.append({"session_db": os.path.join(root, fname)})

output = {
    "scan_type": "sqli",
    "tool": "sqlmap",
    "target": target,
    "total_findings": len(vulnerable_params),
    "vulnerable_parameters": vulnerable_params,
    "injection_types": injection_types,
    "findings": findings,
    "meta": {
        "sqlmap_output_dir": sqlmap_output_dir,
        "tamper_scripts": os.environ.get("TAMPER", ""),
        "risk": 2,
        "level": 3
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

# Re-run python with env vars set
TARGET="$TARGET" SQLMAP_OUTPUT_DIR="$SQLMAP_OUTPUT_DIR" \
    STDOUT_LOG="$OUTPUT_DIR/sqlmap_stdout.log" TAMPER="$TAMPER" \
    python3 - <<'PYEOF' > "$RESULT_FILE"
import json
import os
import re

target = os.environ.get("TARGET", "")
sqlmap_output_dir = os.environ.get("SQLMAP_OUTPUT_DIR", "")
stdout_log = os.environ.get("STDOUT_LOG", "")
tamper = os.environ.get("TAMPER", "")

vulnerable_params = []
injection_types = []
databases = []
waf_detected = False

if os.path.exists(stdout_log):
    with open(stdout_log, 'r', errors='replace') as f:
        content = f.read()

    param_matches = re.findall(r"Parameter: ([^\s]+) \(([^)]+)\)", content)
    for param, method in param_matches:
        vulnerable_params.append({"parameter": param, "method": method})

    type_matches = re.findall(r"Type: (.+)", content)
    injection_types = list(set(t.strip() for t in type_matches))

    db_section = re.findall(r"\[\*\] (.+)", content)
    databases = list(set(d.strip() for d in db_section))

    waf_detected = bool(re.search(r"WAF|IPS|firewall", content, re.IGNORECASE))

output = {
    "scan_type": "sqli",
    "tool": "sqlmap",
    "target": target,
    "total_findings": len(vulnerable_params),
    "vulnerable_parameters": vulnerable_params,
    "injection_types": injection_types,
    "databases_found": databases,
    "waf_detected": waf_detected,
    "meta": {
        "sqlmap_output_dir": sqlmap_output_dir,
        "tamper_scripts": tamper,
        "risk": 2,
        "level": 3,
        "timeout": int(os.environ.get("TIMEOUT", "30")),
        "logs": {
            "stdout": stdout_log,
            "stderr": stdout_log.replace("stdout", "stderr")
        }
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit $EXIT_CODE
