#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Run XSS scan using dalfox against target.

Arguments:
  target       Target URL
  output_dir   Directory to store results

Options:
  -p <file>    File containing reflected parameter list (one per line)
  -P <file>    Custom payload file
  -w           Enable WAF bypass mode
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

PARAM_FILE=""
PAYLOAD_FILE=""
WAF_BYPASS=false
TARGET=""
OUTPUT_DIR=""

while getopts ":p:P:wh" opt; do
    case $opt in
        p) PARAM_FILE="$OPTARG" ;;
        P) PAYLOAD_FILE="$OPTARG" ;;
        w) WAF_BYPASS=true ;;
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
if ! command -v dalfox &>/dev/null; then
    echo "[ERROR] dalfox is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v jq &>/dev/null; then
    echo "[ERROR] jq is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/xss_results.json"
RAW_FILE="$OUTPUT_DIR/dalfox_raw.json"

# --- Build dalfox command ---
DALFOX_ARGS=(url "$TARGET" --silence --format json --output "$RAW_FILE")

if [[ -n "$PAYLOAD_FILE" ]]; then
    if [[ ! -f "$PAYLOAD_FILE" ]]; then
        echo "[ERROR] Payload file not found: $PAYLOAD_FILE" >&2
        exit 1
    fi
    DALFOX_ARGS+=(--custom-payload "$PAYLOAD_FILE")
fi

if [[ "$WAF_BYPASS" == "true" ]]; then
    echo "[INFO] WAF bypass mode enabled" >&2
    DALFOX_ARGS+=(--waf-evasion --delay 200 --timeout 30)
fi

DALFOX_ARGS+=(--timeout 30 --worker 10)

echo "[INFO] Starting dalfox XSS scan against $TARGET" >&2

# --- Run dalfox for main target ---
EXIT_CODE=0
dalfox "${DALFOX_ARGS[@]}" 2>"$OUTPUT_DIR/dalfox_stderr.log" || EXIT_CODE=$?

FINDINGS=[]

if [[ $EXIT_CODE -ne 0 && $EXIT_CODE -ne 1 ]]; then
    echo "[WARN] dalfox exited with code $EXIT_CODE" >&2
fi

# --- Run dalfox for reflected params if provided ---
PARAM_FINDINGS=[]
if [[ -n "$PARAM_FILE" && -f "$PARAM_FILE" ]]; then
    echo "[INFO] Testing reflected parameters from: $PARAM_FILE" >&2
    PARAM_RAW="$OUTPUT_DIR/dalfox_params_raw.json"

    while IFS= read -r param || [[ -n "$param" ]]; do
        [[ -z "$param" || "$param" == \#* ]] && continue
        PARAM_DALFOX_ARGS=(url "$TARGET" --silence --format json --data "param=$param")
        if [[ "$WAF_BYPASS" == "true" ]]; then
            PARAM_DALFOX_ARGS+=(--waf-evasion)
        fi
        PARAM_EXIT=0
        dalfox "${PARAM_DALFOX_ARGS[@]}" >> "$PARAM_RAW" 2>/dev/null || PARAM_EXIT=$?
    done < "$PARAM_FILE"
fi

# --- Parse raw JSON output ---
python3 - <<PYEOF > "$RESULT_FILE"
import json, os

raw_file = "$RAW_FILE"
param_raw = "$OUTPUT_DIR/dalfox_params_raw.json"
findings = []

def load_json_file(path):
    results = []
    if not os.path.exists(path):
        return results
    with open(path, 'r') as f:
        content = f.read().strip()
        if not content:
            return results
        # dalfox may output JSON array or JSONL
        try:
            data = json.loads(content)
            if isinstance(data, list):
                results.extend(data)
            else:
                results.append(data)
        except json.JSONDecodeError:
            for line in content.splitlines():
                line = line.strip()
                if line:
                    try:
                        results.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    return results

findings.extend(load_json_file(raw_file))
findings.extend(load_json_file(param_raw))

output = {
    "scan_type": "xss",
    "tool": "dalfox",
    "target": "$TARGET",
    "waf_bypass": "$WAF_BYPASS" == "true",
    "total_findings": len(findings),
    "findings": findings,
    "meta": {
        "param_file": "$PARAM_FILE" if "$PARAM_FILE" else None,
        "payload_file": "$PAYLOAD_FILE" if "$PAYLOAD_FILE" else None
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
