#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test for Server-Side Template Injection (SSTI) using polyglot payloads.

Arguments:
  target       Target URL (with parameters to test, e.g., http://site.com/page?name=FUZZ)
  output_dir   Directory to store results

Options:
  -p <params>  Comma-separated list of parameter names to test
  -m <method>  HTTP method: GET or POST [default: GET]
  -d <data>    POST data template (use FUZZ as placeholder)
  -H <header>  Extra header (can be specified multiple times)
  -h           Show this help message

Exit codes:
  0  Success (vulnerabilities found or scan completed)
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

PARAMS=""
METHOD="GET"
POST_DATA=""
EXTRA_HEADERS=()
TARGET=""
OUTPUT_DIR=""

while getopts ":p:m:d:H:h" opt; do
    case $opt in
        p) PARAMS="$OPTARG" ;;
        m) METHOD="${OPTARG^^}" ;;
        d) POST_DATA="$OPTARG" ;;
        H) EXTRA_HEADERS+=("-H" "$OPTARG") ;;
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
if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/ssti_results.json"
RESPONSES_DIR="$OUTPUT_DIR/ssti_responses"
mkdir -p "$RESPONSES_DIR"

# --- Polyglot SSTI payloads ---
# Each entry: "payload|description|expected_output"
declare -A PAYLOADS=(
    ["\${7*7}"]="Freemarker/Groovy|49"
    ["{{7*7}}"]="Jinja2/Twig/Pebble|49"
    ["#{7*7}"]="Spring EL/Thymeleaf|49"
    ["<%= 7*7 %>"]="ERB/EJS|49"
    ["\${7*7}\${7*7}"]="Freemarker double|4949"
    ["#set(\$x=7*7)\${x}"]="Velocity|49"
    ["{{7*'7'}}"]="Twig string multiply|7777777"
    ["{{config}}"]="Jinja2 config leak|"
    ["{{self}}"]="Jinja2 self object|"
    ["{php}echo 7*7;{/php}"]="Smarty|49"
    ["[#assign x=7*7][x]"]="FreeMarker assign|49"
    ["{7*7}"]="Generic|49"
)

# Engine fingerprinting based on error messages
declare -A ENGINE_PATTERNS=(
    ["Jinja2"]="jinja2\|TemplateNotFound\|jinja"
    ["Twig"]="Twig\|twig\|Twig_Error"
    ["FreeMarker"]="FreeMarker\|freemarker\|Template processing error"
    ["Velocity"]="velocity\|VelocityException"
    ["Smarty"]="Smarty\|smarty"
    ["Pebble"]="pebble\|PebbleException"
    ["Thymeleaf"]="thymeleaf\|Thymeleaf"
    ["ERB"]="ActionView::Template::Error\|erb"
)

echo "[INFO] Starting SSTI scan against $TARGET" >&2
echo "[INFO] Method: $METHOD" >&2

FINDINGS=()
SCAN_RESULTS=()

# --- Extract parameters to test ---
if [[ -n "$PARAMS" ]]; then
    IFS=',' read -ra PARAM_LIST <<< "$PARAMS"
else
    # Auto-detect parameters from URL
    QUERY_STRING=$(python3 -c "
from urllib.parse import urlparse, parse_qs
import sys
url = '$TARGET'
parsed = urlparse(url)
params = parse_qs(parsed.query)
print(','.join(params.keys()))
" 2>/dev/null || true)
    if [[ -n "$QUERY_STRING" ]]; then
        IFS=',' read -ra PARAM_LIST <<< "$QUERY_STRING"
    else
        PARAM_LIST=("FUZZ")
    fi
fi

echo "[INFO] Testing parameters: ${PARAM_LIST[*]}" >&2

# --- Baseline request ---
BASELINE_FILE="$RESPONSES_DIR/baseline.txt"
BASELINE_ARGS=(-s -o "$BASELINE_FILE" -w "%{http_code}" -m 30)
if [[ "$METHOD" == "POST" && -n "$POST_DATA" ]]; then
    BASELINE_ARGS+=(-X POST -d "$POST_DATA")
fi
BASELINE_ARGS+=("${EXTRA_HEADERS[@]}")
BASELINE_CODE=$(curl "${BASELINE_ARGS[@]}" "$TARGET" 2>/dev/null || echo "000")
BASELINE_SIZE=$(wc -c < "$BASELINE_FILE" 2>/dev/null || echo 0)

echo "[INFO] Baseline: HTTP $BASELINE_CODE, Size: ${BASELINE_SIZE} bytes" >&2

# --- Test each parameter with each payload ---
IDX=0
for PARAM in "${PARAM_LIST[@]}"; do
    for PAYLOAD in "${!PAYLOADS[@]}"; do
        PAYLOAD_INFO="${PAYLOADS[$PAYLOAD]}"
        EXPECTED=$(echo "$PAYLOAD_INFO" | cut -d'|' -f2)
        ENGINE_HINT=$(echo "$PAYLOAD_INFO" | cut -d'|' -f1)

        IDX=$((IDX + 1))
        RESP_FILE="$RESPONSES_DIR/resp_${IDX}.txt"

        # Build URL with payload
        ENCODED_PAYLOAD=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$PAYLOAD'))" 2>/dev/null || printf '%s' "$PAYLOAD")

        if [[ "$METHOD" == "GET" ]]; then
            if [[ "$TARGET" == *"FUZZ"* ]]; then
                TEST_URL="${TARGET/FUZZ/$ENCODED_PAYLOAD}"
            else
                # Append or replace param
                TEST_URL=$(python3 -c "
from urllib.parse import urlparse, urlencode, parse_qs
url = '$TARGET'
parsed = urlparse(url)
params = parse_qs(parsed.query, keep_blank_values=True)
params['$PARAM'] = ['$PAYLOAD']
new_query = urlencode(params, doseq=True)
print(parsed._replace(query=new_query).geturl())
" 2>/dev/null || echo "$TARGET?$PARAM=$ENCODED_PAYLOAD")
            fi
            HTTP_CODE=$(curl -s -o "$RESP_FILE" -w "%{http_code}" -m 30 "${EXTRA_HEADERS[@]}" "$TEST_URL" 2>/dev/null || echo "000")
        else
            if [[ -n "$POST_DATA" ]]; then
                SEND_DATA="${POST_DATA/FUZZ/$PAYLOAD}"
            else
                SEND_DATA="$PARAM=$PAYLOAD"
            fi
            HTTP_CODE=$(curl -s -o "$RESP_FILE" -w "%{http_code}" -m 30 \
                -X POST -d "$SEND_DATA" \
                "${EXTRA_HEADERS[@]}" "$TARGET" 2>/dev/null || echo "000")
        fi

        RESP_SIZE=$(wc -c < "$RESP_FILE" 2>/dev/null || echo 0)
        RESP_CONTENT=$(cat "$RESP_FILE" 2>/dev/null || true)

        # Check for SSTI indicators
        VULNERABLE=false
        CONFIDENCE="low"
        DETECTED_ENGINE=""
        EVIDENCE=""

        # Check if expected output "49" appears in response
        if [[ -n "$EXPECTED" && "$RESP_CONTENT" == *"$EXPECTED"* ]]; then
            VULNERABLE=true
            CONFIDENCE="high"
            EVIDENCE="Response contains expected arithmetic result: $EXPECTED"
            DETECTED_ENGINE="$ENGINE_HINT"
        fi

        # Check for error-based engine fingerprinting
        for ENGINE in "${!ENGINE_PATTERNS[@]}"; do
            PATTERN="${ENGINE_PATTERNS[$ENGINE]}"
            if echo "$RESP_CONTENT" | grep -qiE "$PATTERN" 2>/dev/null; then
                DETECTED_ENGINE="$ENGINE"
                if [[ "$VULNERABLE" == "false" ]]; then
                    CONFIDENCE="medium"
                    EVIDENCE="Error message reveals template engine: $ENGINE"
                fi
            fi
        done

        # Check response size difference (potential data leak)
        SIZE_DIFF=$((RESP_SIZE - BASELINE_SIZE))

        if [[ "$VULNERABLE" == "true" || ("$CONFIDENCE" == "medium" && -n "$DETECTED_ENGINE") ]]; then
            echo "[FOUND] Possible SSTI - Param: $PARAM, Payload: $PAYLOAD, Engine: $DETECTED_ENGINE" >&2
            SCAN_RESULTS+=("{
  \"parameter\": \"$PARAM\",
  \"payload\": $(python3 -c "import json; print(json.dumps('$PAYLOAD'))"),
  \"engine_hint\": \"$ENGINE_HINT\",
  \"detected_engine\": \"$DETECTED_ENGINE\",
  \"vulnerable\": $VULNERABLE,
  \"confidence\": \"$CONFIDENCE\",
  \"evidence\": $(python3 -c "import json; print(json.dumps('$EVIDENCE'))"),
  \"http_code\": \"$HTTP_CODE\",
  \"response_size\": $RESP_SIZE,
  \"size_diff\": $SIZE_DIFF,
  \"response_file\": \"$RESP_FILE\"
}")
        fi

    done
done

# --- Build final JSON output ---
python3 - <<PYEOF > "$RESULT_FILE"
import json
import os

results_raw = """${SCAN_RESULTS[*]:-}"""
findings = []

# Parse individual JSON objects
import re
objects = re.findall(r'\{[^{}]+\}', results_raw, re.DOTALL)
for obj in objects:
    try:
        findings.append(json.loads(obj))
    except json.JSONDecodeError:
        pass

vulnerable = [f for f in findings if f.get("vulnerable") or f.get("confidence") == "medium"]

output = {
    "scan_type": "ssti",
    "target": "$TARGET",
    "method": "$METHOD",
    "parameters_tested": "${PARAM_LIST[*]:-}".split(),
    "payloads_tested": ${#PAYLOADS[@]},
    "total_findings": len(findings),
    "vulnerable_count": len(vulnerable),
    "findings": findings,
    "meta": {
        "baseline_http_code": "$BASELINE_CODE",
        "baseline_size": $BASELINE_SIZE,
        "responses_dir": "$RESPONSES_DIR"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
echo "[INFO] Total findings: ${#SCAN_RESULTS[@]}" >&2
exit 0
