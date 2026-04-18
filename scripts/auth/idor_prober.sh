#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test for Insecure Direct Object Reference (IDOR) vulnerabilities.

Arguments:
  target       Target URL containing an ID (e.g., https://api.example.com/users/123)
  output_dir   Directory to store results

Options:
  -A <token_a>  Account A bearer token (legitimate owner)
  -B <token_b>  Account B bearer token (attacker)
  -a <cookie_a> Account A cookie string
  -b <cookie_b> Account B cookie string
  -m <method>   HTTP method [default: GET]
  -d <data>     Request body data
  -H <header>   Extra header (can be specified multiple times)
  -n            Skip numeric ID variants (±1, ±10, ±100)
  -h            Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

TOKEN_A=""
TOKEN_B=""
COOKIE_A=""
COOKIE_B=""
METHOD="GET"
POST_DATA=""
EXTRA_HEADERS=()
SKIP_NUMERIC=false
TARGET=""
OUTPUT_DIR=""

while getopts ":A:B:a:b:m:d:H:nh" opt; do
    case $opt in
        A) TOKEN_A="$OPTARG" ;;
        B) TOKEN_B="$OPTARG" ;;
        a) COOKIE_A="$OPTARG" ;;
        b) COOKIE_B="$OPTARG" ;;
        m) METHOD="${OPTARG^^}" ;;
        d) POST_DATA="$OPTARG" ;;
        H) EXTRA_HEADERS+=("-H" "$OPTARG") ;;
        n) SKIP_NUMERIC=true ;;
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
RESULT_FILE="$OUTPUT_DIR/idor_results.json"
RESPONSES_DIR="$OUTPUT_DIR/idor_responses"
mkdir -p "$RESPONSES_DIR"

# --- Extract ID from URL ---
EXTRACTED_ID=$(python3 -c "
import re
url = '$TARGET'
# Match numeric ID
m = re.search(r'/(\d+)(?:/|\?|$)', url)
if m:
    print(m.group(1))
    exit()
# Match UUID
m = re.search(r'/([0-9a-f-]{36})(?:/|\?|$)', url, re.IGNORECASE)
if m:
    print(m.group(1))
    exit()
# Match alphanumeric ID
m = re.search(r'/([a-zA-Z0-9_-]{4,})(?:/|\?|$)', url)
if m:
    print(m.group(1))
" 2>/dev/null || true)

echo "[INFO] Target URL: $TARGET" >&2
echo "[INFO] Extracted ID: ${EXTRACTED_ID:-none}" >&2

# Build base curl args
make_curl_args() {
    local TOKEN="${1:-}"
    local COOKIE="${2:-}"
    local ARGS=(-s -m 30 -D - "${EXTRA_HEADERS[@]}")
    [[ -n "$TOKEN" ]] && ARGS+=(-H "Authorization: Bearer $TOKEN")
    [[ -n "$COOKIE" ]] && ARGS+=(-b "$COOKIE")
    [[ "$METHOD" != "GET" ]] && ARGS+=(-X "$METHOD")
    [[ -n "$POST_DATA" ]] && ARGS+=(-d "$POST_DATA")
    echo "${ARGS[@]}"
}

do_request() {
    local LABEL="$1"
    local URL="$2"
    local TOKEN="${3:-}"
    local COOKIE="${4:-}"

    local RESP_FILE="$RESPONSES_DIR/${LABEL}_resp.txt"
    local BODY_FILE="$RESPONSES_DIR/${LABEL}_body.txt"

    local CURL_ARGS
    read -ra CURL_ARGS <<< "$(make_curl_args "$TOKEN" "$COOKIE")"

    local HTTP_CODE
    HTTP_CODE=$(curl "${CURL_ARGS[@]}" \
        -o "$BODY_FILE" \
        -w "%{http_code}" \
        "$URL" > "$RESP_FILE" 2>/dev/null || echo "000")

    local BODY_SIZE
    BODY_SIZE=$(wc -c < "$BODY_FILE" 2>/dev/null || echo 0)

    echo "$HTTP_CODE|$BODY_SIZE|$BODY_FILE|$RESP_FILE"
}

# Compare two responses
compare_responses() {
    local BODY_A="$1"
    local BODY_B="$2"
    python3 - <<PYEOF
import json, sys

def load_json_or_text(path):
    try:
        with open(path) as f:
            content = f.read()
        try:
            return json.loads(content), "json"
        except:
            return content, "text"
    except:
        return None, "error"

a, a_type = load_json_or_text("$BODY_A")
b, b_type = load_json_or_text("$BODY_B")

if a is None or b is None:
    print("error")
elif a == b:
    print("identical")
elif a_type == "json" and b_type == "json":
    # Check if same keys but different sensitive values
    if isinstance(a, dict) and isinstance(b, dict):
        shared_keys = set(a.keys()) & set(b.keys())
        sensitive_keys = {'id', 'user_id', 'email', 'username', 'name', 'token', 'secret', 'password'}
        diff_sens = [k for k in shared_keys & sensitive_keys if a.get(k) != b.get(k)]
        if diff_sens:
            print(f"different_sensitive:{','.join(diff_sens)}")
        else:
            print("different_non_sensitive")
    else:
        print("different")
else:
    print("different")
PYEOF
}

FINDINGS=()

# --- Phase 1: Legitimate request with Account A ---
echo "[INFO] Phase 1: Making legitimate request with Account A..." >&2
A_RESULT=$(do_request "account_a" "$TARGET" "$TOKEN_A" "$COOKIE_A")
A_CODE=$(echo "$A_RESULT" | cut -d'|' -f1)
A_SIZE=$(echo "$A_RESULT" | cut -d'|' -f2)
A_BODY=$(echo "$A_RESULT" | cut -d'|' -f3)
echo "[INFO] Account A response: HTTP $A_CODE, Size: $A_SIZE" >&2

# --- Phase 2: Account B accesses same resource ---
echo "[INFO] Phase 2: Account B accessing same resource..." >&2
B_RESULT=$(do_request "account_b" "$TARGET" "$TOKEN_B" "$COOKIE_B")
B_CODE=$(echo "$B_RESULT" | cut -d'|' -f1)
B_SIZE=$(echo "$B_RESULT" | cut -d'|' -f2)
B_BODY=$(echo "$B_RESULT" | cut -d'|' -f3)
echo "[INFO] Account B response: HTTP $B_CODE, Size: $B_SIZE" >&2

B_IDOR=false
B_COMPARISON="n/a"
if [[ "$B_CODE" == "200" || "$B_CODE" == "201" ]]; then
    B_COMPARISON=$(compare_responses "$A_BODY" "$B_BODY" 2>/dev/null || echo "error")
    if [[ "$B_COMPARISON" != "error" && "$A_CODE" == "200" ]]; then
        B_IDOR=true
        echo "[CRITICAL] IDOR detected! Account B accessed Account A's resource (HTTP $B_CODE)" >&2
    fi
fi

FINDING="{\"test\": \"account_b_access\", \"target_url\": $(python3 -c "import json; print(json.dumps('$TARGET'))"), \"account_a_code\": \"$A_CODE\", \"account_b_code\": \"$B_CODE\", \"idor_detected\": $B_IDOR, \"response_comparison\": \"$B_COMPARISON\"}"
FINDINGS+=("$FINDING")

# --- Phase 3: Unauthenticated access ---
echo "[INFO] Phase 3: Testing unauthenticated access..." >&2
UNAUTH_RESULT=$(do_request "unauthenticated" "$TARGET" "" "")
UNAUTH_CODE=$(echo "$UNAUTH_RESULT" | cut -d'|' -f1)
UNAUTH_SIZE=$(echo "$UNAUTH_RESULT" | cut -d'|' -f2)
echo "[INFO] Unauthenticated response: HTTP $UNAUTH_CODE, Size: $UNAUTH_SIZE" >&2

UNAUTH_IDOR=false
[[ "$UNAUTH_CODE" == "200" && "$A_CODE" == "200" ]] && UNAUTH_IDOR=true

FINDING="{\"test\": \"unauthenticated_access\", \"target_url\": $(python3 -c "import json; print(json.dumps('$TARGET'))"), \"http_code\": \"$UNAUTH_CODE\", \"idor_detected\": $UNAUTH_IDOR}"
FINDINGS+=("$FINDING")

# --- Phase 4: Numeric ID variants ---
if [[ "$SKIP_NUMERIC" == "false" && -n "$EXTRACTED_ID" ]]; then
    if [[ "$EXTRACTED_ID" =~ ^[0-9]+$ ]]; then
        echo "[INFO] Phase 4: Testing numeric ID variants (±1, ±10, ±100)..." >&2

        for OFFSET in -1 +1 -10 +10 -100 +100; do
            NEW_ID=$(python3 -c "
id_val = int('$EXTRACTED_ID')
offset = $OFFSET
new_id = id_val + offset
if new_id > 0:
    print(new_id)
" 2>/dev/null || true)
            [[ -z "$NEW_ID" ]] && continue

            NEW_URL="${TARGET/$EXTRACTED_ID/$NEW_ID}"
            echo "[INFO] Testing ID variant: $NEW_ID (offset $OFFSET)" >&2

            # Test with Account B token
            VARIANT_RESULT=$(do_request "id_${NEW_ID}" "$NEW_URL" "$TOKEN_B" "$COOKIE_B")
            VARIANT_CODE=$(echo "$VARIANT_RESULT" | cut -d'|' -f1)
            VARIANT_SIZE=$(echo "$VARIANT_RESULT" | cut -d'|' -f2)
            VARIANT_BODY=$(echo "$VARIANT_RESULT" | cut -d'|' -f3)

            VARIANT_IDOR=false
            [[ "$VARIANT_CODE" == "200" ]] && VARIANT_IDOR=true

            FINDING="{\"test\": \"numeric_id_variant\", \"original_id\": \"$EXTRACTED_ID\", \"test_id\": \"$NEW_ID\", \"offset\": $OFFSET, \"url\": $(python3 -c "import json; print(json.dumps('$NEW_URL'))"), \"http_code\": \"$VARIANT_CODE\", \"response_size\": $VARIANT_SIZE, \"idor_detected\": $VARIANT_IDOR}"
            FINDINGS+=("$FINDING")
        done
    fi
fi

# --- Build final JSON ---
python3 - <<PYEOF > "$RESULT_FILE"
import json
import os

findings_raw = r"""$(printf '%s\n' "${FINDINGS[@]:-}")"""
findings = []

for line in findings_raw.splitlines():
    line = line.strip()
    if line.startswith("{"):
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            pass

idor_detected = [f for f in findings if f.get("idor_detected")]

output = {
    "scan_type": "idor",
    "target": "$TARGET",
    "extracted_id": "$EXTRACTED_ID" if "$EXTRACTED_ID" else None,
    "method": "$METHOD",
    "total_tests": len(findings),
    "idor_detected": len(idor_detected) > 0,
    "idor_count": len(idor_detected),
    "vulnerable_findings": idor_detected,
    "all_findings": findings,
    "meta": {
        "has_account_a": bool("$TOKEN_A" or "$COOKIE_A"),
        "has_account_b": bool("$TOKEN_B" or "$COOKIE_B"),
        "responses_dir": "$RESPONSES_DIR"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
