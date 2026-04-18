#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test for web cache poisoning via unkeyed headers.

Arguments:
  target       Target URL
  output_dir   Directory to store results

Options:
  -c <value>   Canary value for detection [default: auto-generated]
  -H <header>  Extra header (can be specified multiple times)
  -A <token>   Auth token (Bearer)
  -C <cookie>  Cookie string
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

CANARY=""
EXTRA_HEADERS=()
AUTH_TOKEN=""
COOKIE=""
TARGET=""
OUTPUT_DIR=""

while getopts ":c:H:A:C:h" opt; do
    case $opt in
        c) CANARY="$OPTARG" ;;
        H) EXTRA_HEADERS+=("-H" "$OPTARG") ;;
        A) AUTH_TOKEN="$OPTARG" ;;
        C) COOKIE="$OPTARG" ;;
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
RESULT_FILE="$OUTPUT_DIR/cache_poison_results.json"
RESPONSES_DIR="$OUTPUT_DIR/cache_responses"
mkdir -p "$RESPONSES_DIR"

# Auto-generate canary if not provided
if [[ -z "$CANARY" ]]; then
    CANARY="cache-canary-$(date +%s)-$$"
fi
echo "[INFO] Using canary value: $CANARY" >&2

# Build common curl args
CURL_ARGS=(-s -m 30 -D -)
[[ -n "$AUTH_TOKEN" ]] && CURL_ARGS+=(-H "Authorization: Bearer $AUTH_TOKEN")
[[ -n "$COOKIE" ]] && CURL_ARGS+=(-b "$COOKIE")
CURL_ARGS+=("${EXTRA_HEADERS[@]}")

# --- Baseline (no injection) ---
BASELINE_FILE="$RESPONSES_DIR/baseline_headers.txt"
curl "${CURL_ARGS[@]}" -o "$RESPONSES_DIR/baseline_body.txt" "$TARGET" > "$BASELINE_FILE" 2>/dev/null || true
BASELINE_CACHE=$(grep -i 'cache' "$BASELINE_FILE" 2>/dev/null | head -5 || true)
echo "[INFO] Baseline cache headers: $BASELINE_CACHE" >&2

# --- Unkeyed headers to test ---
declare -A UNKEYED_HEADERS=(
    ["X-Forwarded-Host"]="$CANARY"
    ["X-Forwarded-Scheme"]="https://$CANARY"
    ["X-Original-URL"]="https://$CANARY/poison"
    ["X-Rewrite-URL"]="https://$CANARY/poison"
    ["X-Forwarded-Server"]="$CANARY"
    ["X-Forwarded-For"]="$CANARY"
    ["X-Host"]="$CANARY"
    ["X-Custom-IP-Authorization"]="127.0.0.1"
    ["Forwarded"]="host=$CANARY"
    ["X-HTTP-Method-Override"]="PURGE"
    ["X-Forwarded-Port"]="1337"
    ["X-Forwarded-Proto"]="http"
    ["X-Original-Host"]="$CANARY"
    ["X-Forwarded-Prefix"]="/$CANARY"
    ["Trailer"]="$CANARY"
    ["Transfer-Encoding"]="chunked"
    ["X-Amz-Target"]="$CANARY"
    ["X-RW-Base"]="$CANARY"
)

FINDINGS=()
IDX=0

echo "[INFO] Testing ${#UNKEYED_HEADERS[@]} unkeyed headers..." >&2

for HDR in "${!UNKEYED_HEADERS[@]}"; do
    HDR_VALUE="${UNKEYED_HEADERS[$HDR]}"
    IDX=$((IDX + 1))

    # --- First request: inject canary ---
    INJECT_HEADERS_FILE="$RESPONSES_DIR/inject_${IDX}_headers.txt"
    INJECT_BODY_FILE="$RESPONSES_DIR/inject_${IDX}_body.txt"

    curl "${CURL_ARGS[@]}" \
        -H "$HDR: $HDR_VALUE" \
        -o "$INJECT_BODY_FILE" \
        "$TARGET" > "$INJECT_HEADERS_FILE" 2>/dev/null || true

    INJECT_HEADERS=$(cat "$INJECT_HEADERS_FILE" 2>/dev/null || true)
    INJECT_BODY=$(cat "$INJECT_BODY_FILE" 2>/dev/null || true)

    # Check reflection in response
    REFLECTED_IN_HEADERS=false
    REFLECTED_IN_BODY=false
    [[ "$INJECT_HEADERS" == *"$CANARY"* ]] && REFLECTED_IN_HEADERS=true
    [[ "$INJECT_BODY" == *"$CANARY"* ]] && REFLECTED_IN_BODY=true

    # Extract cache headers
    CACHE_CONTROL=$(grep -i "^cache-control:" "$INJECT_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)
    AGE=$(grep -i "^age:" "$INJECT_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)
    CF_CACHE=$(grep -i "^cf-cache-status:" "$INJECT_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)
    X_CACHE=$(grep -i "^x-cache:" "$INJECT_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)
    VARY=$(grep -i "^vary:" "$INJECT_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)

    # Determine if response may be cached
    IS_CACHEABLE=false
    if echo "$CACHE_CONTROL" | grep -qiE "public|max-age=[1-9]" 2>/dev/null; then
        IS_CACHEABLE=true
    fi
    if echo "$CF_CACHE" | grep -qi "HIT\|MISS" 2>/dev/null; then
        IS_CACHEABLE=true
    fi

    # --- Second request: verify cache hit (without canary) ---
    sleep 0.5
    VERIFY_HEADERS_FILE="$RESPONSES_DIR/verify_${IDX}_headers.txt"
    VERIFY_BODY_FILE="$RESPONSES_DIR/verify_${IDX}_body.txt"

    curl "${CURL_ARGS[@]}" \
        -o "$VERIFY_BODY_FILE" \
        "$TARGET" > "$VERIFY_HEADERS_FILE" 2>/dev/null || true

    VERIFY_BODY=$(cat "$VERIFY_BODY_FILE" 2>/dev/null || true)
    VERIFY_CF_CACHE=$(grep -i "^cf-cache-status:" "$VERIFY_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)
    VERIFY_X_CACHE=$(grep -i "^x-cache:" "$VERIFY_HEADERS_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r' || true)

    CACHE_HIT=false
    [[ "$VERIFY_CF_CACHE" == *"HIT"* ]] && CACHE_HIT=true
    [[ "$VERIFY_X_CACHE" == *"HIT"* ]] && CACHE_HIT=true

    # Cache poisoning detected if canary is in verify response
    POISON_CONFIRMED=false
    if [[ "$VERIFY_BODY" == *"$CANARY"* ]]; then
        POISON_CONFIRMED=true
        echo "[CRITICAL] Cache poisoning confirmed via $HDR!" >&2
    fi

    # Potential (not confirmed) if header reflects in first response and response is cacheable
    POTENTIAL_POISON=false
    if [[ ("$REFLECTED_IN_HEADERS" == "true" || "$REFLECTED_IN_BODY" == "true") && "$IS_CACHEABLE" == "true" ]]; then
        POTENTIAL_POISON=true
        echo "[WARN] Potential cache poisoning via $HDR (reflected + cacheable)" >&2
    fi

    FINDING="{
  \"header\": \"$HDR\",
  \"canary_value\": $(python3 -c "import json; print(json.dumps('$HDR_VALUE'))"),
  \"reflected_in_headers\": $REFLECTED_IN_HEADERS,
  \"reflected_in_body\": $REFLECTED_IN_BODY,
  \"is_cacheable\": $IS_CACHEABLE,
  \"cache_hit_on_verify\": $CACHE_HIT,
  \"poison_confirmed\": $POISON_CONFIRMED,
  \"potential_poison\": $POTENTIAL_POISON,
  \"cache_control\": $(python3 -c "import json; print(json.dumps('$CACHE_CONTROL'.strip()))"),
  \"vary_header\": $(python3 -c "import json; print(json.dumps('$VARY'.strip()))"),
  \"cf_cache_status\": $(python3 -c "import json; print(json.dumps('$CF_CACHE'.strip()))"),
  \"x_cache\": $(python3 -c "import json; print(json.dumps('$X_CACHE'.strip()))")
}"
    FINDINGS+=("$FINDING")
done

# --- Build final JSON ---
python3 - <<PYEOF > "$RESULT_FILE"
import json
import os

findings_raw = r"""$(printf '%s\n' "${FINDINGS[@]:-}")"""
findings = []
current = ""

# Parse JSON objects from multi-line raw output
depth = 0
for line in findings_raw.splitlines():
    line = line.rstrip()
    depth += line.count("{") - line.count("}")
    current += line + "\n"
    if depth == 0 and current.strip():
        try:
            obj = json.loads(current.strip())
            findings.append(obj)
        except json.JSONDecodeError:
            pass
        current = ""

confirmed = [f for f in findings if f.get("poison_confirmed")]
potential = [f for f in findings if f.get("potential_poison") and not f.get("poison_confirmed")]
reflected = [f for f in findings if f.get("reflected_in_body") or f.get("reflected_in_headers")]

output = {
    "scan_type": "cache_poisoning",
    "target": "$TARGET",
    "canary": "$CANARY",
    "headers_tested": len(findings),
    "poison_confirmed": len(confirmed) > 0,
    "potential_poison_count": len(potential),
    "reflected_headers": [f["header"] for f in reflected],
    "confirmed_findings": confirmed,
    "potential_findings": potential,
    "all_findings": findings,
    "meta": {
        "responses_dir": "$RESPONSES_DIR"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
