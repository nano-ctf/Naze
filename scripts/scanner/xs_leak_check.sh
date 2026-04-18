#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for XS-Leaks"
  echo "  output_dir - Directory for output files"
  echo ""
  echo "Environment variables:"
  echo "  BB_SESSION_COOKIE - Session cookie for authenticated requests"
  echo ""
  echo "Exit codes:"
  echo "  0 - Success"
  echo "  1 - General error"
  echo "  3 - Rate limited"
  echo "  4 - Tool crash"
  echo "  5 - Fatal error"
  exit 1
}

[ $# -lt 2 ] && usage

TARGET="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl jq; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [[ "$TARGET" != http* ]]; then
  TARGET="https://$TARGET"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FINDINGS=()

SESSION_COOKIE="${BB_SESSION_COOKIE:-}"
SAMPLE_SIZE=20

# Authenticated curl command
auth_curl() {
  local url="$1"
  shift
  local extra=("$@")
  if [ -n "$SESSION_COOKIE" ]; then
    curl -sk -m 15 -H "Cookie: $SESSION_COOKIE" "${extra[@]}" "$url" 2>/dev/null || true
  else
    curl -sk -m 15 "${extra[@]}" "$url" 2>/dev/null || true
  fi
}

measure_response_size() {
  local url="$1"
  local authenticated="$2"

  if [ "$authenticated" = "true" ] && [ -n "$SESSION_COOKIE" ]; then
    curl -sk -m 15 -o /dev/null \
      -H "Cookie: $SESSION_COOKIE" \
      -w "%{size_download}" \
      "$url" 2>/dev/null || echo "0"
  else
    curl -sk -m 15 -o /dev/null \
      -w "%{size_download}" \
      "$url" 2>/dev/null || echo "0"
  fi
}

measure_response_time() {
  local url="$1"
  local authenticated="$2"
  local start end elapsed

  start=$(date +%s%N)
  if [ "$authenticated" = "true" ] && [ -n "$SESSION_COOKIE" ]; then
    curl -sk -m 20 -o /dev/null \
      -H "Cookie: $SESSION_COOKIE" \
      "$url" 2>/dev/null || true
  else
    curl -sk -m 20 -o /dev/null "$url" 2>/dev/null || true
  fi
  end=$(date +%s%N)
  elapsed=$(( (end - start) / 1000000 ))
  echo "$elapsed"
}

test_size_based_leak() {
  local url="$1"

  local auth_size unauth_size
  auth_size=$(measure_response_size "$url" "true")
  unauth_size=$(measure_response_size "$url" "false")

  local vulnerable=false
  local severity="info"
  local detail=""

  local diff=$(( auth_size - unauth_size ))
  [ "$diff" -lt 0 ] && diff=$(( -diff ))

  if [ "$diff" -gt 100 ]; then
    if [ -n "$SESSION_COOKIE" ]; then
      vulnerable=true
      severity="medium"
      detail="Response size differs by ${diff} bytes between authenticated (${auth_size}) and unauthenticated (${unauth_size}) - potential XS-Leak via size oracle"
    else
      detail="Size difference of ${diff} bytes detected but no session cookie provided to confirm auth/unauth difference"
    fi
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"size_based_leak\",\"auth_size_bytes\":$auth_size,\"unauth_size_bytes\":$unauth_size,\"size_diff_bytes\":$diff,\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

test_etag_leak() {
  local url="$1"

  local headers1 headers2
  headers1=$(curl -sk -I -m 15 "$url" 2>/dev/null) || true
  headers2=$(curl -sk -I -m 15 "$url" 2>/dev/null) || true

  local etag1 etag2
  etag1=$(echo "$headers1" | grep -i "^ETag:" | tr -d '\r' | awk '{print $2}')
  etag2=$(echo "$headers2" | grep -i "^ETag:" | tr -d '\r' | awk '{print $2}')

  local content_length1
  content_length1=$(echo "$headers1" | grep -i "^Content-Length:" | tr -d '\r' | awk '{print $2}')

  local vulnerable=false
  local severity="info"
  local detail=""

  if [ -n "$etag1" ] && [ "$etag1" = "$etag2" ]; then
    # Check if ETag correlates with Content-Length (weak ETag = size-based)
    if echo "$etag1" | grep -qE '^"?[0-9a-f]+-[0-9a-f]+"?$'; then
      # Format like "hash-size" - may leak content length
      vulnerable=true
      severity="low"
      detail="ETag in weak format (potentially size-based): $etag1. Could leak response size to cross-origin pages."
    fi
  fi

  if [ -n "$etag1" ] && [ "$etag1" != "$etag2" ]; then
    vulnerable=true
    severity="medium"
    detail="ETag changes between requests - may leak session-dependent content differences"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  local etag1_safe
  etag1_safe=$(echo "$etag1" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"etag_leak\",\"etag1\":\"$etag1_safe\",\"etag2\":\"$(echo "$etag2" | sed 's/"/\\"/g')\",\"content_length\":\"$(echo "$content_length1" | sed 's/"/\\"/g')\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

test_redirect_based_leak() {
  local url="$1"

  local auth_code unauth_code
  auth_redirect_url=""
  unauth_redirect_url=""

  if [ -n "$SESSION_COOKIE" ]; then
    auth_code=$(curl -sk -m 15 -o /dev/null \
      -H "Cookie: $SESSION_COOKIE" \
      --max-redirs 0 \
      -w "%{http_code}" \
      "$url" 2>/dev/null) || true
    auth_redirect_url=$(curl -sk -m 15 -o /dev/null \
      -H "Cookie: $SESSION_COOKIE" \
      --max-redirs 0 \
      -w "%{redirect_url}" \
      "$url" 2>/dev/null) || true
  else
    auth_code="N/A"
  fi

  unauth_code=$(curl -sk -m 15 -o /dev/null \
    --max-redirs 0 \
    -w "%{http_code}" \
    "$url" 2>/dev/null) || true
  unauth_redirect_url=$(curl -sk -m 15 -o /dev/null \
    --max-redirs 0 \
    -w "%{redirect_url}" \
    "$url" 2>/dev/null) || true

  local vulnerable=false
  local severity="info"
  local detail=""

  if [ -n "$SESSION_COOKIE" ] && [ "$auth_code" != "$unauth_code" ]; then
    vulnerable=true
    severity="medium"
    detail="Redirect behavior differs: authenticated=$auth_code (to: $auth_redirect_url) vs unauthenticated=$unauth_code (to: $unauth_redirect_url)"
  elif [ "$auth_redirect_url" != "$unauth_redirect_url" ] && [ -n "$auth_redirect_url" ]; then
    vulnerable=true
    severity="medium"
    detail="Redirect destinations differ based on auth state - XS-Leak via redirect oracle"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"redirect_based_leak\",\"auth_code\":\"$auth_code\",\"unauth_code\":\"$unauth_code\",\"auth_redirect\":\"$(echo "$auth_redirect_url" | sed 's/"/\\"/g')\",\"unauth_redirect\":\"$(echo "$unauth_redirect_url" | sed 's/"/\\"/g')\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

test_timing_leak() {
  local url="$1"

  local auth_times=()
  local unauth_times=()

  for i in $(seq 1 "$SAMPLE_SIZE"); do
    auth_times+=("$(measure_response_time "$url" "true")")
    unauth_times+=("$(measure_response_time "$url" "false")")
    sleep 0.05
  done

  # Calculate means
  local auth_sum=0 unauth_sum=0
  for t in "${auth_times[@]}"; do auth_sum=$((auth_sum + t)); done
  for t in "${unauth_times[@]}"; do unauth_sum=$((unauth_sum + t)); done

  local auth_mean=$(( auth_sum / SAMPLE_SIZE ))
  local unauth_mean=$(( unauth_sum / SAMPLE_SIZE ))

  local diff=$(( auth_mean - unauth_mean ))
  [ "$diff" -lt 0 ] && diff=$(( -diff ))

  local vulnerable=false
  local severity="info"
  local detail=""

  if [ "$diff" -gt 200 ] && [ -n "$SESSION_COOKIE" ]; then
    vulnerable=true
    severity="medium"
    detail="Timing difference: ${diff}ms between auth (${auth_mean}ms) and unauth (${unauth_mean}ms) - potential timing-based XS-Leak"
  fi

  local auth_json unauth_json
  auth_json=$(printf '%s\n' "${auth_times[@]}" | jq -R 'tonumber' | jq -s '.')
  unauth_json=$(printf '%s\n' "${unauth_times[@]}" | jq -R 'tonumber' | jq -s '.')

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"timing_leak\",\"sample_size\":$SAMPLE_SIZE,\"auth_mean_ms\":$auth_mean,\"unauth_mean_ms\":$unauth_mean,\"timing_diff_ms\":$diff,\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

echo "[*] Starting XS-Leak check on $TARGET" >&2
[ -n "$SESSION_COOKIE" ] && echo "[*] Session cookie provided - testing auth/unauth differences" >&2 || echo "[WARN] No BB_SESSION_COOKIE set - auth tests will use unauthenticated requests" >&2

# Test endpoints
ENDPOINTS=()
PATHS=("/" "/dashboard" "/profile" "/account" "/api/me" "/api/user" "/api/data" "/admin" "/settings" "/notifications" "/messages" "/inbox")

for path in "${PATHS[@]}"; do
  url="${TARGET%/}${path}"
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 "$url" 2>/dev/null) || true
  if [ -n "$http_code" ] && [ "$http_code" != "000" ]; then
    ENDPOINTS+=("$url")
  fi
done

[ ${#ENDPOINTS[@]} -eq 0 ] && ENDPOINTS+=("$TARGET")

for endpoint in "${ENDPOINTS[@]}"; do
  echo "[*] Testing: $endpoint" >&2

  RESULT=$(test_size_based_leak "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_etag_leak "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_redirect_based_leak "$endpoint")
  FINDINGS+=("$RESULT")
done

# Timing test on a few endpoints only (time-consuming)
for endpoint in "${ENDPOINTS[@]:0:3}"; do
  echo "[*] Timing test: $endpoint" >&2
  RESULT=$(test_timing_leak "$endpoint")
  FINDINGS+=("$RESULT")
done

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
MEDIUM_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "medium")] | length')

cat > "$OUTPUT_DIR/xs_leak_results.json" <<EOF
{
  "scan_type": "xs_leak_check",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "session_provided": $([ -n "$SESSION_COOKIE" ] && echo true || echo false),
  "timing_samples": $SAMPLE_SIZE,
  "summary": {
    "endpoints_tested": ${#ENDPOINTS[@]},
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT,
    "medium_severity": $MEDIUM_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] XS-Leak check complete. Results: $OUTPUT_DIR/xs_leak_results.json" >&2
echo "[*] Vulnerable findings: $VULNERABLE_COUNT" >&2

exit 0
