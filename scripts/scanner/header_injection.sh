#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for header injection"
  echo "  output_dir - Directory for output files"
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

DOMAIN=$(echo "$TARGET" | sed -E 's~https?://~~' | cut -d'/' -f1)
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FINDINGS=()
EVIL_HOST="evil.com"
EVIL_URL="https://evil.com"

test_host_header() {
  local url="$1"
  local host_value="$2"
  local extra_headers=("${@:3}")
  local test_name="host_header_${host_value//[^a-zA-Z0-9]/_}"

  local curl_cmd=(curl -sk -m 15 -D - -o /dev/null --max-redirs 0)
  curl_cmd+=(-H "Host: $host_value")

  for eh in "${extra_headers[@]}"; do
    curl_cmd+=(-H "$eh")
  done

  curl_cmd+=("$url")

  local response
  response=$("${curl_cmd[@]}" 2>/dev/null) || true

  local response_body
  response_body=$(curl -sk -m 15 --max-redirs 3 \
    -H "Host: $host_value" \
    "${extra_headers[@]/#/-H }" \
    "$url" 2>/dev/null || true)

  local vulnerable=false
  local detail=""
  local severity="info"

  # Check if evil host appears in response headers (e.g., Location redirect)
  if echo "$response" | grep -qi "Location:.*$EVIL_HOST"; then
    vulnerable=true
    severity="high"
    detail="Host header injection: evil.com appears in Location redirect header"
  fi

  # Check if evil host appears in response body (e.g., password reset link)
  if echo "$response_body" | grep -qi "$EVIL_HOST"; then
    vulnerable=true
    severity="high"
    detail="Host header injection: evil.com reflected in response body (potential password reset poisoning)"
  fi

  # Check for X-Injected header in response (CRLF in Host)
  if echo "$response" | grep -qi "X-Injected:"; then
    vulnerable=true
    severity="critical"
    detail="CRLF injection via Host header confirmed"
  fi

  local host_safe
  host_safe=$(echo "$host_value" | sed 's/"/\\"/g')
  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"$test_name\",\"host_sent\":\"$host_safe\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

test_forwarded_headers() {
  local url="$1"
  local test_name="$2"
  local headers=("${@:3}")

  local curl_cmd=(curl -sk -m 15 -D - -o /dev/null --max-redirs 3)

  for h in "${headers[@]}"; do
    curl_cmd+=(-H "$h")
  done
  curl_cmd+=("$url")

  local response
  response=$("${curl_cmd[@]}" 2>/dev/null) || true

  local response_body
  local curl_body_cmd=(curl -sk -m 15 --max-redirs 3)
  for h in "${headers[@]}"; do
    curl_body_cmd+=(-H "$h")
  done
  curl_body_cmd+=("$url")
  response_body=$("${curl_body_cmd[@]}" 2>/dev/null || true)

  local vulnerable=false
  local detail=""
  local severity="info"

  if echo "$response" | grep -qi "Location:.*$EVIL_HOST"; then
    vulnerable=true
    severity="high"
    detail="Forwarded header injection: evil.com in Location header"
  fi

  if echo "$response_body" | grep -qi "$EVIL_HOST"; then
    vulnerable=true
    severity="high"
    detail="Forwarded header injection: evil.com reflected in response body"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"url\":\"$url_safe\",\"test\":\"$test_name\",\"headers_sent\":$(printf '%s\n' "${headers[@]}" | jq -R . | jq -s .),\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

echo "[*] Starting header injection check on $TARGET" >&2

# === Host Header Tests ===

# Test 1: Basic evil host
RESULT=$(test_host_header "$TARGET" "$EVIL_HOST")
FINDINGS+=("$RESULT")

# Test 2: Host with port
RESULT=$(test_host_header "$TARGET" "${EVIL_HOST}:80")
FINDINGS+=("$RESULT")

# Test 3: CRLF in Host header (sent as-is, curl may not pass this)
RESULT=$(test_host_header "$TARGET" "${DOMAIN}\r\nX-Injected: true")
FINDINGS+=("$RESULT")

# === X-Forwarded-Host ===
RESULT=$(test_forwarded_headers "$TARGET" "xfh_evil" \
  "X-Forwarded-Host: $EVIL_HOST")
FINDINGS+=("$RESULT")

# === X-Host ===
RESULT=$(test_forwarded_headers "$TARGET" "xhost_evil" \
  "X-Host: $EVIL_HOST")
FINDINGS+=("$RESULT")

# === X-Forwarded-For ===
RESULT=$(test_forwarded_headers "$TARGET" "xff_evil" \
  "X-Forwarded-For: $EVIL_HOST")
FINDINGS+=("$RESULT")

# === X-Original-URL / X-Rewrite-URL ===
RESULT=$(test_forwarded_headers "$TARGET" "x_original_url" \
  "X-Original-URL: /admin" \
  "X-Rewrite-URL: /admin")
FINDINGS+=("$RESULT")

# === Password Reset Endpoint Tests ===
RESET_PATHS=("/forgot-password" "/reset-password" "/account/forgot" "/api/auth/forgot" "/api/password/reset" "/users/password/new")
for path in "${RESET_PATHS[@]}"; do
  reset_url="${TARGET%/}${path}"
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 "$reset_url" 2>/dev/null) || true
  if [ -n "$http_code" ] && [ "$http_code" != "404" ] && [ "$http_code" != "000" ]; then
    echo "[*] Testing password reset endpoint: $reset_url" >&2
    RESULT=$(test_host_header "$reset_url" "$EVIL_HOST")
    FINDINGS+=("$RESULT")
    RESULT=$(test_forwarded_headers "$reset_url" "reset_xfh" "X-Forwarded-Host: $EVIL_HOST")
    FINDINGS+=("$RESULT")
  fi
done

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
HIGH_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "high" or .severity == "critical")] | length')

cat > "$OUTPUT_DIR/header_injection_results.json" <<EOF
{
  "scan_type": "header_injection",
  "target": "$TARGET",
  "domain": "$DOMAIN",
  "timestamp": "$TIMESTAMP",
  "summary": {
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT,
    "high_or_critical": $HIGH_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] Header injection check complete. Results: $OUTPUT_DIR/header_injection_results.json" >&2
echo "[*] Vulnerable endpoints: $VULNERABLE_COUNT" >&2

exit 0
