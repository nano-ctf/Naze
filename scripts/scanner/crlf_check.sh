#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for CRLF injection"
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

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FINDINGS=()

# CRLF payloads
PAYLOADS=(
  "%0d%0aInjected-Header:crlf-test"
  "%0aInjected-Header:crlf-test"
  "%0d%0a%20Injected-Header:crlf-test"
  "%0d%0a%0d%0a<html>crlf-body-injection</html>"
  "%E5%98%8D%E5%98%8AInjected-Header:crlf-test"
  "%0d%0aSet-Cookie:crlf=injected"
  "%2F%0d%0aInjected-Header:crlf-test"
  "/%0aInjected-Header:crlf-test"
  "/%0d%0aInjected-Header:crlf-test"
  "\r\nInjected-Header:crlf-test"
)

MARKER_HEADER="Injected-Header"
MARKER_COOKIE="crlf=injected"

test_crlf_url() {
  local base_url="$1"
  local payload="$2"
  local inject_location="$3"
  local test_url=""

  case "$inject_location" in
    "path")
      test_url="${base_url}${payload}"
      ;;
    "param")
      if echo "$base_url" | grep -q "?"; then
        test_url="${base_url}&x=${payload}"
      else
        test_url="${base_url}?x=${payload}"
      fi
      ;;
    "param_value")
      if echo "$base_url" | grep -q "?"; then
        # Inject into existing param value
        test_url="${base_url}${payload}"
      else
        test_url="${base_url}?redirect=${payload}"
      fi
      ;;
  esac

  local response_headers
  response_headers=$(curl -sk -m 15 -D - -o /dev/null \
    --max-redirs 0 \
    "$test_url" 2>/dev/null) || true

  local vulnerable=false
  local detail=""
  local injected_value=""

  # Check for injected header in response
  if echo "$response_headers" | grep -qi "^$MARKER_HEADER:"; then
    vulnerable=true
    injected_value=$(echo "$response_headers" | grep -i "^$MARKER_HEADER:" | head -1 | tr -d '\r')
    detail="CRLF injection confirmed - '$MARKER_HEADER' header injected into response"
  fi

  # Check for injected Set-Cookie
  if echo "$response_headers" | grep -qi "Set-Cookie.*$MARKER_COOKIE"; then
    vulnerable=true
    detail="CRLF injection confirmed via Set-Cookie injection"
  fi

  # Check for body injection (response splitting)
  local response_body
  response_body=$(curl -sk -m 15 --max-redirs 0 "$test_url" 2>/dev/null | head -20 || true)
  if echo "$response_body" | grep -q "crlf-body-injection"; then
    vulnerable=true
    detail="CRLF injection with HTTP response splitting - body injection confirmed"
  fi

  local severity="info"
  [ "$vulnerable" = "true" ] && severity="high"

  local payload_safe
  payload_safe=$(echo "$payload" | sed 's/"/\\"/g')
  local test_url_safe
  test_url_safe=$(echo "$test_url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"base_url\":\"$(echo "$base_url" | sed 's/"/\\"/g')\",\"test_url\":\"$test_url_safe\",\"payload\":\"$payload_safe\",\"inject_location\":\"$inject_location\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

echo "[*] Starting CRLF injection check on $TARGET" >&2

# Build list of URLs to test
URLS=("$TARGET")
PATHS=("/" "/index" "/search" "/redirect" "/login" "/api/v1/users")
for path in "${PATHS[@]}"; do
  URLS+=("${TARGET%/}${path}")
done

for url in "${URLS[@]}"; do
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 --max-redirs 0 "$url" 2>/dev/null) || true
  [ "$http_code" = "000" ] && continue

  for payload in "${PAYLOADS[@]}"; do
    for location in "path" "param" "param_value"; do
      RESULT=$(test_crlf_url "$url" "$payload" "$location")
      FINDINGS+=("$RESULT")
    done
  done
done

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')

cat > "$OUTPUT_DIR/crlf_results.json" <<EOF
{
  "scan_type": "crlf_check",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "summary": {
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] CRLF check complete. Results: $OUTPUT_DIR/crlf_results.json" >&2
echo "[*] Vulnerable endpoints found: $VULNERABLE_COUNT" >&2

exit 0
