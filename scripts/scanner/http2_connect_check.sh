#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for HTTP/2 vulnerabilities"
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

DOMAIN=$(echo "$TARGET" | sed -E 's~https?://~~' | cut -d'/' -f1)
HOSTNAME=$(echo "$DOMAIN" | sed 's/:[0-9]*$//')
PORT_HTTPS=443
PORT_HTTP=80

if echo "$DOMAIN" | grep -q ":"; then
  PORT_HTTPS=$(echo "$DOMAIN" | grep -oE ':[0-9]+$' | tr -d ':')
fi

record_finding() {
  local test_name="$1"
  local url="$2"
  local vulnerable="$3"
  local severity="$4"
  local detail="$5"
  local extra="$6"

  local url_safe detail_safe extra_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  extra_safe=$(echo "$extra" | sed 's/"/\\"/g')

  echo "{\"test\":\"$test_name\",\"url\":\"$url_safe\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\",\"extra\":\"$extra_safe\"}"
}

# Test 1: Check HTTP/2 support
test_http2_support() {
  echo "[*] Testing HTTP/2 support..." >&2

  local h2_response
  h2_response=$(curl -sk --http2 -I -m 15 "$TARGET" 2>&1) || true

  local protocol
  protocol=$(echo "$h2_response" | grep -oE "HTTP/[0-9.]+" | head -1 || true)

  local h2_supported=false
  local detail="Protocol detected: $protocol"

  if echo "$protocol" | grep -q "HTTP/2"; then
    h2_supported=true
    detail="HTTP/2 is supported"
  fi

  local version_info
  version_info=$(curl -sk --http2 -o /dev/null -w "%{http_version}" -m 15 "$TARGET" 2>/dev/null) || true

  FINDINGS+=("$(record_finding "http2_support" "$TARGET" "false" "info" "$detail (version: $version_info)" "h2_supported=$h2_supported")")

  echo "$h2_supported"
}

# Test 2: H2C Upgrade (HTTP/1.1 to HTTP/2 Cleartext)
test_h2c_upgrade() {
  echo "[*] Testing H2C upgrade..." >&2

  local http_target="${TARGET/https:/http:}"
  [ "${TARGET:0:5}" = "https" ] && http_target="http://${HOSTNAME}:${PORT_HTTP}${TARGET#*://*/}"

  # Try H2C upgrade headers
  local h2c_response
  h2c_response=$(curl -sk -m 15 \
    -H "Connection: Upgrade, HTTP2-Settings" \
    -H "Upgrade: h2c" \
    -H "HTTP2-Settings: AAMAAABkAAQAAP__" \
    -w "\nHTTP_CODE:%{http_code}" \
    "http://${HOSTNAME}/" 2>/dev/null) || true

  local http_code
  http_code=$(echo "$h2c_response" | grep "HTTP_CODE:" | sed 's/HTTP_CODE://')

  local vulnerable=false
  local severity="info"
  local detail="H2C upgrade attempt: HTTP $http_code"

  if [ "$http_code" = "101" ]; then
    vulnerable=true
    severity="medium"
    detail="H2C upgrade accepted (101 Switching Protocols) - H2C enabled on cleartext"
  fi

  # Check if curl --http2-prior-knowledge works
  local h2_prior_code
  h2_prior_code=$(curl -sk -m 15 \
    --http2-prior-knowledge \
    -o /dev/null -w "%{http_code}" \
    "http://${HOSTNAME}/" 2>/dev/null) || true

  if [ "$h2_prior_code" = "200" ]; then
    vulnerable=true
    severity="medium"
    detail="H2C (HTTP/2 cleartext) works without upgrade negotiation - HTTP/2 prior knowledge accepted"
  fi

  FINDINGS+=("$(record_finding "h2c_upgrade" "http://$HOSTNAME/" "$vulnerable" "$severity" "$detail" "h2c_code=$http_code h2_prior=$h2_prior_code")")
}

# Test 3: HTTP/2 CONNECT method (SSRF potential)
test_http2_connect() {
  echo "[*] Testing HTTP/2 CONNECT method..." >&2

  local INTERNAL_TARGETS=(
    "169.254.169.254:80"
    "127.0.0.1:80"
    "localhost:80"
    "10.0.0.1:80"
    "metadata.google.internal:80"
    "100.100.100.200:80"
  )

  for internal_target in "${INTERNAL_TARGETS[@]}"; do
    local connect_response
    connect_response=$(curl -sk -m 10 \
      --http2 \
      -X CONNECT \
      -H ":authority: $internal_target" \
      -H "Host: $internal_target" \
      "$TARGET" 2>&1) || true

    local http_code
    http_code=$(curl -sk -m 10 --http2 -X CONNECT \
      -H "Host: $internal_target" \
      -o /dev/null -w "%{http_code}" \
      "$TARGET" 2>/dev/null) || true

    local vulnerable=false
    local severity="info"
    local detail="HTTP/2 CONNECT to $internal_target: HTTP $http_code"

    if [ "$http_code" = "200" ]; then
      vulnerable=true
      severity="critical"
      detail="HTTP/2 CONNECT tunnel accepted to $internal_target - SSRF via HTTP/2 CONNECT possible"
    elif echo "$connect_response" | grep -qi "connection established\|tunneling\|200"; then
      vulnerable=true
      severity="critical"
      detail="HTTP/2 CONNECT tunnel appears to connect to $internal_target"
    fi

    FINDINGS+=("$(record_finding "http2_connect_ssrf" "$TARGET" "$vulnerable" "$severity" "$detail" "target=$internal_target")")
  done
}

# Test 4: HTTP/2 request smuggling (H2.CL)
test_h2cl_smuggling() {
  echo "[*] Testing HTTP/2 request smuggling (H2.CL)..." >&2

  # H2.CL: HTTP/2 frontend strips Content-Length, backend uses it
  # This is a timing-based test
  local start end elapsed

  start=$(date +%s%N)
  curl -sk -m 15 \
    --http2 \
    -X POST \
    -H "Content-Length: 0" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-binary $'GET /hopefully404 HTTP/1.1\r\nHost: '"$HOSTNAME"'\r\n\r\n' \
    -o /dev/null \
    "$TARGET" 2>/dev/null || true
  end=$(date +%s%N)
  elapsed=$(( (end - start) / 1000000 ))

  local baseline
  baseline=$(curl -sk -m 15 --http2 -o /dev/null -w "%{time_total}" "$TARGET" 2>/dev/null | awk '{printf "%d", $1*1000}') || echo "0"

  local vulnerable=false
  local severity="info"
  local detail="H2.CL test: ${elapsed}ms (baseline: ~${baseline}ms)"

  if [ "$elapsed" -gt 10000 ]; then
    vulnerable=true
    severity="high"
    detail="H2.CL potential: ${elapsed}ms response - may indicate request smuggling via HTTP/2"
  fi

  FINDINGS+=("$(record_finding "h2cl_smuggling" "$TARGET" "$vulnerable" "$severity" "$detail" "elapsed_ms=$elapsed baseline_ms=$baseline")")
}

# Test 5: HTTP version support enumeration
test_http_version_support() {
  echo "[*] Enumerating HTTP version support..." >&2

  declare -A VERSION_FLAGS=(
    ["HTTP/1.0"]="--http1.0"
    ["HTTP/1.1"]="--http1.1"
    ["HTTP/2"]="--http2"
    ["HTTP/3"]="--http3"
  )

  local version_support=()

  for version in "HTTP/1.0" "HTTP/1.1" "HTTP/2" "HTTP/3"; do
    local flag="${VERSION_FLAGS[$version]}"
    local code
    code=$(curl -sk -m 10 $flag -o /dev/null -w "%{http_code}" "$TARGET" 2>/dev/null) || true
    local actual_version
    actual_version=$(curl -sk -m 10 $flag -o /dev/null -w "%{http_version}" "$TARGET" 2>/dev/null) || true

    version_support+=("{\"requested\":\"$version\",\"response_version\":\"$actual_version\",\"http_code\":\"$code\"}")
    echo "[*] $version: HTTP $code (actual: $actual_version)" >&2
  done

  local versions_json
  versions_json=$(printf '%s\n' "${version_support[@]}" | jq -s '.')

  FINDINGS+=("{\"test\":\"http_version_enumeration\",\"url\":\"$(echo "$TARGET" | sed 's/"/\\"/g')\",\"vulnerable\":false,\"severity\":\"info\",\"detail\":\"HTTP version support enumerated\",\"versions\":$versions_json}")
}

echo "[*] Starting HTTP/2 CONNECT check on $TARGET" >&2

H2_SUPPORTED=$(test_http2_support)
test_h2c_upgrade
test_http2_connect
test_h2cl_smuggling
test_http_version_support

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
CRITICAL_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "critical")] | length')

cat > "$OUTPUT_DIR/http2_results.json" <<EOF
{
  "scan_type": "http2_connect_check",
  "target": "$TARGET",
  "hostname": "$HOSTNAME",
  "timestamp": "$TIMESTAMP",
  "http2_supported": $H2_SUPPORTED,
  "summary": {
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT,
    "critical_count": $CRITICAL_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] HTTP/2 CONNECT check complete. Results: $OUTPUT_DIR/http2_results.json" >&2
echo "[*] Vulnerable findings: $VULNERABLE_COUNT (Critical: $CRITICAL_COUNT)" >&2

exit 0
