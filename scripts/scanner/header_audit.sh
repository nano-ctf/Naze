#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to audit"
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

audit_headers() {
  local url="$1"
  local label="$2"

  local headers
  headers=$(curl -sk -I -m 15 --max-redirs 5 "$url" 2>/dev/null) || {
    echo "[WARN] Failed to fetch headers for $url" >&2
    return
  }

  local status_line
  status_line=$(echo "$headers" | head -1 | tr -d '\r')

  get_header() {
    local hname="$1"
    echo "$headers" | grep -i "^${hname}:" | head -1 | sed 's/^[^:]*: *//' | tr -d '\r'
  }

  local hsts csp xcto xfo xxss rp pp cc
  hsts=$(get_header "Strict-Transport-Security")
  csp=$(get_header "Content-Security-Policy")
  xcto=$(get_header "X-Content-Type-Options")
  xfo=$(get_header "X-Frame-Options")
  xxss=$(get_header "X-XSS-Protection")
  rp=$(get_header "Referrer-Policy")
  pp=$(get_header "Permissions-Policy")
  cc=$(get_header "Cache-Control")

  # Evaluate each header
  local findings_arr=()

  # HSTS
  if [ -z "$hsts" ]; then
    findings_arr+=("{\"header\":\"Strict-Transport-Security\",\"present\":false,\"value\":\"\",\"severity\":\"medium\",\"issue\":\"HSTS header missing - site vulnerable to downgrade attacks\"}")
  else
    local max_age
    max_age=$(echo "$hsts" | grep -oE 'max-age=[0-9]+' | grep -oE '[0-9]+' || echo "0")
    if [ "${max_age:-0}" -lt 31536000 ]; then
      findings_arr+=("{\"header\":\"Strict-Transport-Security\",\"present\":true,\"value\":\"$(echo "$hsts" | sed 's/"/\\"/g')\",\"severity\":\"low\",\"issue\":\"HSTS max-age below recommended 1 year (31536000)\"}")
    else
      findings_arr+=("{\"header\":\"Strict-Transport-Security\",\"present\":true,\"value\":\"$(echo "$hsts" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
    fi
  fi

  # CSP
  if [ -z "$csp" ]; then
    findings_arr+=("{\"header\":\"Content-Security-Policy\",\"present\":false,\"value\":\"\",\"severity\":\"medium\",\"issue\":\"CSP header missing - XSS mitigation absent\"}")
  else
    local csp_escaped
    csp_escaped=$(echo "$csp" | sed 's/"/\\"/g')
    if echo "$csp" | grep -qi "unsafe-inline\|unsafe-eval\|\*"; then
      findings_arr+=("{\"header\":\"Content-Security-Policy\",\"present\":true,\"value\":\"$csp_escaped\",\"severity\":\"medium\",\"issue\":\"CSP contains unsafe directives (unsafe-inline/unsafe-eval/wildcard)\"}")
    else
      findings_arr+=("{\"header\":\"Content-Security-Policy\",\"present\":true,\"value\":\"$csp_escaped\",\"severity\":\"info\",\"issue\":\"\"}")
    fi
  fi

  # X-Content-Type-Options
  if [ -z "$xcto" ]; then
    findings_arr+=("{\"header\":\"X-Content-Type-Options\",\"present\":false,\"value\":\"\",\"severity\":\"low\",\"issue\":\"Missing - MIME-type sniffing enabled\"}")
  elif [ "$(echo "$xcto" | tr '[:upper:]' '[:lower:]' | tr -d ' ')" != "nosniff" ]; then
    findings_arr+=("{\"header\":\"X-Content-Type-Options\",\"present\":true,\"value\":\"$(echo "$xcto" | sed 's/"/\\"/g')\",\"severity\":\"low\",\"issue\":\"Value is not 'nosniff'\"}")
  else
    findings_arr+=("{\"header\":\"X-Content-Type-Options\",\"present\":true,\"value\":\"$(echo "$xcto" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  # X-Frame-Options
  if [ -z "$xfo" ]; then
    findings_arr+=("{\"header\":\"X-Frame-Options\",\"present\":false,\"value\":\"\",\"severity\":\"medium\",\"issue\":\"Missing - Clickjacking protection absent (check if CSP frame-ancestors covers this)\"}")
  else
    findings_arr+=("{\"header\":\"X-Frame-Options\",\"present\":true,\"value\":\"$(echo "$xfo" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  # X-XSS-Protection
  if [ -z "$xxss" ]; then
    findings_arr+=("{\"header\":\"X-XSS-Protection\",\"present\":false,\"value\":\"\",\"severity\":\"info\",\"issue\":\"Missing - Legacy header, modern browsers ignore it but older ones may benefit\"}")
  elif echo "$xxss" | grep -q "^0$"; then
    findings_arr+=("{\"header\":\"X-XSS-Protection\",\"present\":true,\"value\":\"$(echo "$xxss" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"XSS filter explicitly disabled (acceptable if strong CSP present)\"}")
  else
    findings_arr+=("{\"header\":\"X-XSS-Protection\",\"present\":true,\"value\":\"$(echo "$xxss" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  # Referrer-Policy
  if [ -z "$rp" ]; then
    findings_arr+=("{\"header\":\"Referrer-Policy\",\"present\":false,\"value\":\"\",\"severity\":\"low\",\"issue\":\"Missing - Full URL may leak in Referer header to third parties\"}")
  else
    findings_arr+=("{\"header\":\"Referrer-Policy\",\"present\":true,\"value\":\"$(echo "$rp" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  # Permissions-Policy
  if [ -z "$pp" ]; then
    findings_arr+=("{\"header\":\"Permissions-Policy\",\"present\":false,\"value\":\"\",\"severity\":\"info\",\"issue\":\"Missing - Browser features (camera, microphone, geolocation) not restricted\"}")
  else
    findings_arr+=("{\"header\":\"Permissions-Policy\",\"present\":true,\"value\":\"$(echo "$pp" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  # Cache-Control
  if [ -z "$cc" ]; then
    findings_arr+=("{\"header\":\"Cache-Control\",\"present\":false,\"value\":\"\",\"severity\":\"info\",\"issue\":\"No Cache-Control header - sensitive data may be cached\"}")
  elif ! echo "$cc" | grep -qi "no-store"; then
    findings_arr+=("{\"header\":\"Cache-Control\",\"present\":true,\"value\":\"$(echo "$cc" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"no-store not set - sensitive content may be cached by intermediaries\"}")
  else
    findings_arr+=("{\"header\":\"Cache-Control\",\"present\":true,\"value\":\"$(echo "$cc" | sed 's/"/\\"/g')\",\"severity\":\"info\",\"issue\":\"\"}")
  fi

  local findings_json
  findings_json=$(printf '%s\n' "${findings_arr[@]}" | jq -s '.')

  echo "{\"url\":\"$url\",\"label\":\"$label\",\"status\":\"$status_line\",\"findings\":$findings_json}"
}

echo "[*] Starting header audit on $TARGET" >&2

RESULTS=()

# Audit main target
RESULT=$(audit_headers "$TARGET" "main")
RESULTS+=("$RESULT")

# Audit common paths
PATHS=("/login" "/signup" "/api" "/admin" "/profile" "/account" "/dashboard")
for path in "${PATHS[@]}"; do
  url="${TARGET%/}${path}"
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 --max-redirs 3 "$url" 2>/dev/null) || true
  if [ -n "$http_code" ] && [ "$http_code" != "404" ] && [ "$http_code" != "000" ]; then
    RESULT=$(audit_headers "$url" "$path")
    RESULTS+=("$RESULT")
  fi
done

RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
TOTAL_ISSUES=$(echo "$RESULTS_JSON" | jq '[.[] | .findings[] | select(.present == false or .severity != "info")] | length')
MEDIUM_COUNT=$(echo "$RESULTS_JSON" | jq '[.[] | .findings[] | select(.severity == "medium")] | length')
LOW_COUNT=$(echo "$RESULTS_JSON" | jq '[.[] | .findings[] | select(.severity == "low")] | length')

cat > "$OUTPUT_DIR/header_audit_results.json" <<EOF
{
  "scan_type": "header_audit",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "summary": {
    "endpoints_audited": ${#RESULTS[@]},
    "total_issues": $TOTAL_ISSUES,
    "medium_severity": $MEDIUM_COUNT,
    "low_severity": $LOW_COUNT
  },
  "results": $RESULTS_JSON
}
EOF

echo "[*] Header audit complete. Results: $OUTPUT_DIR/header_audit_results.json" >&2
echo "[*] Total issues found: $TOTAL_ISSUES" >&2

exit 0
